"""Web dashboard and REST API.

Whoever can reach the API can run code in the sandbox, so it listens on this
machine only. Any other address needs tokens, which browsers ask for as a password:
one for everybody in SANDBOX_DASHBOARD_TOKEN, or one for each user in the file that
--users names. Put it behind a reverse proxy with TLS.
"""

import argparse
import os
import sys
from ipaddress import ip_address

from flask import Flask, Response, g, jsonify, render_template, request

from isolation import SandboxUnavailable, require_isolation
from sandbox_engine import SandboxEngine
from scheduler import ClientGone, Refused, Scheduler
from security_policy import PolicyError
from users import User, Users, UsersError, add_user, remove_user

RETRY_SECONDS = 5
# The page shows untrusted text. Only its own script file may run, and nothing is loaded from elsewhere.
CONTENT_SECURITY_POLICY = (
    "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return False


def create_app(users: Users | None = None, require_control_groups: bool = False) -> Flask:
    """Without users, whoever reaches the app on this machine may use all of it."""
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 64 * 1024
    engine = SandboxEngine(require_control_groups=require_control_groups)
    scheduler = Scheduler(engine.policy.load_limits)
    app.extensions["sandbox"] = engine

    @app.before_request
    def check_access():
        if users is not None:
            given = request.authorization
            secret = (given.password if given and given.type == "basic" else None) or (
                given.token if given and given.type == "bearer" else None
            )
            g.user = users.find(secret) if secret else None
            if g.user is None:
                return Response("Token required.", 401, {"WWW-Authenticate": 'Basic realm="sandbox"'})
            return None
        # Without a token, only pages on this machine may use the API. This stops
        # other websites that point their own name at 127.0.0.1.
        host = request.host.rsplit(":", 1)[0].strip("[]")
        if not is_loopback(host):
            return jsonify({"error": "Unknown host name"}), 403
        g.user = User("local", admin=True)
        return None

    @app.after_request
    def security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = CONTENT_SECURITY_POLICY
        return response

    def is_gone() -> bool:
        # The application server offers this. Without it, a request waits until its turn.
        return request.environ.get("waitress.client_disconnected", lambda: False)()

    def visible_user() -> str | None:
        """Whose entries this user may see. None means everybody's."""
        return None if g.user.admin else g.user.name

    @app.get("/")
    def index():
        return render_template("dashboard.html")

    @app.post("/api/execute")
    def execute():
        # A JSON content type cannot be sent from another website without permission.
        data = request.get_json(silent=True)
        user_input = data.get("input") if isinstance(data, dict) else None
        if not isinstance(user_input, str) or not user_input.strip():
            return jsonify({"error": "Send JSON with a non-empty 'input' text"}), 400
        try:
            with scheduler.place(g.user.name, is_gone):
                return jsonify(engine.execute(user_input, g.user.name).to_dict())
        except Refused as e:
            return jsonify({"error": str(e)}), 429, {"Retry-After": str(RETRY_SECONDS)}
        except ClientGone:
            return Response(status=499)  # nobody reads it

    @app.get("/api/logs")
    def get_logs():
        limit = min(max(request.args.get("limit", 50, type=int), 1), 1000)
        if request.args.get("session", "true").lower() == "true":
            logs = engine.audit.get_session_logs(limit, visible_user())
        elif g.user.admin:
            logs = engine.audit.get_all_logs(limit)
        else:
            return jsonify({"error": "Only an administrator can read the whole log"}), 403
        return jsonify({"logs": logs, "count": len(logs)})

    @app.get("/api/stats")
    def get_stats():
        if not g.user.admin:
            return jsonify({"audit": engine.audit.stats_of(g.user.name)})
        return jsonify(
            {**engine.stats, "load": scheduler.stats, "no_control_groups": engine.no_control_groups}
        )

    @app.get("/api/policy")
    def get_policy():
        return jsonify(engine.policy.get_policy_summary())

    @app.get("/api/violations")
    def get_violations():
        return jsonify(engine.audit.get_violations_summary(visible_user()))

    return app


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--users", metavar="FILE", help="file with the users and the hashes of their tokens")
    parser.add_argument("--add-user", metavar="NAME", help="add NAME to the file, print a new token and exit")
    parser.add_argument("--admin", action="store_true", help="the added user sees the entries of everybody")
    parser.add_argument("--remove-user", metavar="NAME", help="remove NAME from the file and exit")
    parser.add_argument(
        "--require-control-groups",
        action="store_true",
        help="do not start if the memory of all runs together cannot be limited",
    )
    args = parser.parse_args()
    if (args.add_user or args.remove_user) and not args.users:
        parser.error("--add-user and --remove-user need --users FILE")
    try:
        if args.remove_user:
            remove_user(args.users, args.remove_user)
            return 0
        if args.add_user:
            print(add_user(args.users, args.add_user, args.admin))
            return 0
        users = load_users(args.users, os.environ.get("SANDBOX_DASHBOARD_TOKEN", ""))
        if users is None and not is_loopback(args.host):
            print(f"To listen on {args.host}, set SANDBOX_DASHBOARD_TOKEN or use --users.", file=sys.stderr)
            return 2
        require_isolation()
        app = create_app(users, args.require_control_groups)
    except UsersError as e:
        print(e, file=sys.stderr)
        return 2
    except (SandboxUnavailable, PolicyError) as e:
        print(e, file=sys.stderr)
        return 1
    reason = app.extensions["sandbox"].no_control_groups
    if reason:
        print(f"The memory of all runs together is not limited. {reason}", file=sys.stderr)
    print(f"Dashboard: http://{args.host}:{args.port}")
    app.run(host=args.host, port=args.port, threaded=True)
    return 0


def load_users(file: str | None, token: str) -> Users | None:
    if file and token:
        raise UsersError("Use either --users or SANDBOX_DASHBOARD_TOKEN, not both")
    if file:
        return Users.load(file)
    return Users.with_one_token(token) if token else None


if __name__ == "__main__":
    sys.exit(main())
