"""Web dashboard and REST API. server.py runs it.

Whoever can reach the API can run code in the sandbox. Without tokens, only programs and
pages on this machine may use it.
"""

import logging
import threading
import time
from ipaddress import ip_address

from flask import Flask, Response, g, jsonify, render_template, request

from controlled_sandbox.sandbox_engine import SandboxEngine
from controlled_sandbox.scheduler import ClientGone, Refused, Scheduler
from controlled_sandbox.users import User, Users

RETRY_SECONDS = 5
HEALTH_SECONDS = 10  # how long an answer of the health check is used again
log = logging.getLogger("controlled_sandbox")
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


class Health:
    """Runs a small program now and then, because a sandbox can break while the server goes on."""

    def __init__(self, engine: SandboxEngine):
        self._engine = engine
        self._lock = threading.Lock()
        self._checked, self._problem = 0.0, None

    def problem(self) -> str | None:
        with self._lock:  # many questions at once lead to one run
            if not self._checked or time.monotonic() - self._checked > HEALTH_SECONDS:
                before, self._problem = self._problem, self._engine.check()
                self._checked = time.monotonic()
                if self._problem and self._problem != before:
                    log.error("unhealthy", extra={"reason": self._problem})
            return self._problem


def create_app(users: Users | None = None, engine: SandboxEngine | None = None) -> Flask:
    """Without users, whoever reaches the app on this machine may use all of it."""
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 64 * 1024
    engine = engine or SandboxEngine()
    scheduler = Scheduler(engine.policy.load_limits)
    health = Health(engine)

    @app.before_request
    def check_access():
        if request.endpoint == "get_health":
            return None  # for monitoring, which has no token. It tells nothing but "ok"
        if users is not None:
            given = request.authorization
            secret = (given.password if given and given.type == "basic" else None) or (
                given.token if given and given.type == "bearer" else None
            )
            g.user = users.find(secret) if secret else None
            if g.user is None:
                if secret:
                    log.warning("wrong token", extra={"client": request.remote_addr})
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
        try:
            data = request.get_json(silent=True)
        except RecursionError:  # nested too deeply for the parser of JSON
            data = None
        user_input = data.get("input") if isinstance(data, dict) else None
        if not isinstance(user_input, str) or not user_input.strip():
            return jsonify({"error": "Send JSON with a non-empty 'input' text"}), 400
        try:
            with scheduler.place(g.user.name, is_gone):
                return jsonify(engine.execute(user_input, g.user.name).to_dict())
        except Refused as e:
            log.warning("refused", extra={"user": g.user.name, "reason": str(e)})
            return jsonify({"error": str(e)}), 429, {"Retry-After": str(RETRY_SECONDS)}
        except ClientGone:
            return Response(status=499)  # nobody reads it

    @app.get("/health")
    def get_health():
        healthy = health.problem() is None
        return jsonify({"status": "ok" if healthy else "failing"}), 200 if healthy else 503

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
