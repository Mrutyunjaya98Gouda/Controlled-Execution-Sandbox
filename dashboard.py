"""Web dashboard and REST API.

Whoever can reach the API can run code in the sandbox, so it listens on this
machine only. Any other address needs SANDBOX_DASHBOARD_TOKEN, which browsers ask
for as a password. Put it behind a reverse proxy with TLS.
"""

import argparse
import hmac
import os
import sys
import threading
from ipaddress import ip_address

from flask import Flask, Response, jsonify, render_template, request

from isolation import SandboxUnavailable, require_isolation
from sandbox_engine import SandboxEngine
from security_policy import PolicyError

MAX_PARALLEL_RUNS = 4
MIN_TOKEN_LENGTH = 32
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


def create_app(token: str = "") -> Flask:
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 64 * 1024
    engine = SandboxEngine()
    slots = threading.BoundedSemaphore(MAX_PARALLEL_RUNS)

    @app.before_request
    def check_access():
        if token:
            given = request.authorization
            secret = (given.password if given and given.type == "basic" else None) or (
                given.token if given and given.type == "bearer" else None
            )
            if not hmac.compare_digest((secret or "").encode(), token.encode()):
                return Response("Token required.", 401, {"WWW-Authenticate": 'Basic realm="sandbox"'})
            return None
        # Without a token, only pages on this machine may use the API. This stops
        # other websites that point their own name at 127.0.0.1.
        host = request.host.rsplit(":", 1)[0].strip("[]")
        if not is_loopback(host):
            return jsonify({"error": "Unknown host name"}), 403
        return None

    @app.after_request
    def security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = CONTENT_SECURITY_POLICY
        return response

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
        if not slots.acquire(blocking=False):
            return jsonify({"error": "Too many runs at the same time. Try again soon."}), 429
        try:
            return jsonify(engine.execute(user_input).to_dict())
        finally:
            slots.release()

    @app.get("/api/logs")
    def get_logs():
        limit = min(max(request.args.get("limit", 50, type=int), 1), 1000)
        if request.args.get("session", "true").lower() == "true":
            logs = engine.audit.get_session_logs(limit=limit)
        else:
            logs = engine.audit.get_all_logs(limit=limit)
        return jsonify({"logs": logs, "count": len(logs)})

    @app.get("/api/stats")
    def get_stats():
        return jsonify(engine.stats)

    @app.get("/api/policy")
    def get_policy():
        return jsonify(engine.policy.get_policy_summary())

    @app.get("/api/violations")
    def get_violations():
        return jsonify(engine.audit.get_violations_summary())

    return app


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5000)
    args = parser.parse_args()
    token = os.environ.get("SANDBOX_DASHBOARD_TOKEN", "")
    if not is_loopback(args.host) and len(token) < MIN_TOKEN_LENGTH:
        print(
            f"To listen on {args.host}, set SANDBOX_DASHBOARD_TOKEN to at least "
            f"{MIN_TOKEN_LENGTH} characters, for example: openssl rand -hex 32",
            file=sys.stderr,
        )
        return 2
    try:
        require_isolation()
        app = create_app(token)
    except (SandboxUnavailable, PolicyError) as e:
        print(e, file=sys.stderr)
        return 1
    print(f"Dashboard: http://{args.host}:{args.port}")
    app.run(host=args.host, port=args.port, threaded=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
