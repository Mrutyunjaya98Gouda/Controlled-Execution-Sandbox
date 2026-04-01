"""
Flask Web Dashboard Server
============================
Serves the real-time monitoring dashboard and exposes
REST API endpoints for execution, logs, and statistics.

Endpoints:
    GET  /                 — Dashboard UI
    POST /api/execute      — Submit input for sandboxed execution
    GET  /api/logs         — Retrieve audit logs
    GET  /api/stats        — Real-time statistics
    GET  /api/policy       — Active policy summary
"""

import os
import sys
import threading

# Add project root to path
sys.path.insert(0, os.path.dirname(__file__))

from flask import Flask, render_template, jsonify, request
from sandbox_engine import SandboxEngine

app = Flask(__name__,
            template_folder=os.path.join(os.path.dirname(__file__), "templates"),
            static_folder=os.path.join(os.path.dirname(__file__), "static"))

# Initialize the sandbox engine with a lock for thread safety
engine = SandboxEngine()
engine_lock = threading.Lock()


@app.route("/")
def index():
    """Serve the dashboard UI."""
    return render_template("dashboard.html")


@app.route("/api/execute", methods=["POST"])
def execute():
    """Execute user input in the sandbox."""
    data = request.get_json()
    if not data or "input" not in data:
        return jsonify({"error": "Missing 'input' field"}), 400

    user_input = data["input"]
    if not user_input.strip():
        return jsonify({"error": "Empty input"}), 400

    result = engine.execute(user_input)
    return jsonify(result.to_dict())


@app.route("/api/logs", methods=["GET"])
def get_logs():
    """Get audit log entries."""
    limit = request.args.get("limit", 50, type=int)
    session_only = request.args.get("session", "true").lower() == "true"

    if session_only:
        logs = engine.audit.get_session_logs(limit=limit)
    else:
        logs = engine.audit.get_all_logs(limit=limit)

    return jsonify({"logs": logs, "count": len(logs)})


@app.route("/api/stats", methods=["GET"])
def get_stats():
    """Get real-time sandbox statistics."""
    return jsonify(engine.stats)


@app.route("/api/policy", methods=["GET"])
def get_policy():
    """Get active security policy summary."""
    return jsonify(engine.policy.get_policy_summary())


@app.route("/api/violations", methods=["GET"])
def get_violations():
    """Get violations summary."""
    return jsonify(engine.audit.get_violations_summary())


if __name__ == "__main__":
    print("\n🔒 Controlled Execution Sandbox — Web Dashboard")
    print("   Starting on http://localhost:5000\n")
    app.run(host="0.0.0.0", port=5000, debug=False)
