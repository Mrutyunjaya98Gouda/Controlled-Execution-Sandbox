"""Runs the dashboard under waitress, an application server in Python.

One process with threads, because the queue, the numbers and the control groups belong to one
process. A thread is held by each request that runs or waits, and a few more answer the rest.
"""

import json
import logging
import os
import secrets
import signal
import socket
import sys
from ipaddress import ip_address

import waitress

from controlled_sandbox.dashboard import create_app, is_loopback, log
from controlled_sandbox.sandbox_engine import SandboxEngine
from controlled_sandbox.users import Users, UsersError

OTHER_THREADS = 4
MAX_CONNECTIONS = 200


class JsonLines(logging.Formatter):
    """One JSON object for each message."""

    STANDARD = set(vars(logging.makeLogRecord({})))

    def format(self, record: logging.LogRecord) -> str:
        entry = {"time": self.formatTime(record), "level": record.levelname, "message": record.getMessage()}
        entry |= {k: v for k, v in vars(record).items() if k not in self.STANDARD}
        if record.exc_info:
            entry["error"] = self.formatException(record.exc_info)
        return json.dumps(entry, default=str)


def notify_systemd(message: str) -> None:
    """Tell systemd that the service is ready. Does nothing elsewhere."""
    address = os.environ.get("NOTIFY_SOCKET")
    if address:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.sendto(message.encode(), address.replace("@", "\0", 1) if address[0] == "@" else address)


def load_users(file: str | None, token: str, no_token: bool) -> Users | None:
    """Who may use the server. None means everybody on this machine."""
    if bool(file) + bool(token) + no_token > 1:
        raise UsersError("Use only one of --users, SANDBOX_DASHBOARD_TOKEN and --no-token")
    if file:
        return Users.load(file)
    if no_token:
        return None
    if not token:
        token = secrets.token_hex(32)
        print(f"Token for this start, which the browser asks for as a password: {token}", flush=True)
    return Users.with_one_token(token)


def _stop(signal_number, frame):
    raise SystemExit(0)


def serve(host: str, port: int, users: Users | None, engine: SandboxEngine) -> None:
    """Serve until SIGTERM or Ctrl+C. Runs in progress are stopped then, which the log shows."""
    if users is None and not is_loopback(host):
        raise UsersError(f"--no-token is only possible on this machine, not on {host}")
    limits = engine.policy.load_limits
    server = waitress.create_server(
        create_app(users, engine),
        host=host,
        port=port,
        threads=limits.max_parallel_runs + limits.max_waiting_runs + OTHER_THREADS,
        connection_limit=MAX_CONNECTIONS,
        max_request_body_size=64 * 1024,
        max_request_header_size=16 * 1024,
        channel_timeout=30,
        channel_request_lookahead=1,  # notices when a waiting client goes away
        ident=None,
    )
    signal.signal(signal.SIGTERM, _stop)
    notify_systemd("READY=1")
    if port == 0:  # the system has chosen one
        port = server.effective_port
    shown = f"[{host}]" if ":" in host and ip_address(host).version == 6 else host
    log.info("ready", extra={"url": f"http://{shown}:{port}", "all_runs_limited": not engine.no_control_groups})
    try:
        server.run()
    finally:
        notify_systemd("STOPPING=1")
        log.info("stopped")


def log_to_stderr() -> None:
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(JsonLines())
    logging.basicConfig(level=logging.INFO, handlers=[handler])
    logging.getLogger("waitress.queue").setLevel(logging.ERROR)  # says that threads are busy, which is normal
