"""The command line, and the server as a real process that real clients talk to."""

import http.client
import json
import re
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from controlled_sandbox import __version__, isolation
from controlled_sandbox.cli import main
from controlled_sandbox.security_policy import SecurityPolicy
from controlled_sandbox.server import load_users
from controlled_sandbox.users import Users

COMMAND = [sys.executable, "-m", "controlled_sandbox"]
ROOT = isolation.HERE.parent


def policy(folder, **load_limits):
    config = json.loads(Path(SecurityPolicy.DEFAULT_CONFIG_PATH).read_text())
    config["load_limits"].update(load_limits)
    config["python"]["allowed_modules"].append("time")
    file = folder / "policy.json"
    file.write_text(json.dumps(config))
    return str(file)


class Server:
    def __init__(self, folder, *arguments, **load_limits):
        self.log = folder / "log"
        self.audit = self.log / "audit_log.jsonl"
        self.errors = open(folder / "stderr", "w+")
        self.process = subprocess.Popen(
            [*COMMAND, "--log-dir", str(self.log), "--policy", policy(folder, **load_limits),
             "serve", "--port", "0", *(arguments or ["--no-token"])],
            cwd=ROOT, stderr=self.errors,
        )  # fmt: skip
        deadline = time.monotonic() + 30
        while not (ready := [m for m in self.messages() if m["message"] == "ready"]):
            assert self.process.poll() is None and time.monotonic() < deadline, self.messages()
            time.sleep(0.02)
        self.port = int(ready[0]["url"].rsplit(":", 1)[1])

    def messages(self):
        text = Path(self.errors.name).read_text()
        return [json.loads(line) for line in text.splitlines(keepends=True) if line.endswith("\n")]

    def ask(self, method, path, body=None, **headers):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        if body is not None:
            body = json.dumps(body)
            headers["Content-Type"] = "application/json"
        connection.request(method, path, body, headers)
        reply = connection.getresponse()
        text = reply.read()
        connection.close()
        return reply.status, json.loads(text) if "json" in reply.headers["Content-Type"] else text

    def run(self, code):
        return self.ask("POST", "/api/execute", {"input": code})

    def entries(self):
        return [json.loads(line) for line in self.audit.read_text().splitlines()]

    def close(self):
        self.process.kill()
        self.process.wait()
        self.errors.close()


@pytest.fixture
def start(tmp_path):
    servers = []

    def start(*arguments, **load_limits):
        servers.append(Server(tmp_path, *arguments, **load_limits))
        return servers[-1]

    yield start
    for server in servers:
        server.close()


def until(condition, seconds=10):
    deadline = time.monotonic() + seconds
    while not (found := condition()):
        assert time.monotonic() < deadline
        time.sleep(0.02)
    return found


def test_the_server_works_and_stops_when_asked(start):
    server = start()
    assert server.ask("GET", "/health") == (200, {"status": "ok"})
    status, reply = server.run("6 * 7")
    assert (status, reply["output"]) == (200, "42")
    assert b"<title>" in server.ask("GET", "/")[1]
    first, last = server.entries()
    assert (first["event_type"], last["event_type"]) == ("START", "EXECUTION")
    assert first["run_id"] == last["run_id"] and last["execution_result"] == "42"
    server.process.send_signal(signal.SIGTERM)
    assert server.process.wait(10) == 0
    assert server.messages()[-1]["message"] == "stopped"


def test_many_clients_wait_for_their_turn(start):
    """Eight runs of 0.3 s for one user, of whom two may run at a time."""
    server = start()
    replies = []
    threads = [
        threading.Thread(target=lambda n=n: replies.append(server.run(f"import time; time.sleep(0.3); print({n})")))
        for n in range(8)
    ]  # fmt: skip
    started = time.monotonic()
    for t in threads:
        t.start()
    until(lambda: server.ask("GET", "/api/stats")[1]["load"]["waiting"] == 6)  # other pages still answer
    for t in threads:
        t.join()
    assert time.monotonic() - started > 1.1
    assert sorted(r["output"] for _, r in replies) == [str(n) for n in range(8)]


def test_too_many_clients_are_refused(start):
    server = start(max_waiting_runs_per_user=1, max_parallel_runs_per_user=1)
    replies = []
    threads = [
        threading.Thread(target=lambda: replies.append(server.run("import time; time.sleep(1)"))) for _ in range(5)
    ]  # fmt: skip
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(status for status, _ in replies) == [200, 200, 429, 429, 429]
    assert sum(m["message"] == "refused" for m in server.messages()) == 3


def test_a_client_that_leaves_the_queue_is_forgotten(start):
    server = start(max_parallel_runs_per_user=1)
    body = json.dumps({"input": "import time; time.sleep(3)"}).encode()
    request = (
        b"POST /api/execute HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n"
        b"Content-Length: %d\r\n\r\n%s" % (len(body), body)
    )
    clients = [socket.create_connection(("127.0.0.1", server.port)) for _ in range(3)]
    for client in clients:
        client.sendall(request)
    until(lambda: server.ask("GET", "/api/stats")[1]["load"] == {"running": 1, "waiting": 2})
    for client in clients:
        client.close()
    until(lambda: server.ask("GET", "/api/stats")[1]["load"] == {"running": 0, "waiting": 0})
    assert [e["event_type"] for e in server.entries()] == ["START", "EXECUTION"]


def run_and_lose(server):
    with pytest.raises((OSError, http.client.HTTPException)):
        server.run("import time; time.sleep(8)")


def test_a_killed_server_leaves_a_trace_and_can_start_again(start, tmp_path):
    server = start()
    threading.Thread(target=run_and_lose, args=(server,)).start()
    until(lambda: server.audit.exists() and server.entries())
    server.process.send_signal(signal.SIGKILL)
    server.process.wait()
    assert [e["event_type"] for e in server.entries()] == ["START"]
    server = start()
    assert server.run("1 + 1")[1]["output"] == "2"
    assert [e["event_type"] for e in server.entries()] == ["START", "START", "EXECUTION"]


def test_no_log_no_run(start):
    server = start()
    assert server.run("1")[1]["success"]
    server.audit.unlink()
    server.audit.mkdir()  # as if the disk refused to write
    status, reply = server.run("2")
    assert status == 200 and not reply["success"]
    assert reply["violations"] == ["LOG_UNAVAILABLE"] and "output" not in reply


def test_the_health_check_notices_a_broken_log(start):
    server = start()
    server.audit.mkdir()
    assert server.ask("GET", "/health") == (503, {"status": "failing"})
    assert any(m["message"] == "unhealthy" for m in server.messages())


def test_large_and_strange_requests(start):
    server = start()
    assert server.run("x" * 70_000)[0] == 413
    for raw in (b"\0" * 100 + b"\r\n\r\n", b"GET / HTTP/1.1\r\nA: " + b"x" * 20_000 + b"\r\n\r\n"):
        with socket.create_connection(("127.0.0.1", server.port), 10) as s:
            s.sendall(raw)
            assert s.recv(100).startswith((b"HTTP/1.0 4", b"HTTP/1.1 4"))
    assert server.run("1")[0] == 200


def test_tokens_from_a_file(start, tmp_path, capsys):
    users = str(tmp_path / "users.json")
    assert main(["user", "add", "alice", "--users", users]) == 0
    token = capsys.readouterr().out.strip()
    assert Users.load(users).find(token).name == "alice"
    server = start("--users", users)
    assert server.ask("GET", "/api/stats")[0] == 401
    assert server.ask("GET", "/api/stats", Authorization="Bearer wrong")[0] == 401
    assert server.ask("GET", "/api/stats", Authorization=f"Bearer {token}")[0] == 200
    assert server.ask("GET", "/health")[0] == 200  # for monitoring
    assert token not in json.dumps(server.messages())
    assert main(["user", "remove", "bob", "--users", users]) == 2
    assert main(["user", "remove", "alice", "--users", users]) == 0
    assert server.ask("GET", "/api/stats", Authorization=f"Bearer {token}")[0] == 401


def test_it_always_asks_for_a_token_unless_told_otherwise(monkeypatch, capsys):
    assert main(["serve", "--host", "0.0.0.0", "--no-token"]) == 2
    assert "only possible on this machine" in capsys.readouterr().err
    assert main(["serve", "--no-token", "--users", "file"]) == 2
    monkeypatch.setenv("SANDBOX_DASHBOARD_TOKEN", "short")
    assert main(["serve"]) == 2
    monkeypatch.setenv("SANDBOX_DASHBOARD_TOKEN", "t" * 32)
    assert main(["serve", "--users", "file"]) == 2
    made = load_users(None, "", False)
    token = capsys.readouterr().out.split()[-1]
    assert len(token) == 64 and made.find(token).admin


def test_it_does_not_start_with_a_wrong_policy_or_log(capsys, tmp_path):
    for command in (["serve"], ["check"], ["run", "1"], []):
        assert main(["--policy", str(tmp_path / "missing.json"), *command]) == 2
        assert "missing.json" in capsys.readouterr().err
    (tmp_path / "file").touch()
    assert main(["--log-dir", str(tmp_path / "file"), "run", "1"]) == 2


# ---- Command line ----


def command(*arguments, **options):
    return subprocess.run([*COMMAND, *arguments], cwd=ROOT, capture_output=True, text=True, timeout=60, **options)


def test_run_prints_the_output_and_sets_the_status():
    done = command("run", "print(6 * 7)")
    assert (done.returncode, done.stdout, done.stderr) == (0, "42\n", "")
    done = command("run", "import os")
    assert done.returncode == 1 and not done.stdout and "module 'os'" in done.stderr
    done = command("run", "-", input="x = 1\nprint(x)\n1/0")
    assert done.returncode == 1 and done.stdout == "1\n" and "ZeroDivisionError" in done.stderr
    assert json.loads(command("run", "--json", "2 + 2").stdout)["output"] == "4"
    assert "\x1b" not in command("run", "print(chr(27))").stdout


def test_check_and_version():
    done = command("check")
    assert done.returncode == 0 and re.search(r"Isolation: +works", done.stdout)
    assert command("--version").stdout.strip() == __version__


def test_the_prompt():
    done = command(input="2 + 40\n/policy\n/status\n/logs\n/quit\n")
    assert done.returncode == 0 and "42" in done.stdout and "All runs together" in done.stdout
