import json
import os

import pytest

import dashboard
from sandbox_engine import SandboxEngine
from scheduler import LoadLimits
from users import Users, UsersError, add_user, remove_user


@pytest.fixture
def file(tmp_path):
    return tmp_path / "users.json"


@pytest.fixture
def tokens(file):
    return {name: add_user(file, name, admin=name == "boss") for name in ("alice", "bob", "boss")}


@pytest.fixture
def client(file, tokens):
    app = dashboard.create_app(Users.load(file)).test_client()

    def call(name, path, **kwargs):
        headers = {"Authorization": f"Bearer {tokens[name]}"}
        return (app.post if kwargs else app.get)(path, headers=headers, **kwargs)

    return call


def test_only_hashes_are_kept_and_only_the_owner_can_read_them(file, tokens):
    assert not any(token in file.read_text() for token in tokens.values())
    assert file.stat().st_mode & 0o077 == 0
    assert len(set(tokens.values())) == 3 and all(len(t) == 64 for t in tokens.values())


def test_users_see_only_their_own_entries(client):
    client("alice", "/api/execute", json={"input": "'from alice'"})
    client("alice", "/api/execute", json={"input": "import os"})
    client("bob", "/api/execute", json={"input": "'from bob'"})

    def seen(name):
        return [e["input_text"] for e in client(name, "/api/logs").json["logs"]]

    assert seen("alice") == ["'from alice'", "import os"]
    assert seen("bob") == ["'from bob'"]
    assert len(seen("boss")) == 3
    assert client("bob", "/api/violations").json["total_violations"] == 0
    assert client("alice", "/api/violations").json["total_violations"] > 0
    assert client("bob", "/api/logs?session=false").status_code == 403
    assert client("boss", "/api/logs?session=false").status_code == 200
    assert set(client("bob", "/api/stats").json) == {"audit"}
    assert client("bob", "/api/stats").json["audit"]["total_executions"] == 1
    assert client("boss", "/api/stats").json["audit"]["total_executions"] == 3


def test_a_withdrawn_or_replaced_token_stops_working_at_once(client, file, tokens):
    assert client("alice", "/api/stats").status_code == 200
    remove_user(file, "alice")
    assert client("alice", "/api/stats").status_code == 401
    new = add_user(file, "bob")
    assert client("bob", "/api/stats").status_code == 401
    tokens["bob"] = new
    assert client("bob", "/api/stats").status_code == 200
    file.write_text("{broken")
    assert client("boss", "/api/stats").status_code == 401
    file.unlink()
    assert client("boss", "/api/stats").status_code == 401


def test_a_busy_sandbox_says_so(monkeypatch, file, tokens):
    monkeypatch.setattr(
        SandboxEngine, "execute", lambda self, text, user: pytest.fail("there was no place for this run")
    )
    app = dashboard.create_app(Users.load(file))
    limits = LoadLimits(max_parallel_runs=1, max_waiting_runs=0)
    scheduler = next(c.cell_contents for c in app.view_functions["execute"].__closure__
                     if type(c.cell_contents).__name__ == "Scheduler")  # fmt: skip
    scheduler.limits = limits
    with scheduler.place("bob"):
        reply = app.test_client().post(
            "/api/execute", json={"input": "1"}, headers={"Authorization": f"Bearer {tokens['alice']}"}
        )
    assert reply.status_code == 429 and reply.headers["Retry-After"]


GOOD = {"token_sha256": "0" * 64, "admin": False}


@pytest.mark.parametrize(
    "content",
    ["", "[]", "{}", "5", '{"a": 1}', json.dumps({"A B": GOOD}), json.dumps({"a": {**GOOD, "admin": "no"}}),
     json.dumps({"a": {"token_sha256": "0" * 64}}), json.dumps({"a": {**GOOD, "token_sha256": "x"}}),
     json.dumps({"a": {**GOOD, "role": "x"}}), json.dumps({"a": GOOD, "b": GOOD}), "[" * 100_000],
)  # fmt: skip
def test_a_wrong_file_lets_nobody_in(content, file):
    file.write_text(content)
    file.chmod(0o600)
    with pytest.raises(UsersError):
        Users.load(file)


def test_a_file_that_others_can_change_is_refused(file, tokens):
    file.chmod(0o666)
    with pytest.raises(UsersError, match="can change it"):
        Users.load(file)


def test_a_failed_change_keeps_the_old_file(file, tokens, monkeypatch):
    before = file.read_text()

    def fail(*args):
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", fail)
    with pytest.raises(OSError):
        add_user(file, "carol")
    assert file.read_text() == before
    assert os.listdir(file.parent) == [file.name]


@pytest.mark.parametrize("name", ["", "Alice", "a b", "-a", "a" * 33, "a\n", "../a"])
def test_names_are_simple(name, file):
    with pytest.raises(UsersError):
        add_user(file, name)


def test_the_command_line(file, monkeypatch, capsys):
    def call(*arguments):
        monkeypatch.setattr("sys.argv", ["dashboard.py", *arguments])
        return dashboard.main()

    assert call("--users", str(file), "--add-user", "alice") == 0
    token = capsys.readouterr().out.strip()
    assert Users.load(file).find(token).name == "alice"
    assert call("--users", str(file), "--remove-user", "bob") == 2
    assert call("--users", str(file), "--remove-user", "alice") == 0
    assert call("--users", str(file)) == 2  # no users left
    monkeypatch.setenv("SANDBOX_DASHBOARD_TOKEN", "t" * 32)
    assert call("--users", str(file)) == 2  # both
    with pytest.raises(SystemExit):
        call("--add-user", "alice")
