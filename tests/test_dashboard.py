import base64
import re

import pytest

import dashboard
from security_policy import SecurityPolicy

TOKEN = "t" * 32
RUN = {"json": {"input": "2 + 2"}}


@pytest.fixture(scope="module")
def local():
    return dashboard.create_app().test_client()


@pytest.fixture(scope="module")
def remote():
    return dashboard.create_app(TOKEN).test_client()


def test_a_run_reports_real_usage(local):
    reply = local.post("/api/execute", json={"input": "sum(range(3_000_000))"})
    assert reply.status_code == 200 and reply.json["output"] == "4499998500000"
    assert reply.json["resource_usage"]["cpu_time_seconds"] > 0.01


def test_bad_requests(local):
    for body in ({}, {"input": ""}, {"input": 5}, []):
        assert local.post("/api/execute", json=body).status_code == 400
    # What a form on another website could send.
    assert local.post("/api/execute", data='{"input": "2"}', content_type="text/plain").status_code == 400
    assert local.post("/api/execute", json={"input": "x" * 70_000}).status_code in (400, 413)


def test_other_host_names_are_refused_without_a_token(local):
    assert local.post("/api/execute", headers={"Host": "evil.example"}, **RUN).status_code == 403
    assert local.post("/api/execute", headers={"Host": "127.0.0.1.evil.example"}, **RUN).status_code == 403
    for host in ("127.0.0.1:5000", "localhost:5000", "[::1]:5000"):
        assert local.get("/api/stats", headers={"Host": host}).status_code == 200


def test_a_token_protects_every_page(remote):
    basic = base64.b64encode(f"any:{TOKEN}".encode()).decode()
    for path in ("/", "/api/logs", "/api/stats", "/api/policy", "/api/violations", "/static/dashboard.js"):
        assert remote.get(path).status_code == 401
        assert remote.get(path, headers={"Authorization": "Bearer wrong"}).status_code == 401
        assert remote.get(path, headers={"Authorization": f"Bearer {TOKEN}"}).status_code == 200
        assert remote.get(path, headers={"Authorization": f"Basic {basic}"}).status_code == 200


def test_it_does_not_start_on_the_network_without_a_strong_token(monkeypatch, capsys):
    for token in ("", "short"):
        monkeypatch.setenv("SANDBOX_DASHBOARD_TOKEN", token)
        monkeypatch.setattr("sys.argv", ["dashboard.py", "--host", "0.0.0.0"])
        assert dashboard.main() == 2
    assert "SANDBOX_DASHBOARD_TOKEN" in capsys.readouterr().err


def test_too_many_parallel_runs(monkeypatch):
    monkeypatch.setattr(dashboard, "MAX_PARALLEL_RUNS", 0)
    assert dashboard.create_app().test_client().post("/api/execute", **RUN).status_code == 429


def test_untrusted_text_cannot_run_as_a_script(local):
    policy = local.get("/").headers["Content-Security-Policy"]
    assert "default-src 'none'" in policy and "script-src 'self';" in policy
    # The policy only helps if the page needs no exception from it.
    page = local.get("/").text + local.get("/static/dashboard.js").text
    assert not re.search(r"\son\w+=[\"']", page)
    assert "//" not in re.sub(r"^\s*//.*", "", local.get("/").text, flags=re.MULTILINE)


@pytest.mark.parametrize(
    "text",
    ["-" * 9000 + "1", "a" + ".b" * 4900, "'\ud800'", "!echo \ud800"],
    ids=["minus", "attributes", "half a pair", "half a pair in a command"],
)
def test_input_that_breaks_the_checks_gets_an_answer_and_is_logged(local, text):
    before = local.get("/api/stats").json["audit"]["total_executions"]
    reply = local.post("/api/execute", json={"input": text})
    assert reply.status_code == 200 and not reply.json["success"]
    assert local.get("/api/stats").json["audit"]["total_executions"] == before + 1


def test_it_does_not_start_with_a_wrong_policy(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(SecurityPolicy, "DEFAULT_CONFIG_PATH", str(tmp_path / "missing.json"))
    monkeypatch.setattr("sys.argv", ["dashboard.py"])
    assert dashboard.main() == 1
    assert "missing.json" in capsys.readouterr().err
