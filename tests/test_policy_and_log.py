"""The policy fails closed, the log is private and bounded, and the terminal is not controlled."""

import json
import threading
from pathlib import Path

import pytest

from controlled_sandbox import shell
from controlled_sandbox.audit_logger import AuditLogger
from controlled_sandbox.sandbox_engine import SandboxEngine
from controlled_sandbox.security_policy import PolicyError, SecurityPolicy

POLICY = Path(SecurityPolicy.DEFAULT_CONFIG_PATH)


def change(config, path, value):
    *parents, last = path
    for key in parents:
        config = config[key]
    if value is None:
        del config[last]
    else:
        config[last] = value


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (["python"], None),
        (["shell", "allowed_commands"], None),
        (["shell", "allowed_commands"], "echo"),
        (["resource_limits", "max_memory_mb"], -1),
        (["resource_limits", "max_cpu_time_seconds"], "5"),
        (["resource_limits", "max_memory"], 64),
        (["dangerous_patterns", 0, "pattern"], "("),
        (["dangerous_patterns", 0, "severity"], "HIGH"),
    ],
)
def test_a_wrong_policy_is_refused(path, value, tmp_path):
    config = json.loads(POLICY.read_text())
    change(config, path, value)
    file = tmp_path / "policy.json"
    file.write_text(json.dumps(config))
    with pytest.raises(PolicyError):
        SandboxEngine(str(file))


def test_a_missing_or_broken_policy_is_refused(tmp_path):
    with pytest.raises(PolicyError):
        SecurityPolicy(str(tmp_path / "missing.json"))
    (tmp_path / "broken.json").write_text('{"python": ')
    with pytest.raises(PolicyError):
        SecurityPolicy(str(tmp_path / "broken.json"))


def test_an_empty_list_of_commands_allows_none(tmp_path):
    config = json.loads(POLICY.read_text())
    config["shell"]["allowed_commands"] = []
    (tmp_path / "policy.json").write_text(json.dumps(config))
    assert not SecurityPolicy(str(tmp_path / "policy.json")).evaluate_shell("echo a").allowed


def add(log, text):
    log.log_execution(input_text=text, input_type="x", verdict="ALLOWED", severity="INFO")


def test_only_the_owner_can_read_the_log(tmp_path):
    log = AuditLogger(str(tmp_path / "logs"))
    add(log, "secret")
    for file in (log.log_file, log.export_session()):
        assert Path(file).stat().st_mode & 0o077 == 0
    assert (tmp_path / "logs").stat().st_mode & 0o077 == 0


def test_the_log_is_bounded(tmp_path):
    log = AuditLogger(str(tmp_path), max_entries=5, max_bytes=2000)
    for n in range(50):
        add(log, str(n))
    assert [e["input_text"] for e in log.get_session_logs()] == ["45", "46", "47", "48", "49"]
    assert log.stats["total_executions"] == 50
    files = list(tmp_path.iterdir())
    assert len(files) == 2 and all(f.stat().st_size < 3000 for f in files)


def test_parallel_entries_stay_whole(tmp_path):
    log = AuditLogger(str(tmp_path))
    threads = [
        threading.Thread(target=lambda: [add(log, "x" * 500) for _ in range(50)]) for _ in range(8)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    lines = Path(log.log_file).read_text().splitlines()
    assert len([json.loads(line) for line in lines]) == 400 == log.stats["total_executions"]


@pytest.mark.parametrize(
    "code", ["print(chr(27) + ']52;c;aGk=' + chr(7))", "raise ValueError(chr(27) + '[2J')", "print(chr(0x202e))"]
)
def test_a_program_cannot_control_the_terminal(code, capsys):
    cli = shell.SandboxCLI()
    capsys.readouterr()
    cli._execute_and_display(code)
    shown = capsys.readouterr().out
    assert "\x1b]" not in shown and "\x1b[2J" not in shown and "\x07" not in shown and "\u202e" not in shown
    assert "\\x1b" in shown or "\\u202e" in shown
