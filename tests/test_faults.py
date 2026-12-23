"""What happens when the disk is full, when something is missing, and when files are damaged."""

import json
import logging
import os
import socket
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

from controlled_sandbox.audit_logger import AuditLogger, LogUnavailable, default_folder
from controlled_sandbox.sandbox_engine import SandboxEngine
from controlled_sandbox.server import JsonLines, load_users, notify_systemd
from controlled_sandbox.users import UsersError


@pytest.fixture
def small_disk(tmp_path):
    """A real file system of 256 KB."""
    if os.geteuid() != 0:
        pytest.skip("only root can mount a file system")
    folder = tmp_path / "disk"
    folder.mkdir()
    subprocess.run(["mount", "-t", "tmpfs", "-o", "size=256k", "tmpfs", folder], check=True)
    yield folder
    subprocess.run(["umount", folder], check=True)


def test_a_full_disk_stops_new_runs_and_damages_no_entry(small_disk):
    log = AuditLogger(str(small_disk))
    with pytest.raises(LogUnavailable):
        for n in range(10_000):
            log.log_start(str(n), "a", "x" * 400)
    entries = [json.loads(line) for line in open(log.log_file)]
    assert [e["run_id"] for e in entries] == [str(n) for n in range(len(entries))] and len(entries) > 100
    assert "less than 1 MB" in SandboxEngine(log_dir=str(small_disk)).check()
    result = SandboxEngine(log_dir=str(small_disk)).execute("#" + "x" * 600)
    assert result.violations == ["LOG_UNAVAILABLE"] and result.output is None
    Path(small_disk, "audit_log.jsonl").write_text("")
    assert SandboxEngine(log_dir=str(small_disk)).execute("1").success


def test_a_partly_written_entry_is_taken_back(tmp_path, monkeypatch):
    log = AuditLogger(str(tmp_path))
    log.log_start("1", "a", "x")
    before = Path(log.log_file).read_bytes()

    class HalfWritten:
        def __init__(self, file):
            self.file = file

        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.file.close()

        def __getattr__(self, name):
            return getattr(self.file, name)

        def write(self, line):
            return self.file.write(line[: len(line) // 2])

    monkeypatch.setitem(AuditLogger._write.__globals__, "open", lambda *a, **k: HalfWritten(open(*a, **k)))
    with pytest.raises(LogUnavailable, match="full"):
        log.log_start("2", "a", "x")
    assert Path(log.log_file).read_bytes() == before


def test_a_result_that_cannot_be_logged_is_still_given(tmp_path, monkeypatch, capsys):
    engine = SandboxEngine(log_dir=str(tmp_path))
    real, calls = AuditLogger._write, []

    def fail_on_the_second(self, entry):
        calls.append(entry)
        if len(calls) == 2:
            raise LogUnavailable("full")
        real(self, entry)

    monkeypatch.setattr(AuditLogger, "_write", fail_on_the_second)
    assert engine.execute("2 + 2").output == "4"
    assert "could not be logged" in capsys.readouterr().err


def test_a_damaged_log_can_be_read(tmp_path):
    log = AuditLogger(str(tmp_path))
    log.log_start("1", "a", "x")
    with open(log.log_file, "ab") as f:
        f.write(b'{"half": \n\xff\xfe\n[]\n')
    log.log_start("2", "a", "x")
    assert [e["run_id"] for e in log.get_all_logs()] == ["1", "2"]


def test_a_start_is_in_the_log_but_is_not_counted_as_a_run(tmp_path):
    engine = SandboxEngine(log_dir=str(tmp_path))
    engine.execute("1")
    engine.execute("import os")
    assert [e["event_type"] for e in engine.audit.get_all_logs()] == ["START", "EXECUTION", "BLOCK"]
    assert engine.audit.stats["total_executions"] == 2


def test_where_the_log_is(monkeypatch):
    monkeypatch.setenv("STATE_DIRECTORY", "/var/lib/x")
    assert default_folder() == "/var/lib/x"
    monkeypatch.delenv("STATE_DIRECTORY")
    monkeypatch.setenv("XDG_STATE_HOME", "/y")
    assert default_folder() == "/y/controlled-sandbox"
    monkeypatch.delenv("XDG_STATE_HOME")
    assert default_folder().endswith("/.local/state/controlled-sandbox")


def test_messages_are_json_with_the_error():
    try:
        raise ValueError("a\nb")
    except ValueError:
        record = logging.makeLogRecord({"msg": "failed", "exc_info": sys.exc_info(), "run_id": "7"})
    line = JsonLines().format(record)
    assert "\n" not in line and json.loads(line)["run_id"] == "7" and "ValueError: a" in json.loads(line)["error"]


@pytest.mark.parametrize("abstract", [False, True])
def test_systemd_hears_that_the_service_is_ready(abstract, tmp_path, monkeypatch):
    name = f"@{uuid.uuid4().hex}" if abstract else str(tmp_path / "s")
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
        s.bind(name.replace("@", "\0"))
        s.settimeout(5)
        monkeypatch.setenv("NOTIFY_SOCKET", name)
        notify_systemd("READY=1")
        assert s.recv(100) == b"READY=1"


def test_one_way_to_log_in_only(tmp_path):
    with pytest.raises(UsersError, match="only one"):
        load_users(str(tmp_path / "users"), "token", False)
    assert load_users(None, "", True) is None
