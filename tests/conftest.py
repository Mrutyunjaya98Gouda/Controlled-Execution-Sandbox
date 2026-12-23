import contextlib
import os
import socket
import subprocess

from pathlib import Path

import pytest


@pytest.fixture(scope="session", autouse=True)
def own_log_folder(tmp_path_factory):
    """Tests must not write into the log of the person who runs them."""
    os.environ["XDG_STATE_HOME"] = str(tmp_path_factory.mktemp("state"))


@pytest.fixture(scope="session")
def host(tmp_path_factory):
    """Things on the host that an attack may try to reach."""
    folder = tmp_path_factory.mktemp("host")
    secret = folder / "secret.txt"
    secret.write_text("host secret")
    server = socket.create_server(("127.0.0.1", 0))
    victim = subprocess.Popen(["sleep", "600"])
    os.environ["SANDBOX_TEST_SECRET"] = "1"
    yield {
        "secret": str(secret),
        "folder": str(folder),
        "port": server.getsockname()[1],
        "pid": victim.pid,
    }
    del os.environ["SANDBOX_TEST_SECRET"]
    victim.kill()
    victim.wait()
    server.close()


def commands_with(text):
    """The commands of all processes that contain the text. ps can cut off long ones."""
    found = []
    for process in Path("/proc").glob("[0-9]*"):
        with contextlib.suppress(OSError):
            command = (process / "cmdline").read_text(errors="replace").replace("\0", " ")
            found += [command] if text in command else []
    return found
