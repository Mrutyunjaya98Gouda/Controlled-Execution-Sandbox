import contextlib
import fcntl
import os
import random
import socket
import struct
import subprocess
import threading
import time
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
        "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
    }
    del os.environ["SANDBOX_TEST_SECRET"]
    victim.kill()
    victim.wait()
    server.close()


LOCKS = {
    "flock": "fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)",
    "lockf": "fcntl.lockf(f, fcntl.LOCK_SH | fcntl.LOCK_NB)",
}


def is_locked(file):
    """Whether another process has a lock of either kind on the file."""
    with open(file) as f:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        # type, start point, start, length and process of a lock that is only asked about
        found = fcntl.fcntl(f, fcntl.F_GETLK, struct.pack("hhqqi", fcntl.F_WRLCK, 0, 0, 0, 0))
        return struct.unpack_from("h", found)[0] != fcntl.F_UNLCK


def lock_seen_on_the_host(lock, run):
    """Take a lock on a library of the host in a program, and look at it from the host meanwhile."""
    # A different one each time, because tests that run in parallel would see each other's locks.
    library = Path(threading.__file__).parent.rglob("*.py")
    file = str(random.choice([f for f in library if "-packages" not in str(f)]))  # which are not inside
    code = f"import fcntl, time\nf = open({file!r})\ntry: {lock}\nfinally: time.sleep(2)"
    program = threading.Thread(target=run, args=(code,))
    program.start()
    seen = False
    while program.is_alive():
        seen = seen or is_locked(file)
        time.sleep(0.02)
    return seen


def commands_with(text):
    """The commands of all processes that contain the text. ps can cut off long ones."""
    found = []
    for process in Path("/proc").glob("[0-9]*"):
        with contextlib.suppress(OSError):
            command = (process / "cmdline").read_text(errors="replace").replace("\0", " ")
            found += [command] if text in command else []
    return found
