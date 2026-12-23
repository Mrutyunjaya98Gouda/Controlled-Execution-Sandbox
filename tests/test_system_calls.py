"""The system call filter: what it decides, that programs still work, and that it knows every call.

A new kernel can bring new calls. The filter refuses them, but somebody should still look at
them. test_every_call_of_the_kernel_was_considered fails until that has happened. It reads the
headers of this machine's kernel. Every week, CI also gives it the tables of the newest Linux:

    LINUX_TABLES=folder python -m pytest tests/test_system_calls.py -k considered
"""

import json
import os
import platform
import re
import signal
import struct
import subprocess
from pathlib import Path

import pytest

from controlled_sandbox import isolation, seccomp_filter
from controlled_sandbox.isolation import run_command, run_unrestricted_python
from controlled_sandbox.resource_monitor import ResourceLimits
from controlled_sandbox.seccomp_filter import ALLOWED, REFUSED

ROOMY = ResourceLimits(max_memory_mb=400)
ALLOW, KILL, EPERM, ENOSYS = 0x7FFF0000, 0x80000000, 0x00050001, 0x00050026
ARCHITECTURES = {"x86_64": 0xC000003E, "aarch64": 0xC00000B7}


def decide(program: bytes, architecture: int, number: int, second_argument: int = 0) -> int:
    """Runs the filter the way the kernel does."""
    data = struct.pack("<iIQ6Q", number, architecture, 0, 0, second_argument, 0, 0, 0, 0)
    code = list(struct.iter_unpack("<HBBI", program))
    position = accumulator = 0
    while True:
        operation, jump_true, jump_false, k = code[position]
        position += 1
        if operation == 0x20:
            (accumulator,) = struct.unpack_from("<I", data, k)
        elif operation == 0x15:
            position += jump_true if accumulator == k else jump_false
        elif operation == 0x35:
            position += jump_true if accumulator >= k else jump_false
        elif operation == 0x06:
            return k
        else:
            raise AssertionError(f"unknown instruction {operation:#x}")


@pytest.mark.parametrize("machine", ARCHITECTURES)
def test_only_listed_calls_are_allowed(machine):
    program = seccomp_filter.build(machine)
    column = list(ARCHITECTURES).index(machine)
    listed = {n[column]: name for name, n in ALLOWED.items() if n[column] is not None}
    ioctl = ALLOWED["ioctl"][column]
    for number in range(1024):
        # The second argument is a harmless one: TCGETS for ioctl.
        decision = decide(program, ARCHITECTURES[machine], number, 0x5401 if number == ioctl else 0)
        expected = ALLOW if number in listed else EPERM if number < 424 else ENOSYS
        assert decision == expected, (number, listed.get(number))
    assert decide(program, ARCHITECTURES[machine], -1) in (ENOSYS, KILL)


@pytest.mark.parametrize("machine", ARCHITECTURES)
def test_other_ways_to_call_the_kernel_end_the_program(machine):
    program = seccomp_filter.build(machine)
    read = ALLOWED["read"][list(ARCHITECTURES).index(machine)]
    for architecture in (0x40000003, 0x40000028, *set(ARCHITECTURES.values()) - {ARCHITECTURES[machine]}):
        assert decide(program, architecture, read) == KILL  # 32 bits, or another processor
    if machine == "x86_64":
        assert decide(program, ARCHITECTURES[machine], 0x40000000 + read) == KILL  # x32


@pytest.mark.parametrize("machine", ARCHITECTURES)
def test_arguments_of_ioctl_and_fcntl(machine):
    program = seccomp_filter.build(machine)
    column = list(ARCHITECTURES).index(machine)

    def ask(name, argument):
        return decide(program, ARCHITECTURES[machine], ALLOWED[name][column], argument)

    # TIOCSTI types into a terminal, TIOCLINUX pastes into one, FIBMAP and SIOCGIFCONF reach drivers.
    for request in (0x5412, 0x541C, 1, 0x8912, 0):
        assert ask("ioctl", request) == EPERM
        assert ask("ioctl", request | 0x5401 << 32) == EPERM  # the kernel ignores the upper half
    assert ask("ioctl", 0x5401 | 1 << 32) == ALLOW
    assert ask("fcntl", 1031) == ask("fcntl", 1031 | 1 << 32) == EPERM
    assert ask("fcntl", 6) == ask("fcntl", 37) == EPERM
    assert ask("fcntl", 1) == ask("fcntl", 1032) == ALLOW


CALL_EVERYTHING = """
import ctypes, json, sys
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
answers = {{}}
for number in {numbers}:
    ctypes.set_errno(0)
    result = libc.syscall(ctypes.c_long(number), *[ctypes.c_long(-1)] * 6)
    answers[number] = [result, ctypes.get_errno()]
print(json.dumps(answers))
"""


# Since Linux 6.14, these pass every filter, because the kernel itself puts them into programs that
# somebody traces. Outside of that, they end the program with SIGILL. The test below shows it.
PASS_EVERY_FILTER = {"x86_64": {335: "uretprobe", 336: "uprobe"}, "aarch64": {}}[platform.machine()]


@pytest.mark.parametrize("number", PASS_EVERY_FILTER)
def test_calls_that_pass_the_filter_do_nothing(number):
    outcome = run_unrestricted_python(CALL_EVERYTHING.format(numbers=[number]), ROOMY)
    if outcome.returncode == 0:
        # An older kernel refuses it, and newer ones differ in which error they give.
        result, error = json.loads(outcome.stdout)[str(number)]
        assert result == -1 and error in (1, 6, 71), error  # EPERM, ENXIO, EPROTO
    else:
        assert outcome.returncode == 128 + signal.SIGILL


def test_the_kernel_refuses_every_other_call():
    """The same as above, but the real kernel decides."""
    column = list(ARCHITECTURES).index(platform.machine())
    allowed = {numbers[column] for numbers in ALLOWED.values()}
    numbers = [n for n in range(600) if n not in allowed and n not in PASS_EVERY_FILTER]
    limits = ResourceLimits(max_memory_mb=400, max_output_bytes=100_000)
    outcome = run_unrestricted_python(CALL_EVERYTHING.format(numbers=numbers), limits)
    assert outcome.returncode == 0, outcome
    answers = {int(n): answer for n, answer in json.loads(outcome.stdout).items()}
    assert list(answers) == numbers
    assert {n: a for n, a in answers.items() if a != [-1, 1 if n < 424 else 38]} == {}


# ---- Programs still work ----

COMMANDS = json.loads((Path(isolation.HERE) / "policy_config.json").read_text())["shell"]["allowed_commands"]
ARGUMENTS = {
    "echo": ["a"], "printf": ["%05d", "7"], "seq": ["3"], "expr": ["6", "*", "7"], "factor": ["360"],
    "basename": ["/a/b.c", ".c"], "dirname": ["/a/b"], "cat": ["/etc/passwd"], "head": ["-n1", "/etc/passwd"],
    "tail": ["-n1", "/etc/passwd"], "wc": ["-c", "/etc/passwd"], "sort": ["-r", "/etc/passwd"],
    "uniq": ["/etc/passwd"], "cut": ["-d:", "-f1", "/etc/passwd"], "tr": ["a", "b"], "rev": ["/etc/passwd"],
    "nl": ["/etc/passwd"], "ls": ["-la", "/etc"], "stat": ["/etc/passwd"], "file": ["/etc/passwd"],
    "md5sum": ["/etc/passwd"], "sha256sum": ["/etc/passwd"], "test": ["1", "=", "1"], "sleep": ["0"],
    "tac": ["/etc/passwd"], "fold": ["/etc/passwd"], "date": ["+%Z"], "cal": ["1", "2026"],
}  # fmt: skip


def test_every_allowed_command_works_with_the_filter(monkeypatch):
    """Compares each command with the same command in a sandbox without the filter."""
    results = {}
    isolation.require_isolation()
    allow_everything = seccomp_filter._instruction(0x06, ALLOW)
    for build in (seccomp_filter.build, lambda: allow_everything):
        monkeypatch.setattr(seccomp_filter, "build", build)
        for name in COMMANDS:
            try:
                outcome = run_command([name, *ARGUMENTS.get(name, [])], ROOMY)
            except FileNotFoundError:
                continue  # not installed here
            results.setdefault(name, []).append((outcome.returncode, outcome.stderr))
    assert len(results) > 15, results
    assert {name: r for name, r in results.items() if r[0] != r[1]} == {}


PYTHON_AT_WORK = """
import decimal, hashlib, json, mmap, os, random, select, signal, statistics, tempfile, time, zlib
assert json.loads(json.dumps({"a": [1.5, None]})) == {"a": [1.5, None]}
assert zlib.decompress(zlib.compress(b"x" * 10**6)) == b"x" * 10**6
hashlib.sha256(random.randbytes(1000)); statistics.mean([1, 2]); decimal.Decimal(2).sqrt()
time.sleep(0.001); time.strftime("%c")
signal.signal(signal.SIGALRM, lambda *_: print("alarm")); signal.setitimer(signal.ITIMER_REAL, 0.01); signal.pause()
read, write = os.pipe(); os.write(write, b"x"); assert select.select([read], [], [], 1)[0] == [read]
with tempfile.TemporaryDirectory(dir="/work") as folder:
    path = folder + "/f"
    with open(path, "wb") as f: f.write(b"abc" * 1000); os.fsync(f.fileno())
    os.rename(path, path + "2"); os.symlink("f2", path); os.utime(path); os.chmod(path, 0o600)
    with open(path, "r+b") as f, mmap.mmap(f.fileno(), 0) as m: m[:3] = b"xyz"; m.flush()
    assert open(path, "rb").read(4) == b"xyza" and os.stat(path).st_size == 3000
    assert sorted(os.listdir(folder)) == ["f", "f2"] and os.path.realpath(path) == path + "2"
os.cpu_count(); os.uname(); os.times(); os.getgroups(); os.urandom(8)
print("done")
"""


def test_ordinary_python_works_with_the_filter():
    limits = ResourceLimits(max_memory_mb=400, max_file_size=100_000)
    outcome = run_unrestricted_python(PYTHON_AT_WORK, limits)
    assert outcome.stdout == "alarm\ndone\n", outcome.stderr


# ---- Every call was considered ----


def _from_tables(folder: Path) -> dict[str, dict[str, int]]:
    """The tables in the source of Linux, which define the calls."""

    def read(file, kinds):
        rows = (line.split("#")[0].split() for line in (folder / file).read_text().splitlines())
        return {row[2]: int(row[0]) for row in rows if len(row) > 2 and row[1] in kinds}

    return {
        "x86_64": read("syscall_64.tbl", {"common", "64"}),
        # The kinds are from arch/arm64/kernel/Makefile.syscalls.
        "aarch64": read("syscall.tbl", {"common", "64", "renameat", "rlimit", "memfd_secret"}),
    }


def _from_headers() -> dict[str, dict[str, int]]:
    """The headers of this machine, which describe only its own architecture."""
    header = '#include <asm/unistd.h>\n'
    done = subprocess.run(["cc", "-E", "-dM", "-"], input=header, capture_output=True, text=True, check=True)
    values = dict(re.findall(r"^#define (__NR(?:3264)?_\w+) (\w+)$", done.stdout, re.MULTILINE))
    # Some are defined by the name of another one: __NR_newfstatat is __NR3264_fstatat.
    found = {
        name.removeprefix("__NR_"): values.get(value, value)
        for name, value in values.items()
        if name.startswith("__NR_")
    }
    ignored = {"syscalls", "arch_specific_syscall"}
    return {platform.machine(): {n: int(v) for n, v in found.items() if v.isdigit() and n not in ignored}}


def test_every_call_of_the_kernel_was_considered():
    folder = os.environ.get("LINUX_TABLES")
    if not folder and not Path("/usr/include/linux/unistd.h").exists():
        pytest.skip("needs the kernel's headers: apt install gcc linux-libc-dev")
    known = _from_tables(Path(folder)) if folder else _from_headers()
    for machine, calls in known.items():
        assert len(calls) > 250
        new = sorted(set(calls) - set(ALLOWED) - REFUSED)
        assert not new, f"Add each of these to ALLOWED or REFUSED in seccomp_filter.py: {new}"
        column = list(ARCHITECTURES).index(machine)
        wrong = {n: calls[n] for n in calls if n in ALLOWED and ALLOWED[n][column] != calls[n]}
        assert not wrong


def test_a_new_call_would_be_noticed(tmp_path, monkeypatch):
    rows = [f"{n} common call{n} sys_x" for n in range(300)]
    for file in ("syscall_64.tbl", "syscall.tbl"):
        (tmp_path / file).write_text("\n".join(rows))
    monkeypatch.setenv("LINUX_TABLES", str(tmp_path))
    with pytest.raises(AssertionError, match="Add each of these"):
        test_every_call_of_the_kernel_was_considered()
