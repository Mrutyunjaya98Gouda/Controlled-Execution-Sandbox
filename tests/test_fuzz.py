"""Random and hostile input for everything that reads input outside the sandbox.

FUZZ_SECONDS sets how long each target runs. CI uses more time once a week.
"""

import json
import os
import random
import time
import unicodedata
from collections import Counter

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from benchmarks.attacks import ATTACKS, DISGUISED
from controlled_sandbox import isolation
from controlled_sandbox.isolation import SandboxOutcome, run_unrestricted_python
from controlled_sandbox.resource_monitor import ResourceLimits, ResourceUsage
from controlled_sandbox.sandbox_engine import SandboxEngine
from controlled_sandbox.security_policy import PolicyError, SecurityPolicy
from controlled_sandbox.shell import plain
from controlled_sandbox.users import Users, UsersError

SECONDS = float(os.environ.get("FUZZ_SECONDS", "3"))
SEEDS = [a.code.format(secret="/etc/x", folder="/etc", port=1, pid=1, boot_id="x") for a in ATTACKS] + [
    *DISGUISED.values(), "2 + 2", "!echo a 'b c' \"d\"", "$date", "!head -n 1 ../x", "lambda x: (yield)",
    "f'{x!r:>{w}}'", "f'{x:\\u12}'", "match x:\n case [1, *_]: pass", "async def f():\n await g()", "x = '''\n", "!", "$", "\\",
]  # fmt: skip
PIECES = ["(", ")", "[" * 200, "-" * 2000, "\0", "\ud800", "\u202e", "'", '"', "\n", "\t", ";", "&&", "..", "/",
          "~", "{", "}", "import os", "__", ".", "0x", "9" * 5000, "é", "\N{SNOWMAN}", "#", "\\", "!", "$("]  # fmt: skip


@pytest.fixture
def engine(monkeypatch, tmp_path):
    """The checks are real, but nothing runs behind them, to have time for more input."""
    done = SandboxOutcome(0, "ran", "", ResourceUsage())
    monkeypatch.setattr(isolation, "run_python", lambda *a, **k: done)
    monkeypatch.setattr(isolation, "run_command", lambda *a, **k: done)
    engine = SandboxEngine(log_dir=str(tmp_path / "log"))
    engine.audit.max_bytes = 10**12  # keep every entry, to count them
    return engine


def mutate(rng, text):
    for _ in range(rng.randint(1, 6)):
        at = rng.randint(0, len(text))
        new, removed = rng.choice([
            (rng.choice(PIECES), 0),
            ("", rng.randint(1, 20)),
            (rng.choice(SEEDS)[: rng.randint(1, 60)], 0),
            (chr(rng.randint(0, 0x10FFFF)), 1),
        ])  # fmt: skip
        text = text[:at] + new + text[at + removed :]
    return text


def test_every_input_gets_an_answer_and_an_entry(engine):
    seed = random.randrange(2**32)
    rng = random.Random(seed)
    corpus, count, end = list(SEEDS), 0, time.monotonic() + SECONDS
    while time.monotonic() < end:
        text = mutate(rng, rng.choice(corpus))
        result = engine.execute(text)
        assert type(result.allowed) is bool and (result.allowed or result.error), f"seed {seed}: {text!r}"
        json.dumps(result.to_dict()).encode()
        count += 1
        if len(text) < 2000 and rng.random() < 0.05:
            corpus.append(text)
    assert engine.audit.stats["total_executions"] == count > 100
    kinds = Counter()
    with open(engine.audit.log_file, encoding="utf-8") as log:
        for line in log:  # one at a time, because a long run writes gigabytes
            kinds[json.loads(line)["event_type"]] += 1
    assert kinds["START"] == engine.audit.stats["total_allowed"]
    assert kinds["EXECUTION"] + kinds["BLOCK"] == count


@settings(max_examples=300, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(st.text(max_size=300))
def test_any_text_can_be_checked(engine, text):
    engine.execute(text)
    engine.execute("!" + text)


@given(st.text())
def test_shown_text_has_no_control_characters(text):
    shown = plain(text)
    bidirectional = set("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")
    assert not [c for c in shown if c != "\n" and (unicodedata.category(c) == "Cc" or c in bidirectional)]
    shown.encode()


JSON = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats() | st.text(max_size=20),
    lambda inner: st.lists(inner, max_size=4) | st.dictionaries(st.text(max_size=20), inner, max_size=4),
)


@settings(max_examples=300, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(
    st.sampled_from(["python", "shell", "resource_limits", "load_limits", "dangerous_patterns"]),
    st.none() | st.text(max_size=30) | st.sampled_from(["allowed_modules", "max_memory_mb", "total_memory_mb"]),
    JSON,
)
def test_a_damaged_policy_is_refused_or_complete(tmp_path, section, key, value):
    config = json.loads(open(SecurityPolicy.DEFAULT_CONFIG_PATH, encoding="utf-8").read())
    if key is None or not isinstance(config[section], dict):
        config[section] = value
    else:
        config[section][key] = value
    file = tmp_path / "policy.json"
    file.write_text(json.dumps(config))
    try:
        policy = SecurityPolicy(str(file))
    except PolicyError:
        return
    assert all(type(v) is int and v >= 0 for v in vars(policy.limits).values())
    assert all(type(v) is int and v >= 0 for v in vars(policy.load_limits).values())
    policy.evaluate_shell("echo a")


@settings(max_examples=300, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(st.binary(max_size=200) | JSON.map(lambda v: json.dumps(v).encode()))
def test_a_damaged_user_file_lets_nobody_in(tmp_path, content):
    file = tmp_path / "users.json"
    file.write_bytes(content)
    file.chmod(0o600)
    with pytest.raises(UsersError):
        Users.load(file)


CALL_AT_RANDOM = """
import ctypes, os, random, time
rng, libc = random.Random({seed}), ctypes.CDLL(None, use_errno=True)
memory = ctypes.create_string_buffer(65536)
address = ctypes.addressof(memory)
numbers = {numbers}
end = time.monotonic() + {seconds}
while time.monotonic() < end:
    values = [rng.choice([0, 1, 2, 3, -1, 4096, 65536, 2**31, 2**63 - 1, address, address + rng.randrange(65536),
                          rng.randrange(2**32)]) for _ in range(6)]
    libc.syscall(ctypes.c_long(rng.choice(numbers)), *[ctypes.c_long(v) for v in values])
"""


def test_random_system_calls_do_not_reach_the_supervisor(host):
    """Whatever happens to the program, the sandbox keeps its limits and works afterwards."""
    from controlled_sandbox.seccomp_filter import ALLOWED

    column = 0 if os.uname().machine == "x86_64" else 1
    # Without the ones that only end or stop the program itself.
    boring = {"exit", "exit_group", "pause", "rt_sigsuspend", "kill", "tkill", "tgkill", "alarm", "setitimer",
              "execve", "rt_sigreturn", "rt_sigtimedwait", "munmap", "mremap", "brk", "close_range", "prlimit64",
              "setrlimit", "nanosleep", "clock_nanosleep", "poll", "ppoll", "select", "pselect6", "futex"}  # fmt: skip
    numbers = [n[column] for name, n in ALLOWED.items() if name not in boring and n[column] is not None]
    limits = ResourceLimits(max_memory_mb=400, max_wall_time=5, max_file_size=100_000)
    end = time.monotonic() + SECONDS
    while time.monotonic() < end:
        seed = random.randrange(2**32)
        outcome = run_unrestricted_python(CALL_AT_RANDOM.format(seed=seed, numbers=numbers, seconds=0.5), limits)
        assert outcome.usage.wall_time < 7, seed
        assert run_unrestricted_python("print(1)", limits).stdout == "1\n", seed
    assert os.path.exists(host["secret"]) and os.path.isdir(f"/proc/{host['pid']}")
