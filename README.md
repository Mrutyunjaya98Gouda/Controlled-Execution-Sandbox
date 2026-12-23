# Controlled Execution Sandbox

Runs Python snippets and simple commands that you do not trust, inside an isolated Linux sandbox. It has a command line, a web dashboard and a REST API.

[![CI](https://github.com/Mrutyunjaya98Gouda/Controlled-Execution-Sandbox/actions/workflows/ci.yml/badge.svg)](https://github.com/Mrutyunjaya98Gouda/Controlled-Execution-Sandbox/actions/workflows/ci.yml)

## How it protects the host

```
input -> parser -> analyzer -> policy -> path rules -> isolated run -> audit log
         '-------- reject early, explain why --------'  '- the boundary -'
```

**The boundary is the isolated run** ([isolation.py](isolation.py)). Every run gets its own sandbox, made with [bubblewrap](https://github.com/containers/bubblewrap):

| Resource | Inside the sandbox |
|---|---|
| Files | A new root with only the program and its libraries, all read-only. `/work` and `/tmp` are empty and live in memory. Nothing can be created in them unless you allow files |
| Network | None. Sockets cannot be created |
| Processes | Sees only itself. Cannot start a process or thread |
| Privileges | An unprivileged user without capabilities, also when root starts the sandbox |
| System calls | A seccomp filter allows only the calls that such a program needs (138 on x86_64, 115 on ARM64), and refuses all others, also those of later kernels |
| Limits | 5 s of CPU, 10 s in total, 128 MB of address space, 10 KB of output. If you allow files: 8 MB in each of the two folders and 1000 files in total |
| Memory of the kernel, processes, and all runs together | With [control groups](#limits-for-all-runs-together): 128 MB and one process for each run, 512 MB for all runs |

If any part cannot be set up, nothing runs. The sandbox tests itself from the inside before the first run.

The checks before the run catch mistakes and give clear messages. **They are not a security boundary**, and it is easy to get past them. [docs/ESCAPE_MATRIX.md](docs/ESCAPE_MATRIX.md) shows examples, and the result of 33 attacks on the isolation alone.

## What it does not protect against

- **Bugs in the Linux kernel.** The sandbox shares the host's kernel. For code from strangers on the internet, use a virtual machine or [gVisor](https://gvisor.dev) as well.
- **Side channels**, such as measuring the processor's caches.
- **Heavy use without control groups.** The dashboard limits how many runs happen at a time, but the memory that the kernel uses for them, such as pipes and page tables, is then not counted.
- **Other users of the same machine.** Everyone who can log in to it can open the dashboard, unless you use tokens.
- **Facts about the host.** A program can see the kernel version, the processor, the size and use of the memory, the uptime, and the path and disk of the files that make up its root.
- It has had no independent security review.

## Install

You need Linux on x86_64 or ARM64, Python 3.11 or later, and bubblewrap 0.8 or later.

```bash
sudo apt install bubblewrap python3-venv
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python main.py          # command line
python dashboard.py     # http://127.0.0.1:5000
```

**Ubuntu 23.10 or later** blocks unprivileged user namespaces, and the self-test then fails. Allow them for bubblewrap only:

```bash
sudo tee /etc/apparmor.d/bwrap >/dev/null <<'PROFILE'
abi <abi/4.0>,
include <tunables/global>
profile bwrap /usr/bin/bwrap flags=(unconfined) {
  userns,
  include if exists <local/bwrap>
}
PROFILE
sudo systemctl reload apparmor
```

**As root**, the sandbox runs each program as `nobody`. That user must be able to read this folder and Python, so a copy in `/root` or in a private home folder is refused.

## Use

```
sandbox:~$ 2 + 2
sandbox:~$ import math; print(math.sqrt(16))
sandbox:~$ !seq 3
sandbox:~$ import os; os.system("ls")     # refused, with the reason
sandbox:~$ /help
```

```bash
curl -s http://127.0.0.1:5000/api/execute -H 'Content-Type: application/json' -d '{"input": "2 + 2"}'
```

The reply has the output, the measured CPU time and peak memory, and the reason if something was refused or stopped. Peak memory is sampled every 20 ms and is empty for a run that ends sooner.

**The dashboard listens on this machine only.** For any other address it needs a token, which browsers ask for as a password:

```bash
export SANDBOX_DASHBOARD_TOKEN=$(openssl rand -hex 32)
python dashboard.py --host 0.0.0.0
```

For several people, give each one a token. Only hashes are kept in the file. Users see their own entries, and administrators see all of them. A change to the file counts at once.

```bash
python dashboard.py --users users.json --add-user alice           # prints the token once
python dashboard.py --users users.json --add-user boss --admin
python dashboard.py --users users.json --remove-user alice
python dashboard.py --users users.json --host 0.0.0.0
```

**When many runs arrive**, four run at the same time, at most two of them for one user, and the others wait for up to 30 seconds. A free place goes to the user with the fewest runs in progress. If 32 are waiting, or 8 of the same user, the reply is error 429. These numbers are under `load_limits` in the policy.

It uses Flask's built-in server without TLS. Put it behind a reverse proxy, and never offer it to the public internet.

### Limits for all runs together

The kernel's control groups (cgroup v2) limit all memory of a run, including what the kernel uses for it, and what all runs use together. Linux allows this only in a group that was delegated to the program, which systemd does on request:

```bash
systemd-run --user --scope -p Delegate=yes python dashboard.py --require-control-groups
```

Without a delegated group, the dashboard starts with a message that says so, and `/policy` in the command line shows it. With `--require-control-groups` it does not start.

### Policy

Change the allowed modules, commands and limits in [policy_config.json](policy_config.json). Raise `max_file_size_bytes` to let programs write to `/work` and `/tmp`. A policy with a mistake in it is refused, and nothing runs.

What was typed, and the result, is kept in `logs/`, which only you can read. The log is cut into two files of about 10 MB, and older entries are dropped.

## Test

```bash
pip install -r requirements-dev.txt
pytest
systemd-run --user --scope -p Delegate=yes python -m pytest   # with the tests of control groups
python -m benchmarks.escape_matrix
```

Attacks run inside the sandbox without the earlier checks. Where it is safe, the same attack also runs outside as a control, to show that it would work without the sandbox.

## License

[Apache-2.0](LICENSE)
