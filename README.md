# Controlled Execution Sandbox

Runs Python snippets and simple commands that you do not trust, inside an isolated Linux sandbox. It has a command line, a web dashboard and a REST API.

**Beta.** There is no release yet, and no independent person has reviewed the security. [docs/READINESS.md](docs/READINESS.md) says what is tested and what is open.

[![CI](https://github.com/Mrutyunjaya98Gouda/Controlled-Execution-Sandbox/actions/workflows/ci.yml/badge.svg)](https://github.com/Mrutyunjaya98Gouda/Controlled-Execution-Sandbox/actions/workflows/ci.yml)

## How it protects the host

```
input -> parser -> analyzer -> policy -> path rules -> isolated run -> audit log
         '-------- reject early, explain why --------'  '- the boundary -'
```

**The boundary is the isolated run** ([isolation.py](controlled_sandbox/isolation.py)). Every run gets its own sandbox, made with [bubblewrap](https://github.com/containers/bubblewrap):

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

- **Bugs in the Linux kernel.** The sandbox shares the host's kernel. For code from strangers on the internet, use [gVisor](#gvisor) or a virtual machine.
- **Side channels**, such as measuring the processor's caches.
- **Heavy use without control groups.** The dashboard limits how many runs happen at a time, but the memory that the kernel uses for them, such as pipes and page tables, is then not counted.
- **Other users of the same machine.** With `--no-token`, everyone who can log in to it can use the dashboard.
- **Facts about the host.** A program can see the kernel version, the processor, the size and use of the memory, the uptime, and the path and disk of the files that make up its root.
- It has had no independent security review.

The [threat model](docs/THREAT_MODEL.md) has the architecture, the attackers, and the test for each promise.

## Install

You need Linux on x86_64 or ARM64, Python 3.11 or later, and bubblewrap 0.8 or later.

```bash
sudo apt install git bubblewrap python3-venv
git clone https://github.com/Mrutyunjaya98Gouda/Controlled-Execution-Sandbox
cd Controlled-Execution-Sandbox
python3 -m venv .venv && . .venv/bin/activate
pip install --require-hashes -r requirements.txt && pip install --no-deps .
controlled-sandbox check
```

**Ubuntu 23.10 or later** blocks unprivileged user namespaces, and the check then fails. Allow them for bubblewrap only:

```bash
sudo cp deploy/bwrap.apparmor /etc/apparmor.d/bwrap
sudo systemctl reload apparmor
```

**As root**, the sandbox runs each program as `nobody`. That user must be able to read this folder and Python, so a copy in `/root` or in a private home folder is refused.

## Use

```bash
controlled-sandbox run "2 + 2"
controlled-sandbox run '!seq 3'
echo 'print("hello")' | controlled-sandbox run -      # --json prints all details
controlled-sandbox                                    # a prompt. /help shows its commands
controlled-sandbox serve                              # the dashboard on http://127.0.0.1:5000
```

`run` ends with status 0, or with 1 if the input failed or was refused, and 2 if the sandbox does not work.

### Dashboard and API

`serve` prints a token, which browsers ask for as a password, with any user name.

```bash
curl -s -u "x:$TOKEN" http://127.0.0.1:5000/api/execute -H 'Content-Type: application/json' -d '{"input": "2 + 2"}'
```

The reply has the output, the measured CPU time and peak memory, and the reason if something was refused or stopped. Peak memory can be empty for a run of a few milliseconds.

To keep a token, set `SANDBOX_DASHBOARD_TOKEN` to at least 32 characters. For several people, give each one a token. Only hashes are kept in the file. Users see their own entries, and administrators see all of them. A change to the file counts at once.

```bash
controlled-sandbox user add alice --users users.json     # prints the token once
controlled-sandbox user add boss --admin --users users.json
controlled-sandbox user remove alice --users users.json
controlled-sandbox serve --users users.json
```

The dashboard listens on this machine only, unless you give `--host`. It has no TLS, so put it behind a reverse proxy, and never offer it to the public internet.

**When many runs arrive**, four run at the same time, at most two of them for one user, and the others wait for up to 30 seconds. A free place goes to the user with the fewest runs in progress. If 32 are waiting, or 8 of the same user, the reply is error 429.

### Service

```bash
sudo deploy/install.sh             # install and start, or upgrade. Prints the first token
sudo deploy/install.sh --remove    # --purge also deletes users, policy and log
```

This installs a systemd unit with few rights and with [control groups](#limits-for-all-runs-together). If a new version does not start, the script goes back to the old one. `/health` tests the sandbox and the log, and needs no token. Messages are JSON lines in the journal: `journalctl -u controlled-sandbox -o cat`. For a backup, copy `/etc/controlled-sandbox` and `/var/lib/controlled-sandbox`.

### Limits for all runs together

The kernel's control groups (cgroup v2) limit all memory of a run, including what the kernel uses for it, and what all runs use together. Linux allows this only in a group that was delegated to the program. The service has one. Elsewhere, systemd delegates one on request:

```bash
systemd-run --user --scope -p Delegate=yes controlled-sandbox --require-control-groups serve
```

`controlled-sandbox check` shows whether this limit works. Without it, the sandbox runs and says so. With `--require-control-groups` it does not start.

### gVisor

[gVisor](https://gvisor.dev) is a second kernel that runs as an ordinary program. The untrusted program talks to it instead of Linux, so a bug in Linux is much harder to reach. Use it for code from strangers:

```bash
sudo deploy/install-gvisor.sh          # one fixed version, with its checksum
controlled-sandbox --gvisor run "2 + 2"
```

All attacks in the table are also tested with it. A run takes several times as long to start ([figures](docs/ESCAPE_MATRIX.md#cost)). For the service, follow the first lines of [deploy/gvisor.conf](deploy/gvisor.conf). Programs may create files only if control groups are active, because the host cannot count files inside gVisor.

### Policy

The allowed modules, commands and limits are in [policy_config.json](controlled_sandbox/policy_config.json). Change a copy and use it with `controlled-sandbox --policy FILE`. The service uses `/etc/controlled-sandbox/policy.json`. Raise `max_file_size_bytes` to let programs write to `/work` and `/tmp`. A policy with a mistake in it is refused, and nothing runs. [docs/OPERATIONS.md](docs/OPERATIONS.md) explains every setting, and what to do about error messages.

### Log

Each run is written down before it starts, and again with its result. If the first entry cannot be written, nothing runs. A start without a result means that the sandbox was stopped in between. The log is in `~/.local/state/controlled-sandbox`, or in `/var/lib/controlled-sandbox` for the service, and only its owner can read it. It is cut into two files of about 10 MB, and older entries are dropped.

## Speed

Measured with `python -m benchmarks.load` on a virtual machine with 4 processors (Intel Xeon, 2.1 GHz), 16 GB, Linux 6.18 and Python 3.13. Each client sends a short program over HTTP and waits for the answer. Four runs happen at a time.

| Clients | Runs per second | Median | 95 % faster than | Refused (429) | With gVisor: runs per second | Median |
|---|---|---|---|---|---|---|
| 1 | 27 | 35 ms | 47 ms | 0 | 8 | 131 ms |
| 2 | 51 | 38 ms | 48 ms | 0 | 13 | 156 ms |
| 4 | 80 | 49 ms | 65 ms | 0 | 16 | 229 ms |
| 8 | 80 | 101 ms | 122 ms | 0 | 20 | 427 ms |
| 16 | 80 | 205 ms | 240 ms | 0 | 21 | 880 ms |
| 32 | 81 | 416 ms | 463 ms | 0 | 25 | 1711 ms |
| 64 | 67 | 598 ms | 704 ms | 1962 | 24 | 2160 ms |

No request failed. With 64 clients, the queue of 32 is full, and the server refuses the rest at once instead of slowing down. It used 47 MB of memory.

## Test

```bash
./check.sh                            # linter, all tests and coverage
python -m benchmarks.escape_matrix    # the attacks as a table
```

Attacks run inside the sandbox without the earlier checks. Where it is safe, the same attack also runs outside as a control, to show that it would work without the sandbox.

## License

[Apache-2.0](LICENSE). See [CONTRIBUTING.md](CONTRIBUTING.md) for changes, and [SECURITY.md](SECURITY.md) to report a vulnerability.
