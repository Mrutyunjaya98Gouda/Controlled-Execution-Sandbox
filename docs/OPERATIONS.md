# Settings and troubleshooting

## Policy

The service reads `/etc/controlled-sandbox/policy.json`. Everybody else uses the built-in [policy_config.json](../controlled_sandbox/policy_config.json) or a copy with `--policy FILE`. Restart after a change: `sudo systemctl restart controlled-sandbox`. A wrong file is refused, with the reason.

| Setting | Default | Meaning |
|---|---|---|
| `resource_limits.max_cpu_time_seconds` | 5 | Processor time of a run |
| `resource_limits.max_wall_time_seconds` | 10 | Time from start to end, also while sleeping |
| `resource_limits.max_memory_mb` | 128 | Address space of a run, so the memory that it can use is lower. Also the limit of its control group |
| `resource_limits.max_output_bytes` | 10240 | Standard output and error output, each |
| `resource_limits.max_file_size_bytes` | 0 | Largest file that a run may write to `/work` or `/tmp`. With 0, it can create none |
| `load_limits.max_parallel_runs` | 4 | Runs at the same time. More than the number of processors makes each one slower |
| `load_limits.max_parallel_runs_per_user` | 2 | The same for one user |
| `load_limits.max_waiting_runs` | 32 | Requests in the queue. More get error 429 |
| `load_limits.max_waiting_runs_per_user` | 8 | The same for one user |
| `load_limits.max_wait_seconds` | 30 | How long a request waits before error 429 |
| `load_limits.total_memory_mb` | 512 | Memory of all runs together. Needs control groups. The service as a whole has 1 GB (`MemoryMax=` in the unit), so raise both |
| `python.allowed_modules` | 27 modules | What a program may import. It cannot reach others by an ordinary import |
| `python.allowed_builtins` | | The built-in functions that a program gets |
| `shell.allowed_commands` | | Commands after `!`. Each runs alone, without a shell |
| `shell.blocked_commands`, `shell.blocked_operators` | | Refused with a clearer message than "not allowed". An operator is refused anywhere in the line |
| `dangerous_patterns` | | Regular expressions with a description. `BLOCKED` and `CRITICAL` refuse the input. **No protection**, see the [README](../README.md#how-it-protects-the-host) |

`resource_limits` are the only settings that the isolation depends on. A wide list of modules or commands does not open the host.

## Environment

| Variable | Meaning |
|---|---|
| `SANDBOX_DASHBOARD_TOKEN` | Token of `serve`, at least 32 characters. Not together with `--users` |
| `XDG_STATE_HOME` | The log is in `controlled-sandbox` below it. Default: `~/.local/state` |
| `STATE_DIRECTORY` | Set by systemd. Folder of the log |

## Troubleshooting

Start with `controlled-sandbox check`. It runs a program in the sandbox and says what is missing.

| Message | Reason and what to do |
|---|---|
| `The sandbox self-test failed` with `setting up uid map: Permission denied` or `Operation not permitted` | AppArmor blocks user namespaces on Ubuntu 23.10 or later. Install [the profile](../README.md#install). In a container, the container has to allow user namespaces |
| The same with `Permission denied` for a file, as root | Programs run as `nobody`, who cannot read your home folder. Install outside of it, for example in `/opt` |
| `The control group ... is shared with other programs` or `was not delegated` | Start it with `systemd-run --user --scope -p Delegate=yes`, or use the service. Without `--require-control-groups`, it runs with the limits for each process only |
| `runsc of gVisor is not in ...` | `sudo deploy/install-gvisor.sh` |
| `Nothing was executed, because it could not be logged` | The disk is full, or the folder of the log cannot be written |
| `The checks took longer than 2 seconds` | The input keeps a check busy. If ordinary input does this, look for a slow regular expression in your `dangerous_patterns` |
| `Too many` or error 429 | More requests than the queue holds. Try again after the seconds in `Retry-After`, or raise `load_limits` |
| A program ends with `MemoryError` at once | `max_memory_mb` counts address space. Python alone needs about 35 MB of it |
| `Operation not permitted` from a program that is allowed | It uses a system call that is not on the list. See [the decision](DECISIONS.md) |
| The service does not start | `journalctl -u controlled-sandbox -o cat -n 20` |

## Backup, upgrade, rollback

- **Backup:** copy `/etc/controlled-sandbox` and `/var/lib/controlled-sandbox`. To restore, install the service, stop it, put both folders back with their owners, and start it.
- **Upgrade:** `git pull` and `sudo deploy/install.sh`. It keeps users, policy and log. If the new version does not start, the old one comes back.
- **Go back to an older version:** check it out with git and run its `deploy/install.sh`.
- **Newer gVisor:** change the version and both checksums in `deploy/install-gvisor.sh`, and run the tests with it.

`tests/service.sh` tests the backup, the upgrade and the return to a working version in CI. Going back to an older release is not tested, because there is only one version.
