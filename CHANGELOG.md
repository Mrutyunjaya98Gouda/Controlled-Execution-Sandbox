# Changes

## Unreleased

- A request with JSON that is nested too deeply is answered with 400. Before, it was 500 and an error in the log. Nothing ran in either case.

## 2.0.0 (December 2026)

Version 1 ran code in the same process as the program, behind checks that were easy to get past. Version 2 is a new sandbox. Do not use version 1.

- Every run is isolated by bubblewrap: its own files, processes and user, no network, and a list of 137 allowed system calls (114 on ARM64).
- `--gvisor` runs programs in a second kernel, for code from strangers.
- Limits for each run, each user and all runs together, enforced by the kernel's control groups where systemd delegates one. Runs beyond the limit wait in a fair queue.
- An installable package with one command, `controlled-sandbox`, which replaces `main.py` and `dashboard.py`.
- The dashboard runs on waitress and always asks for a token, unless `--no-token` is given. Several users can have their own token.
- A systemd service with few rights, and an installer that upgrades, goes back if the new version does not start, and removes.
- The checks before a run work in a process of their own with a time limit, so that no input can stop the server.
- Each run is logged before it starts, with all of its input. If that fails, nothing runs. The log has moved from `logs/` to `~/.local/state/controlled-sandbox`.
- A mistake in the policy file stops the program. The settings `blocked_modules` and `blocked_builtins` are gone, because nothing ever read them. Only what is allowed counts.
