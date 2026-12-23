# Contributing

`./check.sh` installs the locked tools and runs the linter and the tests, with the tests of control groups if systemd offers one. Run it as an ordinary user and as root, because the sandbox works differently for root. Install gVisor with `sudo deploy/install-gvisor.sh`, or its tests are skipped.

`tests/service.sh` installs and removes the service on the machine itself. Run it only on a machine that you can throw away.

- **Write the attack first.** A new protection needs a test that fails without it. Attacks belong in [benchmarks/attacks.py](benchmarks/attacks.py), and they may only touch what the test itself has created.
- **The boundary is the isolated run.** A check before the run is no protection, however good it is.
- **Fail closed.** If a part of the sandbox is missing, nothing runs.
- Do not weaken a test to make a build pass.
- Write down the reason for a decision in [docs/DECISIONS.md](docs/DECISIONS.md).
- Commits follow [Conventional Commits](https://www.conventionalcommits.org/). One pull request for each topic.

If the test for a new kernel fails, `docs/DECISIONS.md` says why it exists. Decide for each new system call whether a program needs it, and add it to `ALLOWED` or `REFUSED` in [seccomp_filter.py](controlled_sandbox/seccomp_filter.py).

After a change of dependencies, edit `requirements.in` or `requirements-dev.in` and run `./lock.sh`.
