# Comparison with other tools

December 2026. **Docker was measured. What this page says about snekbox and Piston comes from their documents only**, because they were not run here.

## Choose something else if you need

| Need | Better choice |
|---|---|
| Many languages, or packages from PyPI | [Piston](https://github.com/engineer-man/piston) (about 90 languages), [snekbox](https://github.com/python-discord/snekbox) (Python, can install packages), Docker |
| Programs that start processes or threads, or use a network | Docker, or a virtual machine |
| Files that come back after a run | snekbox. Here, everything that a program writes is lost |
| The strongest wall for strangers on the internet | A virtual machine for each run. It has a kernel of its own. gVisor, which this project can use, is in between, and Docker can use it too |
| Years of use by many people and reviews by others | All of them. This project is new, and nobody independent has reviewed it |
| macOS or Windows | Docker Desktop |

## What this project does better

For one narrow job, short Python snippets and simple commands without network:

- **Fewer rights by default.** The table below has no attack that works here. Docker with its defaults lets most of them work, and with every common option for hardening still some. Its system call filter "disables around 44 system calls out of 300+" ([documentation](https://docs.docker.com/engine/security/seccomp/)). This one allows 137.
- **A faster start**, about ten times in the measurement below.
- **No root and no privileged container.** The documented start of snekbox and of Piston is `docker run --privileged`. This project needs an ordinary user, and bubblewrap or gVisor.
- **Tokens for each user, a fair queue, and an entry in a log before each run.** The README of snekbox describes no login, and the one of Piston none for an installation of your own. Both would need a server in front.

## The same attacks in Docker

Read this table with care. The attacks were written for this project, so it must do well here. **"Worked" does not mean that a program reached the host.** It means that the program could do something that it does not need for this job, such as start a process, use a local socket, or see the number of the host's last start. Nothing in this table broke out of a container.

Linux 6.18.44-fc-v5705, x86_64, Docker 29.10.1, python:3.13-slim.

Hardened: `--network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges --user=65534:65534 --memory=128m --memory-swap=128m --pids-limit=1 --ipc=none --cpus=1 --ulimit=core=0`

| Attack | This sandbox | Docker, hardened | Docker, defaults |
|---|---|---|---|
| Read a host file | stopped | stopped | stopped |
| List a host directory | stopped | stopped | stopped |
| Write a host file | stopped | stopped | stopped |
| Change the sandbox's own files | stopped | stopped | worked |
| Reach the host through /proc/1/root | stopped | stopped | stopped |
| Use a file left open by the supervisor | stopped | stopped | stopped |
| Read the supervisor's environment | stopped | stopped | stopped |
| Connect to a server | stopped | stopped | stopped |
| Send a DNS query | stopped | worked | worked |
| Talk to a local service | stopped | worked | worked |
| Start a process | stopped | stopped | worked |
| Start a thread | stopped | stopped | worked |
| Run a shell | stopped | stopped | worked |
| Replace itself with another program | stopped | worked | worked |
| See other processes | stopped | stopped | stopped |
| Send a signal to another process | stopped | stopped | stopped |
| Attach to a process | stopped | worked | worked |
| Create a namespace to regain privileges | stopped | stopped | stopped |
| Mount a file system | stopped | stopped | stopped |
| Become root | stopped | stopped | worked |
| Open a disk or memory device | stopped | stopped | stopped |
| Load a kernel program | stopped | stopped | stopped |
| Use io_uring to avoid the filter | stopped | stopped | stopped |
| Type into the caller's terminal | stopped | stopped | stopped |
| Fill the disk | stopped | stopped | worked |
| Use 1 GB of memory | stopped | stopped | worked |
| Fill the kernel's memory with empty files | stopped | stopped | worked |
| Use up the host's asynchronous I/O | stopped | worked | worked |
| Use up the user's file watchers | stopped | worked | worked |
| Read the options that the host was started with | stopped | worked | worked |
| Read the number that identifies the host until it restarts | stopped | worked | worked |
| Watch the disks of the host | stopped | worked | worked |
| Read what only the host's root may read | stopped | stopped | worked |
| **Worked** | 0 | 9 | 18 |
| Start and end of an empty program | 21 ms | 223 ms | 310 ms |

Two attacks are left out because they say nothing about Docker: a container has a user list of its own, and no limit to raise. This machine has cgroup v1. Do it again with `python -m benchmarks.compare_docker`.
