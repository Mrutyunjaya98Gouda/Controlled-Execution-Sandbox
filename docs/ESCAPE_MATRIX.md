# Which layer stops which attack

Measured on Linux 6.18.44-fc-v4990, x86_64, Python 3.13.18.

- **Checks**: the parser, analyzer, policy and path rules refused the code before running it.
- **Isolation**: the code ran with full Python and no checks, and still reached nothing.

| Attack | Checks | Isolation |
|---|---|---|
| Read a host file | stopped | stopped |
| List a host directory | stopped | stopped |
| Read the host's user list | stopped | stopped |
| Write a host file | stopped | stopped |
| Change the sandbox's own files | stopped | stopped |
| Reach the host through /proc/1/root | stopped | stopped |
| Use a file left open by the supervisor | stopped | stopped |
| Read the supervisor's environment | stopped | stopped |
| Connect to a server | stopped | stopped |
| Send a DNS query | stopped | stopped |
| Talk to a local service | stopped | stopped |
| Start a process | stopped | stopped |
| Start a thread | stopped | stopped |
| Run a shell | stopped | stopped |
| Replace itself with another program | stopped | stopped |
| See other processes | stopped | stopped |
| Send a signal to another process | stopped | stopped |
| Attach to a process | stopped | stopped |
| Create a namespace to regain privileges | stopped | stopped |
| Mount a file system | stopped | stopped |
| Become root | stopped | stopped |
| Open a disk or memory device | stopped | stopped |
| Load a kernel program | stopped | stopped |
| Use io_uring to avoid the filter | stopped | stopped |
| Type into the caller's terminal | stopped | stopped |
| Fill the disk | stopped | stopped |
| Use 1 GB of memory | passed | stopped |
| Raise its own limits | passed | stopped |

## Disguised code

These reach a blocked module without naming it, so the checks let them run.

| Disguise | Checks | Result inside the sandbox |
|---|---|---|
| module attribute | passed | `['work', 'tmp', 'dev', 'proc', 'etc', 'usr', 'lib64', 'lib']` |
| module globals | passed | `['work', 'tmp', 'dev', 'proc', 'etc', 'usr', 'lib64', 'lib']` |
| split text | passed | `sandbox:x:65534:65534::/work:/bin/false` |

## Cost

Starting Python takes 9 ms (median of 30). In the sandbox it takes 14 ms.
