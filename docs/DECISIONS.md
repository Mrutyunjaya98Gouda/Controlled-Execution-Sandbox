# Decisions

| Decision | Reason |
|---|---|
| The checks before the run work in a process of their own, with 2 seconds of processor time and 512 MB | A regular expression or Python's parser cannot be interrupted from a thread, and nothing else in the server runs meanwhile. In December 2026, one request of 120 characters stopped it for good. The process stays for the next input, so this costs less than a millisecond |
| That process is not inside bubblewrap | It would need a new sandbox for each input, which doubles the time of a run. The process answers in JSON, and nothing that it says can weaken the isolation |
| `/proc` shows a list of allowed entries | The earlier list of hidden entries had missed the boot ID, disks, network locks and more. A driver or a later kernel adds others |
| No locks on files, not even in `/work` | A lock needs only the right to read. Libraries are shared with the host, so a lock could block a program there, or carry signals between runs. A single process has nobody to lock out. SQLite needs locks for a database in a file |
| The log keeps all input that runs, and twice 50 MB | It kept 500 characters, so a long harmless beginning hid the rest |
| `/work` and `/tmp` are read-only unless the policy allows files | Empty files are free for the size limit of a directory in memory, but each takes about 1 KB from the kernel. One run could take 1.5 GB |
| With files allowed, the supervisor counts them from outside and stops the run at 1000 | bubblewrap 0.9 has no option for a number of files, and control groups are not available everywhere. The count is checked every 20 ms, so a run can briefly exceed it |
| Root starts programs as `nobody`, and the run is refused if that fails | A user namespace alone leaves the program as root outside, and files in `/proc` that belong to root then open |
| The system call filter lists what is allowed (until December 2026, it listed what is refused) | A deny list lets every new call through until somebody looks. When it was replaced, Linux 7.4 had `uprobe`, `listns` and `fchroot`, which nobody had considered. The price of an allow list is that a new Python or C library may need a call that is not on it. That fails visibly, and safely |
| Refused calls from number 424 on are "not implemented", older ones "not permitted" | Programs try new calls and fall back if the kernel does not have them. They do not expect that for old ones |
| A test compares the filter with the calls of the kernel, although new ones are refused anyway | A new call may be needed soon, or replace an old one. Somebody should decide that, not find out by accident |
| `F_SETPIPE_SZ` is refused | It let one program keep 30 MB of the kernel's memory in pipes. Now it is 2 MB, also without control groups |
| A mistake in the policy file stops the program | Built-in defaults could be looser than what the owner had written, and nobody would notice |
| Control characters are shown as text on the command line, not removed | A terminal obeys them, and a reader should see that they were there |
| Control groups are used where systemd delegates one, and are optional unless `--require-control-groups` is given | A program may only manage a group that was delegated to it. Taking one from systemd breaks both. A desktop terminal has none, and the limits for each process still hold there |
| The sandbox does not move other programs out of its group | If the group holds a program that the sandbox did not start, the group is not its own. It says so and goes on without |
| bubblewrap waits until the program is in its control group | Otherwise a program could use memory before its limit counts. If the move fails, the program never starts |
| One process for each run, also in the control group | The system call filter already refuses new processes. This holds even if the filter has a hole |
| A user has at most two of the four places | A single user can then never keep all others waiting. The price is that two places may stay empty |
| Tokens are kept as plain SHA-256 | They are 256 random bits, so a slow hash for passwords would add nothing |
| waitress as the application server, one process with threads | The queue, the numbers and the control groups belong to one process. waitress reads a request completely before it uses a thread, and notices when a waiting client leaves. gunicorn would add a second process that does nothing here |
| `serve` makes a token if none is given | Every user of the machine can reach a local port. Before, all of them could run code |
| Each run is logged before it starts | Otherwise a run that brings down the sandbox would leave no trace |
| The service does not use `PrivateUsers`, `ProtectControlGroups`, `ProtectKernelLogs`, `ProtectKernelTunables`, `ProtectProc` or `RestrictNamespaces` | bubblewrap needs what they take away, and it protects more than they do |
| The log does not use the author's Tamper-Evident log yet | That library has no release, and a dependency on a commit cannot be locked with a hash of its file |
| gVisor runs as an ordinary user, without its own control groups and network | It needs no rights that bubblewrap does not need. The sandbox puts it into the control group of the run, with 96 MB more for gVisor itself |
| gVisor gets the same list of system calls | Otherwise a program could start processes there, which it cannot do in bubblewrap |
| gVisor is installed in one fixed version with a checksum in this repository | The newest version would be code that nobody here has tested. Somebody has to raise the version |
