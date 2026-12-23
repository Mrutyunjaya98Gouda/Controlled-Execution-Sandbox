# Decisions

| Decision | Reason |
|---|---|
| `/work` and `/tmp` are read-only unless the policy allows files | Empty files are free for the size limit of a directory in memory, but each takes about 1 KB from the kernel. One run could take 1.5 GB |
| With files allowed, the supervisor counts them from outside and stops the run at 1000 | bubblewrap 0.9 has no option for a number of files, and control groups are not available everywhere. The count is checked every 20 ms, so a run can briefly exceed it |
| Root starts programs as `nobody`, and the run is refused if that fails | A user namespace alone leaves the program as root outside, and files in `/proc` that belong to root then open |
| The system call filter lists what is refused, not what is allowed | An allow list breaks when Python or the C library starts to use a new call. The price is that each new kernel needs a look at its new calls |
| A mistake in the policy file stops the program | Built-in defaults could be looser than what the owner had written, and nobody would notice |
| Control characters are shown as text on the command line, not removed | A terminal obeys them, and a reader should see that they were there |
| Control groups are used where systemd delegates one, and are optional unless `--require-control-groups` is given | A program may only manage a group that was delegated to it. Taking one from systemd breaks both. A desktop terminal has none, and the limits for each process still hold there |
| The sandbox does not move other programs out of its group | If the group holds a program that the sandbox did not start, the group is not its own. It says so and goes on without |
| bubblewrap waits until the program is in its control group | Otherwise a program could use memory before its limit counts. If the move fails, the program never starts |
| One process for each run, also in the control group | The system call filter already refuses new processes. This holds even if the filter has a hole |
| A user has at most two of the four places | A single user can then never keep all others waiting. The price is that two places may stay empty |
| Tokens are kept as plain SHA-256 | They are 256 random bits, so a slow hash for passwords would add nothing |
