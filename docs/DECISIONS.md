# Decisions

| Decision | Reason |
|---|---|
| `/work` and `/tmp` are read-only unless the policy allows files | Empty files are free for the size limit of a directory in memory, but each takes about 1 KB from the kernel. One run could take 1.5 GB |
| With files allowed, the supervisor counts them from outside and stops the run at 1000 | bubblewrap 0.9 has no option for a number of files, and cgroups are not available everywhere. The count is checked every 20 ms, so a run can briefly exceed it |
| Root starts programs as `nobody`, and the run is refused if that fails | A user namespace alone leaves the program as root outside, and files in `/proc` that belong to root then open |
| The system call filter lists what is refused, not what is allowed | An allow list breaks when Python or the C library starts to use a new call. The price is that each new kernel needs a look at its new calls |
| A mistake in the policy file stops the program | Built-in defaults could be looser than what the owner had written, and nobody would notice |
| Control characters are shown as text on the command line, not removed | A terminal obeys them, and a reader should see that they were there |
