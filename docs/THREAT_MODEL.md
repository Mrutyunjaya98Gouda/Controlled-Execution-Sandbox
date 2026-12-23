# Threat model

## Parts and trust

```mermaid
flowchart LR
    U[User or program] -->|token| S
    subgraph trusted [Trusted: runs as you, or as the service user]
        S[Server: waitress and Flask] --> Q[Queue: limits for each user]
        C[Command line] --> E
        Q --> E[Engine]
        E <-->|text, answer| K[Checks before the run: a process with a time limit]
        E -->|1. entry before the run| L[(Audit log)]
        E -->|2. start| V[Supervisor: time, output, files]
        P[(Policy)] --> E
    end
    subgraph kernel [Enforced by the kernel]
        V --> B[bubblewrap, or gVisor]
        B --> G[Namespaces, system call filter, limits, control group]
    end
    subgraph untrusted [Untrusted]
        G --> X[The program]
    end
    X -->|output, cut off at the limit| V
```

Everything up to the supervisor is trusted. The program, its input and its output are not. The checks before the run are inside the trusted part, but no promise below depends on them. The attack tests skip them.

**Trusted without a check:** the Linux kernel, bubblewrap or gVisor, Python, systemd, whoever can write the policy or the users file, and root.

## Attackers

1. **The author of a program** that runs in the sandbox. Has full Python, can bring machine code, and knows this source code.
2. **A user with a token** who wants to see what others do, or to keep the sandbox for themselves.
3. **Somebody without a token** who can reach the port, also through a website that a user opens.
4. **Another user of the same machine**, without root.
5. **An accident**: a full disk, a crash, a damaged file, a new kernel.

## Promises and their tests

"Attacks" means [benchmarks/attacks.py](../benchmarks/attacks.py), which `test_isolation.py` runs in bubblewrap and `test_gvisor.py` in gVisor.

| Attacker | Promise | How | Test |
|---|---|---|---|
| 1 | Reads and changes no file of the host, and locks none | A new root with only the program and its libraries, read-only. No system call for locks | Attacks `read_file`, `list_files`, `write_file`, `proc_root`, `open_descriptors` and others, `test_a_lock_on_a_library_does_not_reach_the_host` |
| 1 | Learns little about the host | A short list of entries in `/proc`. All others look empty | Attacks `boot_id`, `host_activity`, `boot_options`, `test_only_listed_entries_of_proc_can_be_read` |
| 1, 2 | Cannot stop or block the server with its input | The checks work in a process of their own with a limit for time and memory. It is replaced when it ends | `test_input_that_keeps_the_checks_busy_is_refused_and_logged`, `test_others_can_work_while_the_checks_are_busy`, `test_a_crash_of_the_checks_refuses_only_that_input` |
| 1, 2 | Cannot hide what ran | The log keeps all of the text that runs | `test_the_log_has_all_of_what_ran` |
| 1 | Reaches no network and no local service | Its own empty network, and no sockets | Attacks `tcp`, `udp`, `unix_socket` |
| 1 | Sees and touches no other process, and starts none | Its own process namespace, the filter, one process in the control group | Attacks `fork`, `thread`, `shell` and others, `test_a_second_process_is_refused_even_without_the_filter` |
| 1 | Gains no rights | `nobody` without capabilities, no new privileges, no new namespaces | Attacks that become root, mount, load a kernel program, and others |
| 1 | Reaches little of the kernel | A list of allowed system calls. New ones are refused | `test_the_kernel_refuses_every_other_call`, `test_random_system_calls_do_not_reach_the_supervisor`, `test_every_call_of_the_kernel_was_considered` |
| 1 | Uses no more than its limits | Limits of the kernel, a control group, and a supervisor that watches time, output and files | `test_cpu_limit_and_measurement`, `test_time_limit`, `test_endless_output_is_cut_off`, `test_the_number_of_files_is_limited`, `test_memory_of_the_kernel_counts` |
| 1 | Leaves nothing behind, also if the supervisor is killed | The kernel ends it with its parent | `test_nothing_keeps_running_after_a_stop`, `test_a_program_ends_with_its_supervisor`, `test_a_program_never_starts_if_its_supervisor_dies_before` |
| 1 | Its output cannot attack who reads it | Control characters are shown as text. The page escapes text and runs only its own script | `test_a_program_cannot_control_the_terminal`, `test_shown_text_has_no_control_characters`, `test_untrusted_text_cannot_run_as_a_script` |
| 2 | Sees only their own entries and numbers | The server filters by the user of the token | `test_users_see_only_their_own_entries` |
| 2 | Cannot keep others waiting | Limits for each user, and the free place goes to who has the fewest runs | `test_a_free_place_goes_to_the_user_with_the_fewest_runs`, `test_the_queue_is_bounded_for_each_user_and_in_total` |
| 3 | Runs nothing and sees nothing but `/health` | A token of 256 random bits. Without a token, only host names of this machine and JSON requests are accepted | `test_a_token_protects_every_page`, `test_other_host_names_are_refused_without_a_token`, `test_large_and_strange_requests` |
| 4 | Cannot read the log or tokens, or change the users | Modes 0600 and 0700, hashes instead of tokens, and a users file that others can write is refused | `test_only_the_owner_can_read_the_log`, `test_only_hashes_are_kept_and_others_cannot_read_them`, `test_a_file_that_others_can_change_is_refused` |
| 5 | Nothing runs if a part of the sandbox is missing | A test from the inside before the first run | `test_nothing_runs_when_a_part_is_missing`, `test_a_missing_system_call_filter_is_noticed` |
| 5 | Nothing runs without an entry in the log | The entry is written first | `test_no_log_no_run`, `test_a_full_disk_stops_new_runs_and_damages_no_entry` |
| 5 | A wrong policy or users file never gives more rights | It is refused as a whole | `test_a_damaged_policy_is_refused_or_complete`, `test_a_damaged_user_file_lets_nobody_in` |

`tests/service.sh` checks the last line of defence on a real system: the service has no capabilities, and systemd limits what it sees.

## What it does not promise

- **A bug in the Linux kernel can break the isolation.** gVisor makes that much harder, but it can have bugs too. For the highest risk, use a virtual machine that you throw away.
- **A strong wall around the checks.** They read hostile text with Python's own parser, outside of the sandbox. A crash or an endless loop there refuses only that input. But a bug in the parser that lets a stranger run code would give them the rights of the service user.
- **A port that is always free.** Without a token, somebody can hold all 200 connections half open for about a minute at a time.
- **A log that nobody can fill.** One user with very many runs can push older entries out of it.
- **Side channels**, such as measuring caches or how busy the machine is, also between two runs that work together.
- **Secrecy of facts about the host**, such as the version of the kernel, the processor, the uptime and the paths of Python's files.
- **Memory limits for all runs without control groups.** Then only the limits for each process hold.
- **Rejecting harmful code before the run.** The checks catch mistakes. Whoever tries gets past them.
- **A log that its owner cannot change.** The log is a plain file. Whoever controls the service user can rewrite it.
- **TLS.** Tokens travel in the clear unless a reverse proxy adds it.
