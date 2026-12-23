"""Builds a seccomp-BPF program without any dependency.

The program allows only the system calls that a single, offline process needs. All
others are refused, also those that a later kernel adds. It is a second barrier
behind the namespaces that bubblewrap creates.
"""

import platform
import struct

# Classic BPF, as in linux/bpf_common.h and linux/seccomp.h.
_LOAD_WORD = 0x20
_JUMP_IF_EQUAL = 0x15
_JUMP_IF_GREATER_OR_EQUAL = 0x35
_RETURN = 0x06
_ALLOW = 0x7FFF0000
_KILL_PROCESS = 0x80000000
_ERRNO = 0x00050000
_EPERM, _ENOSYS = 1, 38
_X32_BIT = 0x40000000

# From this number on, the calls are the same on every architecture, and programs expect that a
# kernel may not have them. "Not implemented" then makes them use an older call. Below it, a
# refused call is "not permitted".
_FIRST_NEW_CALL = 424

# name: (x86_64, aarch64). None means that the architecture does not have the call.
ALLOWED: dict[str, tuple[int | None, int | None]] = {
    # Read, write and wait
    "read": (0, 63), "write": (1, 64), "readv": (19, 65), "writev": (20, 66), "pread64": (17, 67),
    "pwrite64": (18, 68), "preadv": (295, 69), "pwritev": (296, 70), "preadv2": (327, 286),
    "pwritev2": (328, 287), "lseek": (8, 62), "close": (3, 57), "close_range": (436, 436),
    "dup": (32, 23), "dup2": (33, None), "dup3": (292, 24), "fcntl": (72, 25), "ioctl": (16, 29),
    "pipe": (22, None), "pipe2": (293, 59), "poll": (7, None), "ppoll": (271, 73), "select": (23, None),
    "pselect6": (270, 72), "fadvise64": (221, 223),
    # Files. The mounts decide which ones exist and which can be changed
    "open": (2, None), "openat": (257, 56), "creat": (85, None), "stat": (4, None), "fstat": (5, 80),
    "lstat": (6, None), "newfstatat": (262, 79), "statx": (332, 291), "access": (21, None),
    "faccessat": (269, 48), "faccessat2": (439, 439), "readlink": (89, None), "readlinkat": (267, 78),
    "getdents": (78, None), "getdents64": (217, 61), "getcwd": (79, 17), "chdir": (80, 49),
    "fchdir": (81, 50), "mkdir": (83, None), "mkdirat": (258, 34), "rmdir": (84, None),
    "unlink": (87, None), "unlinkat": (263, 35), "rename": (82, None), "renameat": (264, 38),
    "renameat2": (316, 276), "link": (86, None), "linkat": (265, 37), "symlink": (88, None),
    "symlinkat": (266, 36), "truncate": (76, 45), "ftruncate": (77, 46), "fallocate": (285, 47),
    "fsync": (74, 82), "fdatasync": (75, 83), "chmod": (90, None), "fchmod": (91, 52),
    "fchmodat": (268, 53), "fchmodat2": (452, 452), "umask": (95, 166), "utimensat": (280, 88),
    "statfs": (137, 43), "fstatfs": (138, 44), "getxattr": (191, 8),
    "lgetxattr": (192, 9), "fgetxattr": (193, 10), "listxattr": (194, 11), "llistxattr": (195, 12),
    "flistxattr": (196, 13),
    # Memory
    "brk": (12, 214), "mmap": (9, 222), "munmap": (11, 215), "mprotect": (10, 226), "mremap": (25, 216),
    "madvise": (28, 233), "msync": (26, 227),
    # The process itself. It is alone, so signals reach nobody else
    "execve": (59, 221), "exit": (60, 93), "exit_group": (231, 94), "wait4": (61, 260),
    "waitid": (247, 95), "kill": (62, 129), "tkill": (200, 130), "tgkill": (234, 131),
    "getpid": (39, 172), "gettid": (186, 178), "getppid": (110, 173), "getpgrp": (111, None),
    "getpgid": (121, 155), "getsid": (124, 156), "getuid": (102, 174), "geteuid": (107, 175),
    "getgid": (104, 176), "getegid": (108, 177), "getresuid": (118, 148), "getresgid": (120, 150),
    "getgroups": (115, 158), "getrlimit": (97, 163), "setrlimit": (160, 164), "prlimit64": (302, 261),
    "getrusage": (98, 165), "times": (100, 153), "getpriority": (140, 141), "sched_yield": (24, 124),
    "sched_getaffinity": (204, 123), "getcpu": (309, 168), "uname": (63, 160), "sysinfo": (99, 179),
    "arch_prctl": (158, None), "set_tid_address": (218, 96), "set_robust_list": (273, 99),
    "rseq": (334, 293), "futex": (202, 98),
    # Signals and time
    "rt_sigaction": (13, 134), "rt_sigprocmask": (14, 135), "rt_sigreturn": (15, 139),
    "rt_sigpending": (127, 136), "rt_sigsuspend": (130, 133), "rt_sigtimedwait": (128, 137),
    "sigaltstack": (131, 132), "restart_syscall": (219, 128), "pause": (34, None), "alarm": (37, None),
    "getitimer": (36, 102), "setitimer": (38, 103), "nanosleep": (35, 101),
    "clock_nanosleep": (230, 115), "clock_gettime": (228, 113), "clock_getres": (229, 114),
    "gettimeofday": (96, 169), "time": (201, None), "getrandom": (318, 278),
}  # fmt: skip
# Every other call that Linux 7.4 has. The filter refuses them because they are not in the list
# above. They are listed so that a test can tell a call that was considered from a new one.
REFUSED = frozenset("""
    _sysctl accept accept4 acct add_key adjtimex afs_syscall bind bpf cachestat capget capset chown
    chroot clock_adjtime clock_settime clone clone3 connect copy_file_range create_module delete_module
    epoll_create epoll_create1 epoll_ctl epoll_ctl_old epoll_pwait epoll_pwait2 epoll_wait
    epoll_wait_old eventfd eventfd2 execveat fanotify_init fanotify_mark fchown fchownat fchroot
    file_getattr file_setattr finit_module flock fork fremovexattr fsconfig fsetxattr fsmount fsopen fspick
    futex_requeue futex_wait futex_waitv futex_wake futimesat get_kernel_syms get_mempolicy
    get_robust_list get_thread_area getpeername getpmsg getsockname getsockopt getxattrat init_module
    inotify_add_watch inotify_init inotify_init1 inotify_rm_watch io_cancel io_destroy io_getevents
    io_pgetevents io_setup io_submit io_uring_enter io_uring_register io_uring_setup ioperm iopl
    ioprio_get ioprio_set kcmp kexec_file_load kexec_load keyctl landlock_add_rule
    landlock_create_ruleset landlock_restrict_self lchown listen listmount listns listxattrat
    lookup_dcookie lremovexattr lsetxattr lsm_get_self_attr lsm_list_modules lsm_set_self_attr
    map_shadow_stack mbind membarrier memfd_create memfd_secret migrate_pages mincore mknod mknodat
    mlock mlock2 mlockall modify_ldt mount mount_setattr move_mount move_pages mq_getsetattr mq_notify
    mq_open mq_timedreceive mq_timedsend mq_unlink mseal msgctl msgget msgrcv msgsnd munlock munlockall
    name_to_handle_at nfsservctl open_by_handle_at open_tree open_tree_attr openat2 perf_event_open
    personality pidfd_getfd pidfd_open pidfd_send_signal pivot_root pkey_alloc pkey_free pkey_mprotect
    prctl process_madvise process_mrelease process_vm_readv process_vm_writev ptrace putpmsg
    query_module quotactl quotactl_fd readahead reboot recvfrom recvmmsg recvmsg remap_file_pages
    removexattr removexattrat request_key rseq_slice_yield rt_sigqueueinfo rt_tgsigqueueinfo
    sched_get_priority_max sched_get_priority_min sched_getattr sched_getparam sched_getscheduler
    sched_rr_get_interval sched_setaffinity sched_setattr sched_setparam sched_setscheduler seccomp
    security semctl semget semop semtimedop sendfile sendmmsg sendmsg sendto set_mempolicy
    set_mempolicy_home_node set_thread_area setdomainname setfsgid setfsuid setgid setgroups sethostname
    setns setpgid setpriority setregid setresgid setresuid setreuid setsid setsockopt settimeofday
    setuid setxattr setxattrat shmat shmctl shmdt shmget shutdown signalfd signalfd4 socket socketpair
    splice statmount swapoff swapon sync sync_file_range syncfs sysfs syslog tee timer_create
    timer_delete timer_getoverrun timer_gettime timer_settime timerfd_create timerfd_gettime
    timerfd_settime tuxcall umount2 unshare uprobe uretprobe uselib userfaultfd ustat utime utimes vfork
    vhangup vmsplice vserver
""".split())
# Only these requests, because every driver adds its own: TCGETS, TIOCGWINSZ, FIONREAD, FIONBIO,
# FIONCLEX, FIOCLEX and TCGETS2.
_IOCTL_REQUESTS = (0x5401, 0x5413, 0x541B, 0x5421, 0x5450, 0x5451, 0x802C542A)
# F_SETLEASE, F_NOTIFY and F_SETPIPE_SZ. The last one makes a pipe hold up to 1 MB of the kernel's memory.
# Then the locks (F_GETLK, F_SETLK, F_SETLKW and the same for open files). A lock on a library, which
# needs no right to write, holds on the host too: it could block a program there, or signal another run.
_REFUSED_FCNTL_COMMANDS = (1024, 1026, 1031, 5, 6, 7, 36, 37, 38)

_ARCHITECTURES = {"x86_64": (0, 0xC000003E), "aarch64": (1, 0xC00000B7)}


def _instruction(code: int, k: int, jump_true: int = 0, jump_false: int = 0) -> bytes:
    return struct.pack("<HBBI", code, jump_true, jump_false, k)


def build(machine: str | None = None) -> bytes:
    """Return the program for this machine. Raises on an unknown architecture."""
    machine = machine or platform.machine()
    try:
        column, audit_arch = _ARCHITECTURES[machine]
    except KeyError:
        raise NotImplementedError(f"No system call filter for {machine}") from None

    program = [
        _instruction(_LOAD_WORD, 4),  # seccomp_data.arch
        _instruction(_JUMP_IF_EQUAL, audit_arch, 1, 0),
        _instruction(_RETURN, _KILL_PROCESS),  # for example 32-bit calls, with other numbers
        _instruction(_LOAD_WORD, 0),  # seccomp_data.nr
    ]
    if machine == "x86_64":
        program += [
            _instruction(_JUMP_IF_GREATER_OR_EQUAL, _X32_BIT, 0, 1),
            _instruction(_RETURN, _KILL_PROCESS),
        ]
    allowed = {name: numbers[column] for name, numbers in ALLOWED.items() if numbers[column] is not None}
    program += _check_second_argument(allowed.pop("ioctl"), allowed=_IOCTL_REQUESTS)
    program += _check_second_argument(allowed.pop("fcntl"), refused=_REFUSED_FCNTL_COMMANDS)
    for number in sorted(allowed.values()):
        program += [_instruction(_JUMP_IF_EQUAL, number, 0, 1), _instruction(_RETURN, _ALLOW)]
    program += [
        _instruction(_JUMP_IF_GREATER_OR_EQUAL, _FIRST_NEW_CALL, 0, 1),
        _instruction(_RETURN, _ERRNO | _ENOSYS),
        _instruction(_RETURN, _ERRNO | _EPERM),
    ]
    return b"".join(program)


def oci_profile() -> dict:
    """The same list for gVisor, whose own kernel then refuses the calls."""
    second_argument = [
        {"names": ["ioctl"], "action": "SCMP_ACT_ALLOW", "args": [{"index": 1, "value": n, "op": "SCMP_CMP_EQ"}]}
        for n in _IOCTL_REQUESTS
    ]  # fmt: skip
    return {
        "defaultAction": "SCMP_ACT_ERRNO",
        "defaultErrnoRet": _EPERM,
        "syscalls": [
            {"names": sorted(set(ALLOWED) - {"ioctl"}), "action": "SCMP_ACT_ALLOW"},
            *second_argument,
            # The C library then uses clone, which is not permitted.
            {"names": ["clone3"], "action": "SCMP_ACT_ERRNO", "errnoRet": _ENOSYS},
        ],
    }


def _check_second_argument(
    call: int, allowed: tuple[int, ...] | None = None, refused: tuple[int, ...] = ()
) -> list[bytes]:
    """Decide about one call by its second argument, of which the kernel uses 32 bits here."""
    listed, otherwise = (_ALLOW, _ERRNO | _EPERM) if allowed is not None else (_ERRNO | _EPERM, _ALLOW)
    checks = [_instruction(_LOAD_WORD, 24)]  # the low half of seccomp_data.args[1]
    for value in allowed if allowed is not None else refused:
        checks += [_instruction(_JUMP_IF_EQUAL, value, 0, 1), _instruction(_RETURN, listed)]
    checks.append(_instruction(_RETURN, otherwise))
    return [_instruction(_JUMP_IF_EQUAL, call, 0, len(checks)), *checks]
