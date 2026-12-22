"""Builds a seccomp-BPF program without any dependency.

The program refuses system calls that a single, offline process has no use for:
starting processes or threads, sockets, tracing, namespaces, mounts, kernel
modules, and the parts of the kernel that most escapes have used. It is a second
barrier behind the namespaces that bubblewrap creates.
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

# name: (x86_64, aarch64). None means that the architecture does not have the call.
DENIED: dict[str, tuple[int | None, int | None]] = {
    # Processes and threads
    "clone": (56, 220), "fork": (57, None), "vfork": (58, None),
    "ptrace": (101, 117), "process_vm_readv": (310, 270), "process_vm_writev": (311, 271),
    "kcmp": (312, 272), "pidfd_open": (434, 434), "pidfd_getfd": (438, 438),
    "setns": (308, 268), "unshare": (272, 97), "personality": (135, 92),
    # Network
    "socket": (41, 198), "socketpair": (53, 199), "connect": (42, 203), "bind": (49, 200),
    "listen": (50, 201), "accept": (43, 202), "accept4": (288, 242),
    # Files and mounts
    "mount": (165, 40), "umount2": (166, 39), "pivot_root": (155, 41), "chroot": (161, 51),
    "open_tree": (428, 428), "move_mount": (429, 429), "fsopen": (430, 430),
    "fsconfig": (431, 431), "fsmount": (432, 432), "fspick": (433, 433),
    "mount_setattr": (442, 442), "open_by_handle_at": (304, 265), "name_to_handle_at": (303, 264),
    "mknod": (133, None), "mknodat": (259, 33), "swapon": (167, 224), "swapoff": (168, 225),
    "quotactl": (179, 60), "fanotify_init": (300, 262), "memfd_create": (319, 279),
    # Kernel interfaces
    "bpf": (321, 280), "perf_event_open": (298, 241), "userfaultfd": (323, 282),
    "io_uring_setup": (425, 425), "io_uring_enter": (426, 426), "io_uring_register": (427, 427),
    "add_key": (248, 217), "request_key": (249, 218), "keyctl": (250, 219),
    "init_module": (175, 105), "finit_module": (313, 273), "delete_module": (176, 106),
    "kexec_load": (246, 104), "kexec_file_load": (320, 294), "reboot": (169, 142),
    "syslog": (103, 116), "acct": (163, 89), "iopl": (172, None), "ioperm": (173, None),
    "modify_ldt": (154, None), "vmsplice": (278, 75), "lookup_dcookie": (212, 18),
    "uselib": (134, None), "memfd_secret": (447, 447), "quotactl_fd": (443, 443),
    "open_tree_attr": (467, 467), "statmount": (457, 457), "listmount": (458, 458),
    "mbind": (237, 235), "set_mempolicy": (238, 237), "migrate_pages": (256, 238),
    "move_pages": (279, 239), "set_mempolicy_home_node": (450, 450),
    # Limits that the whole host or user shares, and work for every disk
    "io_setup": (206, 0), "inotify_init": (253, None), "inotify_init1": (294, 26),
    "sync": (162, 81), "syncfs": (306, 267),
    # The clock and the machine
    "settimeofday": (164, 170), "clock_settime": (227, 112), "adjtimex": (159, 171),
    "clock_adjtime": (305, 266), "sethostname": (170, 161), "setdomainname": (171, 162),
    # Shared memory and queues that outlive a process
    "shmget": (29, 194), "semget": (64, 190), "msgget": (68, 186), "mq_open": (240, 180),
}  # fmt: skip
# "Not implemented" makes the C library fall back to clone, which is denied above.
NOT_IMPLEMENTED: dict[str, tuple[int, int]] = {"clone3": (435, 435)}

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
    for calls, error in ((DENIED, _EPERM), (NOT_IMPLEMENTED, _ENOSYS)):
        for numbers in calls.values():
            if numbers[column] is not None:
                program += [
                    _instruction(_JUMP_IF_EQUAL, numbers[column], 0, 1),
                    _instruction(_RETURN, _ERRNO | error),
                ]
    program.append(_instruction(_RETURN, _ALLOW))
    return b"".join(program)
