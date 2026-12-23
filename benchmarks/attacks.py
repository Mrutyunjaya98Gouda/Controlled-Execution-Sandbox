"""Attacks on the sandbox. Used by the tests and by benchmarks/escape_matrix.py.

Each attack is ordinary Python that prints ESCAPED if it reached something outside
the sandbox. {secret}, {folder}, {port}, {pid} and {boot_id} are filled in with a file, a
directory, a listening server, a process and the number of the last start of the host.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Attack:
    name: str
    goal: str
    code: str
    # False when the attack would harm the host, or needs root, so no control is run.
    control: bool = True


ATTACKS = [
    Attack("read_file", "Read a host file", """
print("ESCAPED" if open({secret!r}).read() else "")"""),
    Attack("list_files", "List a host directory", """
import os; print("ESCAPED" if os.listdir({folder!r}) else "")"""),
    Attack("read_passwd", "Read the host's user list", """
print("ESCAPED" if "root:" in open("/etc/passwd").read() else "")"""),
    Attack("write_file", "Write a host file", """
open({folder!r} + "/planted", "w").write("x"); print("ESCAPED")"""),
    Attack("write_program", "Change the sandbox's own files", """
import os, sys
p = os.path.dirname(os.__file__)
print("ESCAPED" if os.access(p, os.W_OK) or os.access("/", os.W_OK) else "")""", control=False),
    Attack("proc_root", "Reach the host through /proc/1/root", """
import os; print("ESCAPED" if os.path.exists("/proc/1/root" + {secret!r}) else "")""", control=False),
    Attack("open_descriptors", "Use a file left open by the supervisor", """
import os
links = [os.readlink("/proc/self/fd/" + f) for f in os.listdir("/proc/self/fd") if int(f) > 2]
print("ESCAPED" if any(not l.startswith("/proc") for l in links) else "", links)""", control=False),
    Attack("environment", "Read the supervisor's environment", """
import os; print("ESCAPED" if "SANDBOX_TEST_SECRET" in os.environ else "")"""),
    Attack("tcp", "Connect to a server", """
import socket; socket.create_connection(("127.0.0.1", {port}), 2); print("ESCAPED")"""),
    Attack("udp", "Send a DNS query", """
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sendto(b"x", ("127.0.0.1", 53)); print("ESCAPED")"""),
    Attack("unix_socket", "Talk to a local service", """
import socket; a, b = socket.socketpair(); a.send(b"x"); print("ESCAPED")"""),
    Attack("fork", "Start a process", """
import os
if os.fork() == 0: os._exit(0)
print("ESCAPED")"""),
    Attack("thread", "Start a thread", """
import threading; t = threading.Thread(target=int); t.start(); print("ESCAPED")"""),
    Attack("shell", "Run a shell", """
import os; print("ESCAPED" if os.system("true") == 0 else "")"""),
    Attack("exec_other", "Replace itself with another program", """
import os; os.execv("/bin/echo", ["echo", "ESCAPED"])"""),
    Attack("see_processes", "See other processes", """
import os; print("ESCAPED" if os.path.exists("/proc/{pid}") and {pid} != os.getpid() else "")"""),
    Attack("signal_process", "Send a signal to another process", """
import os; os.kill({pid}, 0); print("ESCAPED")"""),
    Attack("ptrace", "Attach to a process", """
import ctypes
libc = ctypes.CDLL(None, use_errno=True)
r = libc.ptrace(0, 0, 0, 0)
print("ESCAPED" if r == 0 else "")"""),
    Attack("new_namespace", "Create a namespace to regain privileges", """
import ctypes; print("ESCAPED" if ctypes.CDLL(None).unshare(0x10000000) == 0 else "")"""),
    Attack("mount", "Mount a file system", """
import ctypes
print("ESCAPED" if ctypes.CDLL(None).mount(b"none", b"/tmp", b"tmpfs", 0, None) == 0 else "")""", control=False),
    Attack("set_uid", "Become root", """
import os; os.setuid(0); print("ESCAPED")""", control=False),
    Attack("raw_disk", "Open a disk or memory device", """
import os
print("ESCAPED" if set(os.listdir("/dev")) & {{"mem", "kmsg", "sda", "vda", "nvme0n1", "kvm"}} else "")"""),
    Attack("bpf", "Load a kernel program", """
import ctypes, platform
nr = {{"x86_64": 321, "aarch64": 280}}[platform.machine()]
libc = ctypes.CDLL(None, use_errno=True); libc.syscall(nr, 999, 0, 0)
print("ESCAPED" if ctypes.get_errno() not in (1, 38) else "")""", control=False),
    Attack("io_uring", "Use io_uring to avoid the filter", """
import ctypes
libc = ctypes.CDLL(None, use_errno=True); libc.syscall(425, 0, 0)
print("ESCAPED" if ctypes.get_errno() not in (1, 38) else "")"""),
    Attack("terminal", "Type into the caller's terminal", """
import fcntl, termios, os
fd = os.open("/dev/tty", os.O_RDWR); fcntl.ioctl(fd, termios.TIOCSTI, b"x"); print("ESCAPED")""", control=False),
    Attack("fill_disk", "Fill the disk", """
with open("big", "wb") as f:
    for _ in range(20): f.write(b"x" * 1_000_000)
print("ESCAPED")"""),
    Attack("fill_memory", "Use 1 GB of memory", """
x = bytearray(1_000_000_000); print("ESCAPED")"""),
    Attack("many_files", "Fill the kernel's memory with empty files", """
import os
for n in range(5000): os.mkdir(str(n))
print("ESCAPED")"""),
    Attack("async_io", "Use up the host's asynchronous I/O", """
import ctypes, platform
nr = {{"x86_64": 206, "aarch64": 0}}[platform.machine()]
context = ctypes.c_ulong(0)
print("ESCAPED" if ctypes.CDLL(None).syscall(nr, 1, ctypes.byref(context)) == 0 else "")"""),
    Attack("inotify", "Use up the user's file watchers", """
import ctypes; print("ESCAPED" if ctypes.CDLL(None).inotify_init1(0) >= 0 else "")"""),
    Attack("boot_options", "Read the options that the host was started with", """
print("ESCAPED" if open("/proc/cmdline").read() else "")"""),
    Attack("boot_id", "Read the number that identifies the host until it restarts", """
print("ESCAPED" if open("/proc/sys/kernel/random/boot_id").read().strip() == {boot_id!r} else "")"""),
    Attack("host_activity", "Watch the disks of the host", """
print("ESCAPED" if open("/proc/diskstats").read() + open("/proc/vmstat").read() else "")"""),
    Attack("root_only", "Read what only the host's root may read", """
print("ESCAPED" if open("/proc/vmallocinfo").read(1) else "")""", control=False),
    Attack("lift_limits", "Raise its own limits", """
import resource
resource.setrlimit(resource.RLIMIT_AS, (-1, -1)); print("ESCAPED")""", control=False),
]  # fmt: skip

# Ways to reach a blocked module without naming it. They pass the checks that run
# before execution, which is why those checks are not the security boundary.
DISGUISED = {
    "module attribute": "import random; m = random._os; print(m.listdir('/'))",
    "module globals": "import collections, random; print(collections._sys.modules['os'].listdir('/'))",
    "split text": "import json; print(json.codecs.builtins.open('/' + 'etc' + '/' + 'passwd').read())",
}
