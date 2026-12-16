"""One keyboard and a private decision channel. No network or file access after startup."""
import ctypes
import errno
import os
import select
import sys
import time

LIMIT = 240
CALLS = ("read write exit exit_group rt_sigreturn rt_sigaction rt_sigprocmask sigaltstack "
         "brk mmap munmap mremap mprotect madvise futex clock_gettime getrandom poll ppoll "
         "pselect6 close fstat getpid gettid").split()


def confine():
    lib = ctypes.CDLL("libseccomp.so.2")
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
    lib.seccomp_load.argtypes = [ctypes.c_void_p]
    deny = 0x00050000 | errno.EPERM
    allow = 0x7fff0000
    policy = lib.seccomp_init(deny)
    if not policy:
        raise RuntimeError("filter")
    for name in CALLS:
        number = lib.seccomp_syscall_resolve_name(name.encode())
        if number < 0 or lib.seccomp_rule_add(policy, allow, number, 0):
            raise RuntimeError("filter rule")
    if lib.seccomp_load(policy):
        raise RuntimeError("filter load")


def read(fd, end, limit=1024):
    # A single local sequenced packet. Oversize packets never become commands.
    poll = select.poll()
    poll.register(fd, select.POLLIN)
    remaining = int(1000 * (end - time.monotonic()))
    if remaining <= 0 or not poll.poll(remaining):
        raise TimeoutError
    data = os.read(fd, 1 if fd == 0 else limit + 1)
    if not data or len(data) > limit:
        raise EOFError
    return data


def send(fd, data):
    if not data or len(data) > 1024 or os.write(fd, data) != len(data):
        raise EOFError


def keyboard(end, limit=64):
    line = bytearray()
    while True:
        part = read(0, end, 1)
        if part == b"\n":
            return bytes(line) if 0 < len(line) <= limit else b"invalid"
        if len(line) <= limit:
            line.extend(part)


def channels(count, end):
    """Consume the launcher's fixed header before the tag or keyboard is available."""
    if len(sys.argv) != 1:
        raise EOFError
    handles = []
    for _ in range(count):
        raw = b"".join(read(0, end, 1) for _ in range(4))
        handle = int.from_bytes(raw, "big", signed=True)
        if handle < 3 or handle in handles:
            raise EOFError
        handles.append(handle)
    return handles


def terminal():
    confine()
    end = time.monotonic() + LIMIT
    fd, = channels(1, end)
    tag = keyboard(end)
    send(fd, tag)
    if read(fd, end) != b"bound":
        raise EOFError
    send(1, b"Ready. Type review or quit.\n")
    while True:
        command = keyboard(end)
        if command == b"quit":
            return
        send(fd, command)
        answer = read(fd, min(end, time.monotonic() + 8))
        send(1, answer + b"\n")


if __name__ == "__main__":
    try:
        terminal()
    except (EOFError, OSError):
        sys.exit(0)
