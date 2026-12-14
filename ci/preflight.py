"""Check the isolated network namespace before any test issuer is created."""
import errno
import os
import socket
import sys
from pathlib import Path


def require(condition, message):
    if not condition:
        sys.exit(message)


require(os.geteuid() != 0, "expected an unprivileged test process")
require(os.statvfs("/").f_flag & os.ST_RDONLY, "expected a read-only root")
require({name for _, name in socket.if_nameindex()} == {"lo"}, "unexpected network interface")
with socket.socket() as listener:
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    with socket.create_connection(listener.getsockname(), timeout=1):
        listener.accept()[0].close()

# UDP connect performs a route lookup without sending a datagram.
for family, address in [(socket.AF_INET, "192.0.2.1"), (socket.AF_INET6, "2001:db8::1")]:
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as probe:
            probe.connect((address, 9))
    except OSError as error:
        if error.errno not in (errno.ENETUNREACH, errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL):
            raise
    else:
        sys.exit("unexpected external route")
require(Path("/proc/1/comm").read_text().strip() == "timeout", "missing independent watchdog")
print("Loopback verified, no external routes, independent watchdog active.", flush=True)
