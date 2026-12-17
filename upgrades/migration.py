"""Apply the verified executable within an already locked installation."""
import os
import stat

import install
import seal
from seal import require


def switch(path, source, destination):
    require(path.resolve() == path and stat.S_IMODE(path.lstat().st_mode) == 0o500,
            install.OCCUPIED)
    current = install.regular(path, seal.LIMIT)
    if current == destination:
        return
    require(current == source, install.RELEASE)
    work = path.with_name(path.name+".stage")
    with work.open("xb") as output:
        output.write(destination)
        output.flush()
        os.fchmod(output.fileno(), 0o500)
        os.fsync(output.fileno())
    work.replace(path)
    install.sync(path.parent)
    require(install.regular(path, seal.LIMIT) == destination, install.RELEASE)
