# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise one temporary file before the reviewed simulator probes."""

import os
import sys
from tempfile import TemporaryDirectory

from chameleon import network_smoke_protocol


_ACTIVITY = b"chameleon network fixture\n"


def _exercise_filesystem() -> None:
    with TemporaryDirectory(prefix="chameleon-network-", dir="/tmp") as directory:
        path = f"{directory}/activity.txt"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        descriptor = os.open(path, flags, 0o600)
        try:
            remaining = memoryview(_ACTIVITY)
            while remaining:
                written = os.write(descriptor, remaining)
                if written <= 0:
                    raise OSError("The network fixture could not write its activity file")
                remaining = remaining[written:]
        finally:
            os.close(descriptor)
        os.unlink(path)


def main(arguments: list[str]) -> int:
    if not arguments:
        _exercise_filesystem()
    return network_smoke_protocol.main(arguments)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
