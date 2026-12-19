# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded reads through pinned Linux directories."""

from contextlib import ExitStack
import os
from pathlib import Path
import stat

from . import boot_artifacts
from .config import ConfigurationError


def private_path(path: Path, label: str) -> Path:
    absolute = path.absolute()
    if not boot_artifacts._canonical_path(absolute.as_posix()):
        raise ConfigurationError(f"The {label} path must be a canonical Linux path")
    return absolute


def read_operator_file(
    path: Path, *, limit: int, label: str, private: bool = False, allow_empty: bool = False,
) -> bytes:
    absolute = private_path(path, label)
    account_uid = os.geteuid()
    try:
        directory_flags, file_flags = boot_artifacts._linux_flags()
        with ExitStack() as stack:
            parent_path = str(absolute.parent)
            parent_uid = boot_artifacts._entry_stat(parent_path, None).st_uid
            if parent_uid not in (0, account_uid):
                raise ConfigurationError(f"The {label} directory must be owned by root or the operator")
            chain = boot_artifacts._directory_chain(parent_path, parent_uid, directory_flags, stack)
            parent = chain[-1]
            initial = boot_artifacts._entry_stat(absolute.name, parent.fd)
            if private and (
                parent_uid != account_uid or stat.S_IMODE(parent.initial.st_mode) != 0o700
                or initial.st_uid != account_uid or stat.S_IMODE(initial.st_mode) != 0o600
            ):
                raise ConfigurationError(f"The {label} requires a private operator directory and file")
            if (
                not stat.S_ISREG(initial.st_mode) or initial.st_nlink != 1 or initial.st_dev != parent.initial.st_dev
                or initial.st_uid not in (0, account_uid) or initial.st_mode & 0o022
                or not (0 if allow_empty else 1) <= initial.st_size <= limit
            ):
                raise ConfigurationError(f"The {label} must be a bounded, protected regular file")
            descriptor = os.open(absolute.name, file_flags, dir_fd=parent.fd)
            stack.callback(os.close, descriptor)
            expected = boot_artifacts._state(initial, exact=True)
            if boot_artifacts._state(os.fstat(descriptor), exact=True) != expected:
                raise ConfigurationError(f"The {label} changed while opening")
            data = bytearray()
            while len(data) <= initial.st_size:
                chunk = os.read(descriptor, min(64 * 1024, initial.st_size + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
            if (
                len(data) != initial.st_size
                or boot_artifacts._state(os.fstat(descriptor), exact=True) != expected
                or boot_artifacts._state(boot_artifacts._entry_stat(absolute.name, parent.fd), exact=True) != expected
            ):
                raise ConfigurationError(f"The {label} changed during inspection")
            boot_artifacts._check_chain(chain)
            return bytes(data)
    except (OSError, boot_artifacts.BootArtifactError) as exc:
        raise ConfigurationError(f"The {label} could not be safely opened or read") from exc
