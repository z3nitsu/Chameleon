# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only verification of staged Windows installation and UEFI inputs."""

from contextlib import ExitStack
from hashlib import sha256
import os
from pathlib import PurePosixPath
import stat
from time import monotonic
from uuid import uuid4

from .boot_artifacts import (
    BootArtifactError, BootArtifactPin, _check_chain, _directory_chain, _entry_stat, _hash_file, _linux_flags, _state,
)
from .config import ConfigurationError
from .controller import Budget


INPUT_LIMITS = {"media": 16 * 1024**3, "uefi_code": 16 * 1024**2, "uefi_vars": 16 * 1024**2}


def _pin(pair: tuple[str, str], owner: int) -> BootArtifactPin:
    if type(pair) is not tuple or len(pair) != 2 or any(type(part) is not str for part in pair):
        raise ConfigurationError("Each Windows input requires one absolute path and a SHA-256 digest")
    return BootArtifactPin(pair[0], owner, pair[1])


def verify_windows_inputs(
    *, media: tuple[str, str], uefi_code: tuple[str, str], uefi_vars: tuple[str, str],
) -> dict[str, object]:
    """Check all three pins together without parsing, mounting or starting a guest."""
    result, _ = inspect_inputs(media=media, uefi_code=uefi_code, uefi_vars=uefi_vars, retain_template=False)
    return result


def inspect_inputs(
    *, media: tuple[str, str], uefi_code: tuple[str, str], uefi_vars: tuple[str, str], retain_template: bool,
) -> tuple[dict[str, object], bytes]:
    """Optionally retain the bounded variable template from the same verified descriptor."""
    template = b""
    budget = Budget(uuid4().hex, monotonic() + 600)
    try:
        directory_flags, file_flags = _linux_flags()
        owner = os.geteuid()
        pins = {
            "media": _pin(media, owner),
            "uefi_code": _pin(uefi_code, owner),
            "uefi_vars": _pin(uefi_vars, owner),
        }
        if len({p.path for p in pins.values()}) != len(pins) or len({p.sha256 for p in pins.values()}) != len(pins):
            raise ConfigurationError("Windows media, UEFI code and variable template must be distinct")

        inputs = {}
        with ExitStack() as stack:
            held = {}
            for role, pin in pins.items():
                budget.check()
                path = PurePosixPath(pin.path)
                chain = _directory_chain(str(path.parent), owner, directory_flags, stack)
                parent = chain[-1]
                info = _entry_stat(path.name, parent.fd)
                limit = INPUT_LIMITS[role]
                if (
                    not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != owner
                    or stat.S_IMODE(info.st_mode) not in (0o400, 0o444) or info.st_dev != parent.initial.st_dev
                    or not 0 < info.st_size <= limit
                ):
                    raise ConfigurationError(f"Unsafe Windows {role} file type, owner, permissions or size")
                expected = _state(info, exact=True)
                fd = os.open(path.name, file_flags, dir_fd=parent.fd)
                stack.callback(os.close, fd)
                if os.get_inheritable(fd) or _state(os.fstat(fd), exact=True) != expected:
                    raise ConfigurationError(f"Windows {role} changed while opening")
                held[role] = (chain, path.name, fd, info)

            # Open every file before the long media read, then recheck the full set.
            for role, (_, _, fd, info) in held.items():
                digest = _hash_file(fd, info.st_size, check_budget=budget.check)
                if digest != pins[role].sha256:
                    raise ConfigurationError(f"Windows {role} SHA-256 mismatch")
                if role == "uefi_vars" and retain_template:
                    template = os.pread(fd, info.st_size, 0)
                    if len(template) != info.st_size or sha256(template).hexdigest() != digest:
                        raise ConfigurationError("UEFI template changed during inspection")
                inputs[role] = {"sha256": digest, "bytes": info.st_size}

            for role, (chain, name, fd, info) in held.items():
                expected = _state(info, exact=True)
                _check_chain(chain)
                if (
                    _state(os.fstat(fd), exact=True) != expected
                    or _state(_entry_stat(name, chain[-1].fd), exact=True) != expected
                ):
                    raise ConfigurationError(f"Windows {role} changed during inspection")
                _check_chain(chain)
            budget.check()
    except TimeoutError:
        raise ConfigurationError("Windows input verification timed out") from None
    except (BootArtifactError, OSError):
        raise ConfigurationError("Windows input verification requires protected Linux files and valid pins") from None
    return {"ok": True, "execution_allowed": False, "guest_started": False, "inputs": inputs}, template
