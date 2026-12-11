# SPDX-License-Identifier: GPL-3.0-or-later
"""Resume publication of a fully staged native packet bound by its original journal."""

from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import replace
from hashlib import sha256
from math import inf
import os
from pathlib import Path
import stat
from threading import Event

from . import boot_artifacts as boot
from .controller import Budget, RunCancelled
from .evidence_manifest import EvidenceError, _SHA256, experiment_id
from .udp_peer_probe_packet import _COMPLETE, _PENDING, _UdpProbePacketOutput, _install_completion_marker


_MAX_U64 = 2**64 - 1
type _VerifyPacket = Callable[[bytes, Callable[[str, int], bytes], Callable[[set[str]], None]], dict[str, object]]


def _require_publication_budget(budget: Budget, run_id: str, *, label: str) -> None:
    if (
        type(budget) is not Budget or budget.run_id != run_id
        or type(budget.deadline) not in (int, float) or not -inf < budget.deadline < inf
        or (budget.cancellation is not None and type(budget.cancellation) is not Event)
    ):
        raise EvidenceError(f"{label} publication requires a finite same-run budget")


def _resume_output(
    root: Path, owner_uid: int, run_id: str, identity: tuple[int, int], stack: ExitStack, *, label: str,
) -> _UdpProbePacketOutput:
    flags = boot._linux_flags()
    if os.geteuid() != owner_uid:
        raise EvidenceError(f"{label} publication recovery requires the enrolled output owner")
    chain = boot._directory_chain(root.as_posix(), owner_uid, flags[0], stack)
    parent = chain[-1]
    if stat.S_IMODE(parent.initial.st_mode) != 0o700:
        raise EvidenceError(f"{label} output root must have private 0700 permissions")
    initial = boot._entry_stat(run_id, parent.fd)
    if (
        not stat.S_ISDIR(initial.st_mode) or stat.S_IMODE(initial.st_mode) != 0o700 or initial.st_uid != owner_uid
        or initial.st_dev != parent.initial.st_dev or (initial.st_dev, initial.st_ino) != identity
    ):
        raise EvidenceError(f"The {label} directory differs from the original private publication directory")
    directory = os.open(run_id, flags[0], dir_fd=parent.fd)
    stack.callback(os.close, directory)
    if boot._state(os.fstat(directory), exact=True) != boot._state(initial, exact=True):
        raise EvidenceError(f"The original {label} publication directory changed while opening")
    chain[-1] = replace(parent, private=False)
    chain.append(boot._Directory(run_id, parent.fd, directory, initial, False))
    output = _UdpProbePacketOutput(chain, owner_uid, run_id, flags)
    output._recheck()
    return output


def _resume_marker(directory: int, *, label: str) -> str:
    names = []
    for name in (_PENDING, _COMPLETE):
        try:
            boot._entry_stat(name, directory)
        except FileNotFoundError:
            continue
        names.append(name)
    if len(names) != 1:
        raise EvidenceError(f"The original {label} directory requires exactly one staged or complete marker")
    return names[0]


def _read_private_packet_file(
    output: _UdpProbePacketOutput, name: str, limit: int, budget: Budget | None, *, label: str, sync: bool = False,
) -> tuple[bytes, os.stat_result]:
    if budget is not None:
        budget.check()
    directory = output._chain[-1]
    before = boot._entry_stat(name, directory.fd)
    if (
        not stat.S_ISREG(before.st_mode) or stat.S_IMODE(before.st_mode) != 0o600 or before.st_uid != output._uid
        or before.st_nlink != 1 or before.st_dev != directory.initial.st_dev or not 0 < before.st_size <= limit
    ):
        raise EvidenceError(f"A retained {label} publication file is outside its private file policy")
    descriptor = os.open(name, output._flags[1], dir_fd=directory.fd)
    try:
        expected = boot._state(before, exact=True)
        if boot._state(os.fstat(descriptor), exact=True) != expected:
            raise EvidenceError(f"A retained {label} publication file changed while opening")
        data = bytearray()
        while len(data) <= before.st_size:
            if budget is not None:
                budget.check()
            chunk = os.read(descriptor, min(64 * 1024, before.st_size + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        if sync:
            os.fsync(descriptor)
        if (
            len(data) != before.st_size or boot._state(os.fstat(descriptor), exact=True) != expected
            or boot._state(boot._entry_stat(name, directory.fd), exact=True) != expected
        ):
            raise EvidenceError(f"A retained {label} publication file changed during reading")
        return bytes(data), before
    finally:
        os.close(descriptor)


def _require_publication_files(
    output: _UdpProbePacketOutput, files: dict[str, os.stat_result], budget: Budget | None, *, label: str,
) -> None:
    output._recheck()
    output._require_names(set(files))
    for name, expected in files.items():
        if budget is not None:
            budget.check()
        observed = boot._entry_stat(name, output._chain[-1].fd)
        if boot._state(observed, exact=True) != boot._state(expected, exact=True):
            raise EvidenceError(f"A retained {label} publication file changed during verification")


def _resume_native_packet(
    root: Path, *, owner_uid: int, run_id: str, manifest_sha256: str, directory_device: int, directory_inode: int,
    budget: Budget, label: str, marker_limit: int, verify: _VerifyPacket,
) -> dict[str, object]:
    """Replay all anchored bytes before making the journal-pinned packet visible."""
    experiment_id(run_id)
    if (
        not isinstance(root, Path) or not boot._canonical_path(root.as_posix()) or not boot._valid_uid(owner_uid)
        or type(manifest_sha256) is not str or _SHA256.fullmatch(manifest_sha256) is None
        or type(directory_device) is not int or not 0 <= directory_device <= _MAX_U64
        or type(directory_inode) is not int or not 0 < directory_inode <= _MAX_U64
    ):
        raise EvidenceError(f"{label} publication recovery requires an exact pin")
    _require_publication_budget(budget, run_id, label=label)
    try:
        budget.check()
        with ExitStack() as stack:
            output = _resume_output(root, owner_uid, run_id, (directory_device, directory_inode), stack, label=label)
            directory = output._chain[-1].fd
            name = _resume_marker(directory, label=label)
            manifest, marker = _read_private_packet_file(output, name, marker_limit, budget, label=label, sync=True)
            if sha256(manifest).hexdigest() != manifest_sha256:
                raise EvidenceError(f"The {label} publication marker differs from the journal's pinned SHA-256")
            files = {name: marker}
            artifacts: set[str] = set()

            def require_names(names: set[str]) -> None:
                if artifacts or _COMPLETE not in names or _PENDING in names:
                    raise EvidenceError(f"The {label} verifier requires the complete packet inventory")
                artifacts.update(names - {_COMPLETE})
                output._require_names(artifacts | {name})

            def read_artifact(artifact: str, limit: int) -> bytes:
                if artifact not in artifacts or artifact in files:
                    raise EvidenceError(f"The {label} verifier requested an unexpected publication file")
                raw, files[artifact] = _read_private_packet_file(output, artifact, limit, budget, label=label)
                budget.check()
                return raw

            report = verify(manifest, read_artifact, require_names)
            if set(files) != artifacts | {name} or not artifacts:
                raise EvidenceError(f"The {label} verifier did not consume the complete publication inventory")
            if name == _PENDING:
                budget.check()
                os.fsync(directory)
            _require_publication_files(output, files, budget, label=label)
            if name == _PENDING:
                budget.check()
                _install_completion_marker(directory)
                del files[_PENDING]
            os.fsync(directory)
            verification_budget = budget if name == _COMPLETE else None
            final, installed = _read_private_packet_file(output, _COMPLETE, marker_limit, verification_budget, label=label)
            if (
                final != manifest or boot._identity(installed) != boot._identity(marker)
                or installed.st_mtime_ns != marker.st_mtime_ns
                or (name == _COMPLETE and installed.st_ctime_ns != marker.st_ctime_ns)
            ):
                raise EvidenceError(f"The {label} completion marker changed during publication recovery")
            files[_COMPLETE] = installed
            _require_publication_files(output, files, verification_budget, label=label)
            return report
    except (EvidenceError, RunCancelled, TimeoutError):
        raise
    except (OSError, ValueError, RuntimeError) as exc:
        raise EvidenceError(f"Could not recover the original {label} packet publication") from exc
