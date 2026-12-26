# SPDX-License-Identifier: GPL-3.0-or-later
"""Record outstanding operations before touching either of two fallible storage domains."""

from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path
import re
from typing import Literal
from uuid import uuid4

from . import boot_artifacts as boot
from .application_integrity import JournalDamage, StorageQuarantined, checked, protected
from .application_recovery import _read, publish_record
from .application_registry import Storage, _STATE, _WITNESS, _auxiliary, _identity, _key, _present
from .evidence_manifest import canonical_json


def pending(fd: int, enrollment: str) -> bool:
    return _present(fd, "incident-" + enrollment) or _present(fd, "running-" + enrollment)


@dataclass
class Witness:
    fd: int
    flags: int
    enrollment: str
    incident: bytes
    existing: bool
    running: bytes | None = None
    finalized: bool = False

    @property
    def pin(self) -> str:
        return sha256(self.incident).hexdigest()

    @property
    def run_id(self) -> str | None:
        if self.running is None:
            return None
        data = checked(self.running, required=True)
        if (data.keys() != {"incident_sha256", "run_id", "integrity"} or data["incident_sha256"] != self.pin
                or not isinstance(data["run_id"], str) or not re.fullmatch("[a-f0-9]{32}", data["run_id"])):
            raise JournalDamage("Unexpected witnessed run identity")
        return data["run_id"]

    def record_run(self, run_id: str) -> None:
        raw = canonical_json(protected({"incident_sha256": self.pin, "run_id": run_id}))
        name = "running-" + self.enrollment
        publish_record(self.fd, self.flags, name, raw)
        if (_read(self.fd, self.flags, name) != raw
                or _read(self.fd, self.flags, "incident-" + self.enrollment) != self.incident):
            raise JournalDamage("Witnessed run changed before launch")
        self.running = raw

    def clear(self) -> None:
        names = [("running-" + self.enrollment, self.running), ("incident-" + self.enrollment, self.incident)]
        for name, raw in names:
            if raw is None:
                if _present(self.fd, name):
                    raise JournalDamage("Unexpected witnessed run")
            elif _read(self.fd, self.flags, name) != raw:
                raise JournalDamage("Witness changed during recovery")
        for name, raw in names:
            if raw is None:
                continue
            os.unlink(name, dir_fd=self.fd)
            try:
                os.fsync(self.fd)
            except OSError:
                publish_record(self.fd, self.flags, name, raw)
                raise


def match(witness: Witness | None, storage: Storage | None) -> None:
    if witness is None:
        if storage is None or storage.witness is None:
            return
    elif (storage is not None and storage.witness is not None and storage.enrollment == witness.enrollment
          and os.path.samestat(os.fstat(storage.witness), os.fstat(witness.fd))):
        return
    raise StorageQuarantined("Witness and storage enrollment differ")


@contextmanager
def watch_root(
    root: Path, action: Literal["launch", "inspect", "recover", "backup"], *, expected: str | None = None,
    idle_incident: str | None = None,
) -> Iterator[Witness | None]:
    """Hold a per-binding lease across root lookup, journal recovery and final checks."""
    setting = os.environ.get(_WITNESS)
    if setting is None:
        if expected is not None or idle_incident is not None or action == "backup":
            raise StorageQuarantined("Recovery selection requires a storage witness")
        yield None
        return

    import fcntl

    state = os.environ.get(_STATE)
    if not state or not boot._canonical_path(state):
        raise StorageQuarantined("Require the original storage state setting")
    with ExitStack() as stack:
        fd = _auxiliary(stack, setting, root, Path(state))
        _, flags = boot._linux_flags()
        peer = "binding-" + _key(root)
        raw = _read(fd, flags, peer)
        binding = checked(raw, required=True)
        enrollment = sha256(raw).hexdigest()
        if (binding.get("version") != 2 or binding.get("uid") != os.geteuid()
                or binding.get("witness") != _identity(fd, Path(setting))
                or binding["root"]["path_sha256"] != _key(root) or binding["state"]["path_sha256"] != _key(Path(state))
                or expected is not None and expected != enrollment):
            raise StorageQuarantined("Storage witness identity differs")
        lock = os.open(peer, flags, dir_fd=fd)
        stack.callback(os.close, lock)
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)

        def recheck() -> None:
            if (not os.path.samestat(os.fstat(lock), boot._entry_stat(peer, fd))
                    or _read(fd, flags, peer) != raw):
                raise JournalDamage("Storage witness binding changed")

        recheck()
        if action == "backup":
            # Serialize with launch before taking the journal lease. A read-only
            # snapshot must never create or clear an incident.
            if pending(fd, enrollment):
                raise StorageQuarantined("Outstanding storage incident prevents backup")
            yield None
            recheck()
            return
        name = "incident-" + enrollment
        run = "running-" + enrollment
        existing = _present(fd, name)
        if idle_incident is not None and not existing:
            raise StorageQuarantined("No outstanding storage incident to confirm")
        if existing:
            if action == "launch":
                raise StorageQuarantined("Outstanding storage incident requires explicit recovery")
            incident = _read(fd, flags, name)
            data = checked(incident, required=True)
            if (data.keys() != {"enrollment", "id", "integrity"} or data["enrollment"] != enrollment
                    or not isinstance(data["id"], str) or not re.fullmatch("[a-f0-9]{32}", data["id"])):
                raise JournalDamage("Invalid witness incident")
        else:
            if _present(fd, run):
                raise JournalDamage("Missing witness incident")
            incident = canonical_json(protected({"enrollment": enrollment, "id": uuid4().hex}))
            publish_record(fd, flags, name, incident)
            if _read(fd, flags, name) != incident:
                raise JournalDamage("Witness incident changed before storage access")
        ticket = Witness(fd, flags, enrollment, incident, existing, _read(fd, flags, run) if _present(fd, run) else None)
        # Exceptions and power loss both leave the intent in place. An inspection
        # can close its own intent, never an earlier one.
        yield ticket
        try:
            recheck()
            if action == "recover" or (action == "inspect" and not existing) or (action == "launch" and ticket.finalized):
                ticket.clear()
        except OSError as exc:
            raise StorageQuarantined("Witness update failed. Verify storage before retrying") from exc
