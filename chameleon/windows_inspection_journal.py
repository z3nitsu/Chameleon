# SPDX-License-Identifier: GPL-3.0-or-later
"""Private, append-only records for a Windows inspection or evidence transfer."""

from contextlib import ExitStack
from dataclasses import dataclass, field
from hashlib import sha256
import os
from pathlib import Path
import stat

from . import boot_artifacts as boot
from . import windows_snapshot as cold
from .config import ConfigurationError
from .controller import Budget
from .evidence_manifest import canonical_json
from .linux_file_publication import private_receipt_output


def _require(condition: bool) -> None:
    if not condition:
        raise ConfigurationError("Windows inspection requires a separate, stable private journal")


@dataclass(slots=True)
class InspectionJournal:
    path: Path
    chain: list[boot._Directory]
    stack: ExitStack
    records: dict[str, cold._File] = field(default_factory=dict)
    digests: dict[str, str] = field(default_factory=dict)

    @classmethod
    def open(cls, stack: ExitStack, path: Path, state: str, registry: Path | str) -> "InspectionJournal":
        _require(isinstance(path, Path))
        directory = cold._path(str(path))
        for source in (cold._path(state), cold._path(str(registry))):
            _require(not directory.is_relative_to(source) and not source.is_relative_to(directory))
        return cls.open_empty(stack, path)

    @classmethod
    def open_empty(cls, stack: ExitStack, path: Path) -> "InspectionJournal":
        """Lease a new private journal. Inspection callers must also check the state and registry paths."""
        import fcntl

        _require(isinstance(path, Path))
        directory = cold._path(str(path))
        dirs, _ = boot._linux_flags()
        chain = boot._directory_chain(str(directory), os.geteuid(), dirs, stack)
        root = chain[-1]
        _require(stat.S_IMODE(root.initial.st_mode) == 0o700)
        fcntl.flock(root.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        # Keep the original lease alive if its working slot is reopened.
        stack.callback(os.close, os.dup(root.fd))
        with os.scandir(root.fd) as entries:
            _require(next(entries, None) is None)
        boot._check_chain(chain)
        return cls(path, chain, stack)

    def _check_pins(self) -> None:
        import fcntl

        fcntl.flock(self.chain[-1].fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        boot._check_chain(self.chain, exact_private=False)
        for name, item in self.records.items():
            item.check(self.chain[-1].fd, name)

    def check(self) -> None:
        self._check_pins()
        remaining = set(self.records)
        with os.scandir(self.chain[-1].fd) as entries:
            for entry in entries:
                _require(entry.name in remaining)
                remaining.remove(entry.name)
        _require(not remaining)

    def publish(self, name: str, receipt: dict, budget: Budget) -> None:
        """Sync before handoff and pin the exact published bytes until the end of inspection."""
        def check(_: int) -> None:
            # The publisher can hold one temporary entry until rename.
            self._check_pins()
            budget.check()

        self.check()
        root = self.chain[-1]
        raw = canonical_json(receipt)
        with private_receipt_output(self.path / name, expected_parent=root.initial, check_parent=check) as write:
            write(raw)
        _, flags = boot._linux_flags()
        fd = cold._open(self.stack, root.fd, name, flags)
        item = cold._File(fd, os.fstat(fd))
        _require(stat.S_IMODE(item.info.st_mode) == 0o600 and item.info.st_nlink == 1
                 and item.info.st_uid == os.geteuid() and item.info.st_dev == root.initial.st_dev
                 and os.pread(fd, len(raw) + 1, 0) == raw)
        self.records[name] = item
        self.check()
        self.digests[name] = sha256(raw).hexdigest()
