# SPDX-License-Identifier: GPL-3.0-or-later
"""Pin the two native executables for a supervised Windows inspection on Linux."""

from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from hashlib import sha256
from pathlib import PurePosixPath
from time import monotonic

from .boot_artifacts import _SHA256
from .config import ConfigurationError
from .controller import Budget, ContainmentRejected
from .evidence_manifest import canonical_json
from .qemu_executable import PinnedQemuExecutable, QemuExecutableError, open_qemu_launch_executable
from .qemu_runtime import _MAX_NUMBER
from .virtualization import _is_canonical_executable_path
from .windows_deployment import require_operator
from .windows_installer_files import _check_budget


_ERROR = "Cannot verify the pinned Windows inspection executables"


@dataclass(frozen=True, slots=True)
class WindowsProviderPins:
    """Canonical absolute paths and independently trusted whole-file digests."""

    qemu: tuple[str, str]
    swtpm: tuple[str, str]

    def __post_init__(self) -> None:
        for entry, name in ((self.qemu, "qemu-system-x86_64"), (self.swtpm, "swtpm")):
            if (
                type(entry) is not tuple or len(entry) != 2 or not _is_canonical_executable_path(entry[0])
                or PurePosixPath(entry[0]).name != name
                or type(entry[1]) is not str or _SHA256.fullmatch(entry[1]) is None
            ):
                raise ConfigurationError(_ERROR)
        if self.qemu[1] == self.swtpm[1]:
            raise ConfigurationError(_ERROR)


@dataclass(frozen=True, slots=True)
class PinnedWindowsProvider:
    qemu: PinnedQemuExecutable
    swtpm: PinnedQemuExecutable

    def require_launch_slots(self, inherited: tuple[int, ...]) -> None:
        """Check the two enrolled roles and every launch slot without opening a descriptor."""
        if type(self.qemu) is not PinnedQemuExecutable or type(self.swtpm) is not PinnedQemuExecutable:
            raise ContainmentRejected(_ERROR)
        slots = (*inherited, self.qemu.fd, self.swtpm.fd)
        if not all(type(fd) is int and 3 <= fd <= _MAX_NUMBER for fd in slots) or len(set(slots)) != len(slots):
            raise ContainmentRejected(_ERROR)
        q, t = self.qemu.facts, self.swtpm.facts
        WindowsProviderPins((q.path, q.sha256), (t.path, t.sha256))
        if (q.device, q.inode) == (t.device, t.inode):
            raise ContainmentRejected(_ERROR)

    def recheck(self) -> None:
        self.qemu.recheck()
        self.swtpm.recheck()

    def inventory(self) -> dict:
        return {
            role: {"sha256": item.facts.sha256, "bytes": item.facts.size_bytes}
            for role, item in (("qemu", self.qemu), ("swtpm", self.swtpm))
        }

    @property
    def provider_sha256(self) -> str:
        return sha256(canonical_json(self.inventory())).hexdigest()


@contextmanager
def open_windows_provider(pins: WindowsProviderPins, budget: Budget) -> Iterator[PinnedWindowsProvider]:
    """Hold both original file descriptions across the entire inspection."""
    require_operator()
    _check_budget(budget)
    if type(pins) is not WindowsProviderPins:
        raise ConfigurationError(_ERROR)
    with ExitStack() as stack:
        def hold(entry: tuple[str, str]) -> PinnedQemuExecutable:
            path, digest = entry
            return stack.enter_context(open_qemu_launch_executable(digest, budget, executable_path=path))

        try:
            pair = PinnedWindowsProvider(hold(pins.qemu), hold(pins.swtpm))
            q, t = pair.qemu.facts, pair.swtpm.facts
            if pair.qemu.fd == pair.swtpm.fd or (q.device, q.inode) == (t.device, t.inode):
                raise ConfigurationError(_ERROR)
            pair.recheck()
            budget.check()
        except TimeoutError:
            raise
        except (OSError, QemuExecutableError) as exc:
            raise ConfigurationError(_ERROR) from exc
        yield pair
        pair.recheck()
        budget.check()


def verify_inspection_provider(*, qemu: tuple[str, str], swtpm: tuple[str, str]) -> dict:
    """Read both executable files without requesting any provider or guest execution."""
    pins = WindowsProviderPins(qemu, swtpm)
    try:
        with open_windows_provider(pins, Budget("windows-provider", monotonic() + 60)) as provider:
            return {
                "schema_version": 1, "action": "verify-inspection-provider", "ok": True,
                "executables": provider.inventory(), "provider_sha256": provider.provider_sha256,
                "live_verified": False, "guest_started": False, "execution_allowed": False,
            }
    except (OSError, QemuExecutableError, ContainmentRejected):
        raise ConfigurationError(_ERROR) from None
