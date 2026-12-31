# SPDX-License-Identifier: GPL-3.0-or-later
"""Reconstruct both paused provider commands from an independently verified deployment."""

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import re

from .controller import ContainmentRejected
from .qemu_executable import PinnedQemuExecutable
from .qemu_runtime import _MAX_ARGV
from .windows_deployment import read_deployment
from .windows_installer import RestoredProfile
from .windows_paused_inspection import _inspection_children, guard_arguments_sha256
from .windows_provider import PinnedWindowsProvider, WindowsProviderPins
from .windows_trial_hardware import TrialProfile


_SLOT = re.compile(rb"(?:,fd=|,clientfd=|=/proc/self/fd/)([1-9][0-9]{0,9})(?=[,\x00])")
_ERROR = "The paused Windows provider commands differ from the approved deployment"


def _require(ok: bool) -> None:
    if not ok:
        raise ContainmentRejected(_ERROR)


def _arguments(raw: bytes) -> bytes:
    _require(type(raw) is bytes and 0 < len(raw) <= _MAX_ARGV)
    executable, _, arguments = raw.partition(b"\0")
    _require(bool(executable) and arguments.endswith(b"\0") and not arguments.startswith(b"\0")
             and b"\0\0" not in arguments)
    return arguments


def intent_digests(qemu: bytes, swtpm: bytes) -> dict[str, str]:
    """Match the guard record format, which excludes the separately enrolled executable path."""
    return {role: sha256(_arguments(raw)).hexdigest() for role, raw in (("qemu", qemu), ("swtpm", swtpm))}


@dataclass(frozen=True, slots=True)
class ProviderLayout:
    """Descriptor numbers from two fully reconstructed, disk-only provider commands."""

    profile: RestoredProfile
    state_fd: int
    control_fd: int


def provider_layout(plan: dict, pins: WindowsProviderPins, qemu: bytes, swtpm: bytes) -> ProviderLayout:
    """Only slot numbers are dynamic. Never open a descriptor or path obtained from these bytes."""
    _require(type(pins) is WindowsProviderPins)
    try:
        monitor, link, code, variables, disk = map(int, _SLOT.findall(_arguments(qemu)))
        state, control = map(int, _SLOT.findall(_arguments(swtpm)))
        slots = monitor, link, code, variables, disk, state, control
        _require(all(3 <= number < 2**31 for number in slots) and len(set(slots)) == len(slots))
        profile = RestoredProfile._from_plan(
            plan, monitor_fd=monitor, tpm_fd=link, code_fd=code, vars_fd=variables, disk_fd=disk,
        )
        children = _inspection_children(profile, state, control, None)
        for child, pin, raw in zip(children, (pins.qemu, pins.swtpm), (qemu, swtpm), strict=True):
            _require(raw == b"".join(word.encode("ascii") + b"\0" for word in (pin[0], *child.arguments)))
    except (KeyError, ValueError, TypeError) as exc:
        raise ContainmentRejected(_ERROR) from exc
    return ProviderLayout(profile, state, control)


def provider_arguments(plan: dict, pins: WindowsProviderPins, qemu: bytes, swtpm: bytes) -> dict[str, str]:
    """Check the complete layout before returning the guard argument digests."""
    provider_layout(plan, pins, qemu, swtpm)
    return intent_digests(qemu, swtpm)


@dataclass(frozen=True, slots=True)
class TrialProviderLayout:
    """Launch slots for one paused trial, before QEMU duplicates the writer."""

    profile: TrialProfile
    state_fd: int
    control_fd: int

    def require_intents(self, qemu_sha256: str, swtpm_sha256: str) -> None:
        """Bind the controller's own machine settings and launch slots to both guard records."""
        _require(type(self.profile) is TrialProfile)
        base = self.profile.restored
        slots = (base.monitor_fd, base.tpm_fd, base.code_fd, base.vars_fd, base.disk_fd,
                 self.profile.writer_fd, self.state_fd, self.control_fd)
        _require(all(type(number) is int and 3 <= number < 2**31 for number in slots))
        _require(len(set(slots)) == len(slots))
        _, tpm = _inspection_children(base, self.state_fd, self.control_fd, None)
        _require(guard_arguments_sha256(self.profile.qemu_arguments()) == qemu_sha256)
        _require(guard_arguments_sha256(tpm.arguments) == swtpm_sha256)


def trial_provider_layout(plan: dict, pins: WindowsProviderPins, qemu: bytes, swtpm: bytes) -> TrialProviderLayout:
    """Verify the entire trial command pair without admitting it to the disk-only guard."""
    _arguments(qemu)
    base, marker, suffix = qemu.partition(b"\0-add-fd\0")
    _require(bool(marker))
    layout = provider_layout(plan, pins, base + b"\0", swtpm)
    try:
        writer, = map(int, _SLOT.findall(suffix))
        _require(writer not in (layout.state_fd, layout.control_fd))
        profile = TrialProfile(layout.profile, writer)
        expected = b"".join(word.encode("ascii") + b"\0" for word in (pins.qemu[0], *profile.qemu_arguments()))
        _require(qemu == expected)
    except ValueError as exc:
        raise ContainmentRejected(_ERROR) from exc
    return TrialProviderLayout(profile, layout.state_fd, layout.control_fd)


@dataclass(frozen=True, slots=True)
class SupervisorCommands:
    """Independent startup inputs for the Linux process observer."""

    deployment: Path
    deployment_sha256: str
    provider: PinnedWindowsProvider
    controller_image: PinnedQemuExecutable

    def load(self, deployment_sha256: str, vm_uuid: str, provider_sha256: str) -> dict:
        _require(type(self.provider) is PinnedWindowsProvider and deployment_sha256 == self.deployment_sha256)
        self.provider.recheck()
        _require(self.provider.provider_sha256 == provider_sha256)
        plan = read_deployment(self.deployment, self.deployment_sha256)["deployment"]
        _require(plan["vm_uuid"] == vm_uuid)
        return plan

    @property
    def pins(self) -> WindowsProviderPins:
        q, t = self.provider.qemu.facts, self.provider.swtpm.facts
        return WindowsProviderPins((q.path, q.sha256), (t.path, t.sha256))
