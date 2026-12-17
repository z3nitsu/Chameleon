# SPDX-License-Identifier: GPL-3.0-or-later
"""Linux monotonic clock identity for bounded host observations."""

from contextlib import ExitStack
from dataclasses import dataclass
import sys
from time import monotonic_ns

from .config import ConfigurationError
from .host_link_identity import _boot_id, _calling_proc_thread, _open_directory, _open_proc_namespace, _require_procfs
from .link_topology import NetworkNamespaceIdentity
from .smoke_journal import _host_boot_id


@dataclass(frozen=True, slots=True)
class HostClock:
    """Identity of one Linux monotonic clock as observed by the calling thread."""

    boot_id: str
    time_namespace_device: int
    time_namespace_inode: int

    def __post_init__(self) -> None:
        _host_boot_id(self.boot_id)
        if any(type(value) is not int or not 0 < value < 2**64 for value in (
            self.time_namespace_device, self.time_namespace_inode,
        )):
            raise ValueError("Invalid host time namespace")

    def require_link_scope(self, network: NetworkNamespaceIdentity) -> None:
        """Require two distinct namespace objects from the same host boot."""
        if self.boot_id != network.boot_id or (
            self.time_namespace_device, self.time_namespace_inode
        ) == (network.device, network.inode):
            raise ConfigurationError("Expected distinct time and network namespaces on the enrolled boot")

    @classmethod
    def current(cls) -> "HostClock":
        if sys.platform != "linux":
            raise OSError("Host clock inspection requires Linux")
        with ExitStack() as stack:
            proc = _open_directory(stack, "/proc")
            _require_procfs(proc)
            thread = _calling_proc_thread(proc, stack)
            _, (device, inode) = _open_proc_namespace(proc, thread, "time", stack)
            return cls(_boot_id(proc), device, inode)

    @classmethod
    def decode(cls, value: object) -> "HostClock":
        if type(value) is not dict or value.keys() != {"boot_id", "time_namespace_device", "time_namespace_inode"}:
            raise ValueError("Invalid host clock fields")
        return cls(**value)


@dataclass(frozen=True, slots=True)
class PidNamespace:
    """Linux PID namespace in which the controller reads guest process identifiers."""

    device: int
    inode: int

    def __post_init__(self) -> None:
        if any(type(value) is not int or not 0 < value < 2**64 for value in (self.device, self.inode)):
            raise ValueError("Invalid host PID namespace")

    @classmethod
    def current(cls) -> "PidNamespace":
        if sys.platform != "linux":
            raise OSError("PID namespace inspection requires Linux")
        with ExitStack() as stack:
            proc = _open_directory(stack, "/proc")
            _require_procfs(proc)
            thread = _calling_proc_thread(proc, stack)
            _, identity = _open_proc_namespace(proc, thread, "pid", stack)
            return cls(*identity)

    @classmethod
    def decode(cls, value: object) -> "PidNamespace":
        if type(value) is not dict or value.keys() != {"device", "inode"}:
            raise ValueError("Invalid host PID namespace fields")
        return cls(**value)


@dataclass(frozen=True, slots=True)
class HostClockSample:
    """A point on the calling thread's clock, checked against the enrollment."""

    clock: HostClock
    observed_at_ns: int

    def __post_init__(self) -> None:
        if type(self.clock) is not HostClock or type(self.observed_at_ns) is not int or not 0 <= self.observed_at_ns < 2**63:
            raise ValueError("Invalid host clock measurement")

    def _require_boot(self, boot_id: str) -> "HostClockSample":
        if self.clock.boot_id != boot_id:
            raise ConfigurationError("The observed host clock differs from the enrolled boot")
        return self

    @classmethod
    def current(cls, boot_id: str) -> "HostClockSample":
        try:
            sample = cls(HostClock.current(), monotonic_ns())
        except (OSError, ValueError, OverflowError, AttributeError) as exc:
            raise ConfigurationError("Could not observe the enrolled host clock") from exc
        return sample._require_boot(boot_id)

    @classmethod
    def decode(cls, value: object, boot_id: str) -> "HostClockSample":
        if type(value) is not dict or value.keys() != {"clock", "observed_at_ns"}:
            raise ConfigurationError("Expected a host clock and monotonic timestamp")
        try:
            sample = cls(HostClock.decode(value["clock"]), value["observed_at_ns"])
        except ValueError as exc:
            raise ConfigurationError("Invalid recorded host clock measurement") from exc
        return sample._require_boot(boot_id)
