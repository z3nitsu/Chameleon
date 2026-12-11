# SPDX-License-Identifier: GPL-3.0-or-later
"""Read paired simulator egress counters under one guest identity pin."""

from __future__ import annotations

import subprocess
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from math import isfinite
from time import monotonic_ns

from . import simulator_netem as netem
from .host_link_identity import PinnedNetworkNamespace, pin_network_namespace
from .link_topology import LinkTopologyError, NetworkNamespaceIdentity, _ifindex
from .qdisc_statistics import QdiscStatisticsError, inspect_qdisc_statistics
from .route_netlink import LinkIdentity, RouteNetlinkError
from .simulator_netem import SimulatorNetemError, SimulatorNetemObservation


MAX_SIMULATOR_QDISC_SAMPLE_NS = 5_000_000_000
_MAX_CLOCK_NS = 2**63 - 1
_NS_PER_SECOND = 1_000_000_000
_READ_STATISTICS = (netem._TC, "-json", "-details", "-statistics", "qdisc", "show", "dev", netem._INTERFACE, "invisible")


@dataclass(frozen=True, slots=True)
class SimulatorQdiscSample:
    """An exact guest-monotonic read bracket and its original tc JSON."""

    namespace: NetworkNamespaceIdentity
    before_ns: int
    after_ns: int
    raw_qdisc: bytes = field(repr=False)

    def __post_init__(self) -> None:
        if (
            type(self.namespace) is not NetworkNamespaceIdentity
            or type(self.before_ns) is not int or type(self.after_ns) is not int
            or not 0 <= self.before_ns < self.after_ns <= _MAX_CLOCK_NS
            or self.after_ns - self.before_ns > MAX_SIMULATOR_QDISC_SAMPLE_NS
            or type(self.raw_qdisc) is not bytes or not 0 < len(self.raw_qdisc) <= netem._MAX_OUTPUT_BYTES
        ):
            raise SimulatorNetemError("The simulator qdisc sample requires a bounded guest observation")


def _require_deadline(deadline: float) -> None:
    try:
        valid = type(deadline) in (float, int) and isfinite(deadline)
    except OverflowError:
        valid = False
    if not valid:
        raise SimulatorNetemError("Simulator qdisc sampling requires a finite guest deadline")
    netem._remaining(deadline)


def _require_retained_settings(observation: SimulatorNetemObservation) -> None:
    if (
        type(observation) is not SimulatorNetemObservation or not _ifindex(observation.ifindex)
        or type(observation.kernel_release) is not str or type(observation.tc_version) is not str
    ):
        raise SimulatorNetemError("Simulator qdisc sampling requires the original configured egress observation")
    plan = observation.plan
    if plan is None:
        kind, handle, seed = "pfifo_fast", "0:", None
        netem._require_baseline(observation.raw_qdisc)
    else:
        # Check the approved plan shape without executing its command.
        netem._add_arguments(plan)
        kind, handle, seed = "netem", "1:", netem._verify_netem(observation.raw_qdisc, plan)
    if (
        (observation.qdisc_kind, observation.qdisc_handle) != (kind, handle)
        or type(observation.observed_seed) is not type(seed) or observation.observed_seed != seed
    ):
        raise SimulatorNetemError("The retained simulator qdisc settings differ from the reviewed profile")


class _SimulatorQdiscSampler:
    def __init__(
        self, observation: SimulatorNetemObservation, namespace: PinnedNetworkNamespace,
        link: LinkIdentity, executable: tuple[int, ...],
    ) -> None:
        self._observation = observation
        self._namespace = namespace
        self._identity = namespace.identity
        self._link = link
        self._executable = executable
        self._active = True

    def _require_current(self) -> None:
        netem._recheck(self._namespace, self._link, self._executable)
        if self._namespace.identity != self._identity or netem._require_paired_init() != self._observation.kernel_release:
            raise SimulatorNetemError("The simulator kernel or namespace no longer matches the original qdisc context")

    def sample(self, *, deadline: float) -> SimulatorQdiscSample:
        """Observe the fixed eth0 scheduler using the original live guest pin."""
        if not self._active:
            raise SimulatorNetemError("The simulator qdisc sampler context is no longer active")
        _require_deadline(deadline)
        before_ns = monotonic_ns()
        deadline = min(deadline, (before_ns + MAX_SIMULATOR_QDISC_SAMPLE_NS) / _NS_PER_SECOND)
        sample = None
        try:
            self._require_current()
            raw = netem._run_tc(_READ_STATISTICS, deadline)
            statistics = inspect_qdisc_statistics(raw, plan=self._observation.plan, calibration_baseline=False)
            if statistics.seed != self._observation.observed_seed:
                raise SimulatorNetemError("The simulator qdisc seed changed after configuration")
            self._require_current()
            after_ns = monotonic_ns()
            netem._remaining(deadline)
            sample = SimulatorQdiscSample(self._identity, before_ns, after_ns, raw)
            return sample
        except (InterruptedError, TimeoutError):
            raise
        except (OSError, subprocess.SubprocessError, LinkTopologyError, RouteNetlinkError, QdiscStatisticsError) as exc:
            raise SimulatorNetemError("The pinned simulator qdisc statistics could not be verified") from exc
        finally:
            if sample is None:
                self._active = False


@contextmanager
def open_simulator_qdisc_sampler(
    observation: SimulatorNetemObservation, *, deadline: float,
) -> Iterator[_SimulatorQdiscSampler]:
    """Keep the current paired guest scope pinned across read-only samples.

    The caller owns the guest and excludes concurrent changes to the link and
    scheduler. This checks their observed identity and settings under that lease.
    """
    _require_deadline(deadline)
    _require_retained_settings(observation)
    with ExitStack() as stack:
        try:
            if netem._require_paired_init() != observation.kernel_release:
                raise SimulatorNetemError("The simulator kernel differs from the retained qdisc observation")
            namespace = stack.enter_context(pin_network_namespace())
            executable = netem._tc_identity()
            link = netem._inspect_egress()
            if link.ifindex != observation.ifindex:
                raise SimulatorNetemError("The simulator egress ifindex differs from the retained qdisc observation")
            namespace.recheck()
            version = netem._VERSION_LINE.fullmatch(netem._run_tc(netem._VERSION, deadline))
            if version is None or version[1].decode("ascii") != observation.tc_version:
                raise SimulatorNetemError("The simulator tc version differs from the retained qdisc observation")
            sampler = _SimulatorQdiscSampler(observation, namespace, link, executable)
            sampler._require_current()
            netem._remaining(deadline)
        except (InterruptedError, TimeoutError):
            raise
        except (OSError, subprocess.SubprocessError, LinkTopologyError, RouteNetlinkError) as exc:
            raise SimulatorNetemError("The simulator qdisc sampler could not pin the original egress context") from exc
        try:
            yield sampler
        finally:
            sampler._active = False
