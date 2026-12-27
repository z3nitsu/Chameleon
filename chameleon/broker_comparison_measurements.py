# SPDX-License-Identifier: GPL-3.0-or-later
"""Summarize retained broker observations after inventory and raw-row verification."""

from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field

from .ethernet_broker_inventory import _Inventory
from .events import EthernetBrokerExchange, Event
from .evidence_manifest import EvidenceError


@dataclass(slots=True)
class _PortMeasurements:
    experiment_id: str
    counts: Counter[str] = field(default_factory=Counter)
    first_loss: Event | None = None
    wait_samples: int = 0
    minimum_wait: tuple[int, Event] | None = None
    maximum_wait: tuple[int, Event] | None = None

    def observe(self, event: Event, exchange: EthernetBrokerExchange) -> None:
        self.counts[exchange.disposition] += 1
        if exchange.disposition == "simulated-loss" and self.first_loss is None:
            self.first_loss = event
        wait = exchange.wait_ns
        if exchange.disposition != "written" or wait is None:
            return
        self.wait_samples += 1
        if self.minimum_wait is None or wait < self.minimum_wait[0]:
            self.minimum_wait = (wait, event)
        if self.maximum_wait is None or wait > self.maximum_wait[0]:
            self.maximum_wait = (wait, event)


def summarize_broker_measurements(
    events: tuple[Event, ...], inventory: _Inventory | None, *, event_reference: Callable[[Event], dict[str, object]],
) -> tuple[dict[str, object], ...]:
    """Project observed broker counts and completed waits from a verified run."""
    if inventory is None:
        return ()
    measurements: dict[tuple[str, str], _PortMeasurements] = {}
    for event in events:
        exchange = event.payload
        if not isinstance(exchange, EthernetBrokerExchange):
            continue
        key = exchange.environment_id, exchange.ingress_machine
        port_measurements = measurements.get(key)
        if port_measurements is None:
            port_measurements = measurements[key] = _PortMeasurements(event.experiment_id)
        port_measurements.observe(event, exchange)

    report = []
    for key, port_measurements in sorted(measurements.items()):
        instance, machine = key
        port = inventory.ports[key]
        profile = inventory.policy.impairment_at_attachment(instance, port.attachment)
        if profile is None:
            raise EvidenceError("Broker measurements require the verified ingress impairment profile")
        minimum, maximum = port_measurements.minimum_wait, port_measurements.maximum_wait
        waits = None
        if minimum is not None and maximum is not None:
            waits = {
                "sample_count": port_measurements.wait_samples,
                "min_ns": minimum[0], "max_ns": maximum[0],
                "min_reference": event_reference(minimum[1]), "max_reference": event_reference(maximum[1]),
            }
        first_loss = port_measurements.first_loss
        report.append({
            "experiment_id": port_measurements.experiment_id,
            "environment_id": instance,
            "ingress_machine": machine,
            "ingress_network": port.attachment.network_id,
            "plan_sha256": inventory.plan_sha256[instance],
            "configured_delay_ms": profile.delay_ms,
            **({"configured_rate_bps": profile.rate_bps} if profile.rate_bps is not None else {}),
            "configured_loss_percent": profile.packet_loss_percent,
            "configured_loss_seed": profile.loss_seed,
            "observed_writes": port_measurements.counts["written"],
            "observed_simulated_losses": port_measurements.counts["simulated-loss"],
            "observed_no_outputs": port_measurements.counts["no-output"],
            "simulated_loss_reference": event_reference(first_loss) if first_loss is not None else None,
            "wait": waits,
        })
    return tuple(report)
