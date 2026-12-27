# SPDX-License-Identifier: GPL-3.0-or-later
"""Closed service policies for the diskless application provider."""

from .application_inputs import EXTENDED_SECONDS
from .config import ConfigurationError
from .worlds import WorldPlan, validate_world

APPLICATION_WORLDS = ("blackout", "ghost-internet", "broken-internet")
SERVICE_COLLECTOR = "application-console-v3"


def application_world(name: str, *, timeout_seconds: int = 3) -> WorldPlan:
    """Keep the configured supervision deadline in the effective world identity."""
    if type(name) is not str or name not in APPLICATION_WORLDS:
        raise ConfigurationError("Unsupported application world")
    if type(timeout_seconds) is not int or (timeout_seconds != 3 and
            (name != "blackout" or timeout_seconds != EXTENDED_SECONDS)):
        raise ConfigurationError("Unsupported deadline for the application world")
    network: dict[str, object] = {"external_access": False}
    if name == "blackout":
        network.update(dns={"mode": "disabled"}, http={"enabled": False})
    else:
        broken = name == "broken-internet"
        network.update(dns={"mode": "simulated", "response": "nxdomain" if broken else "address"},
                       http={"enabled": True, "status_code": 503 if broken else 200})
    return validate_world({
        "version": 1, "name": name, "network": network,
        "experiment": {"timeout_seconds": timeout_seconds, "restore_snapshot": True},
    })
