# SPDX-License-Identifier: GPL-3.0-or-later
"""Closed service policies for the diskless application provider."""

from .config import ConfigurationError
from .worlds import WorldPlan, validate_world

APPLICATION_WORLDS = ("blackout", "ghost-internet", "broken-internet")
SERVICE_COLLECTOR = "application-console-v3"


def application_world(name: str) -> WorldPlan:
    """Use the same world schema as paired runs, with the supervisor's fixed deadline."""
    if type(name) is not str or name not in APPLICATION_WORLDS:
        raise ConfigurationError("Unsupported application world")
    network: dict[str, object] = {"external_access": False}
    if name == "blackout":
        network.update(dns={"mode": "disabled"}, http={"enabled": False})
    else:
        broken = name == "broken-internet"
        network.update(dns={"mode": "simulated", "response": "nxdomain" if broken else "address"},
                       http={"enabled": True, "status_code": 503 if broken else 200})
    return validate_world({
        "version": 1, "name": name, "network": network,
        "experiment": {"timeout_seconds": 3, "restore_snapshot": True},
    })
