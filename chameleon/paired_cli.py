# SPDX-License-Identifier: GPL-3.0-or-later
"""Local operator commands for an enrolled connected lab."""

from pathlib import Path
from time import monotonic
from uuid import uuid4

from .config import ConfigurationError
from .controller import Budget
from .paired_idle_preflight import inspect_idle_paired_lab
from .paired_lab_config import load_paired_lab
from .virtualization import PreflightError


def run_paired_preflight(lab_path: Path) -> dict[str, object]:
    """Verify the idle deployment and report only its scope and digests."""
    lab = load_paired_lab(lab_path)
    budget = Budget(uuid4().hex, monotonic() + 60)
    try:
        observed = inspect_idle_paired_lab(lab, budget, operator_authorized=True)
    except PreflightError as exc:
        raise ConfigurationError(str(exc)) from exc
    except TimeoutError as exc:
        raise ConfigurationError("The paired idle preflight deadline elapsed") from exc
    except OSError as exc:
        raise ConfigurationError("Could not complete the paired idle preflight") from exc
    return {
        "ok": True,
        "scope": "idle-paired-preflight",
        "deployment_sha256": observed.deployment_sha256,
        "world_sha256": lab.world.sha256,
        "live_containment_verified": False,
    }
