# SPDX-License-Identifier: GPL-3.0-or-later
"""Corroborate retained paused qualifications against the original role journals."""

import sqlite3
from contextlib import ExitStack
from pathlib import Path
from typing import cast

from .config import ConfigurationError
from .controller import RecoveryRequired
from .controller_status import RetainedPausedReport, _controller_database, _read_database
from .paired_network_smoke_backend import PairedNetworkSmokeLab
from .paired_paused_links import PINNED_ROLE_VERSIONS
from .paired_run_journal import _facts_sha256, read_paused_before_start, read_paused_role_journal
from .paired_state import _ANALYSIS_DB, _PAIRED_RUN_DB, _SIMULATOR_DB
from .simulator_link import LinkRole


def corroborate_paused_journals(
    state: Path, lab: PairedNetworkSmokeLab, retained: RetainedPausedReport,
) -> dict[str, object]:
    """Match protected journals to an independently verified historical receipt."""
    analysis, simulator = lab.analysis, lab.simulator
    observation = retained.observation
    pinned_roles = observation.get("schema_version") in PINNED_ROLE_VERSIONS
    recorded_roles = cast(dict[str, dict[str, object]], observation["roles"])
    run_id = retained.record.run_id
    logs = analysis.log
    role_inputs = (
        (LinkRole.ANALYSIS, analysis.sha256, logs.provider.logs.serial.directory_identity, _ANALYSIS_DB),
        (LinkRole.SIMULATOR, simulator.sha256, logs.simulator_serial.directory_identity, _SIMULATOR_DB),
    )
    try:
        with ExitStack() as stack:
            root = state.absolute()

            def read(name: str) -> sqlite3.Connection:
                # Earlier fixture runs can leave readiness blobs in these journals.
                path = stack.enter_context(_controller_database(root, name=name, max_file_bytes=None))
                return stack.enter_context(_read_database(path))

            before = read_paused_before_start(
                read(_PAIRED_RUN_DB), run_id, deployment_sha256=lab.sha256,
                analysis_sha256=analysis.sha256, simulator_sha256=simulator.sha256,
            )
            if (before.sha256, before.world_sha256, before.provider_sha256, before.link_sha256) != (
                observation["before_start_sha256"], observation["world_sha256"],
                observation["provider_sha256"], observation["link_sha256"],
            ):
                raise ConfigurationError("The paired before-start record differs from the pinned paused observation")
            if (before.host_boot_id, before.link_policy_sha256, before.simulator_boot_sha256, before.simulator_peer_sha256) != (
                analysis.topology.namespace.boot_id, analysis.topology.link.sha256,
                simulator.simulator_boot.sha256, simulator.peer_enrollment.sha256,
            ):
                raise ConfigurationError("The paired before-start record differs from the selected lab policies")

            identities = []
            roles = {}
            for role, deployment, directory, name in role_inputs:
                identity, operations = read_paused_role_journal(
                    read(name), run_id, role=role, deployment_sha256=deployment,
                    host_boot_id=before.host_boot_id, directory=directory,
                )
                digest = _facts_sha256(identity)
                if pinned_roles and digest != recorded_roles[role.value]["identity_sha256"]:
                    raise ConfigurationError(f"The retained {role.value} journal identity differs from the pinned paused observation")
                identities.append(identity)
                roles[role.value] = {
                    "acknowledged_operations": [operation.value for operation in operations],
                    "identity_sha256": digest,
                }
            first, second = identities
            if (
                first.process is None or second.process is None or first.output == second.output
                or first.process.pid == second.process.pid or first.process.active_id == second.process.active_id
            ):
                raise ConfigurationError("Paired journal corroboration requires distinct recorded role generations and consoles")
    except ConfigurationError:
        raise
    except (RecoveryRequired, ValueError) as exc:
        raise ConfigurationError(str(exc)) from exc
    except (OSError, sqlite3.Error, RuntimeError) as exc:
        raise ConfigurationError("Could not safely read the retained paired lifecycle journals") from exc
    return {"scope": "paired-paused-lifecycle", "role_identities_pinned": pinned_roles, "roles": roles}
