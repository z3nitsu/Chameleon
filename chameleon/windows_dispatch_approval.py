# SPDX-License-Identifier: GPL-3.0-or-later
"""Consume a site-held Windows dispatch approval before acknowledging the guest request."""

from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import asdict, fields
from hashlib import sha256
import os
from pathlib import Path
from threading import get_native_id

from .boot_artifacts import BootArtifactError
from .controller import Budget, ContainmentRejected, RunCancelled
from .evidence_manifest import _SHA256, canonical_json
from .windows_deployment import require_operator
from .windows_export_frame import ExportBinding
from .windows_guest_dispatch import DispatchRequest, prepare_dispatch_request
from .windows_inspection_journal import InspectionJournal
from .windows_installer_files import _check_budget


_ERROR = "Cannot confirm the single-use Windows dispatch approval"


def approval_record(request: DispatchRequest, handoff_sha256: str) -> dict:
    """Canonical site decision, reproducible from the verified export and its independent handoff."""
    return {
        "schema_version": 1, "kind": "windows-dispatch-approval",
        "request": asdict(request), "handoff_sha256": handoff_sha256,
    }


def consumption_record(experiment_id: str, approval_sha256: str) -> dict:
    return {
        "schema_version": 1, "kind": "windows-dispatch-consumed",
        "experiment_id": experiment_id, "approval_sha256": approval_sha256,
    }


def expected_ledger(request: DispatchRequest, handoff_sha256: str) -> tuple[bytes, bytes, str]:
    """Reconstruct both original files from a verified request and an independent handoff."""
    approval = canonical_json(approval_record(request, handoff_sha256))
    pin = sha256(approval).hexdigest()
    return approval, canonical_json(consumption_record(request.experiment_id, pin)), pin


def _require(ok: bool) -> None:
    if not ok:
        raise ContainmentRejected(_ERROR)


@contextmanager
def hold_dispatch_approval(
    *, directory: Path, binding: ExportBinding, preflight_sha256: str, reviewed_application_sha256: str,
    handoff_sha256: str, budget: Budget, operator_authorized: bool, retain: Callable[[str, Budget], bool],
) -> Iterator[Callable[[DispatchRequest], bool]]:
    """Use a dedicated private directory and independent inputs on the Linux site.

    The site must bind the authenticated caller to this trial and handoff, maintain
    containment and prevent directory replacement or rollback. The synchronous
    callback never provides transport, starts a guest or observes process success.
    """
    _require(operator_authorized is True and callable(retain))
    _require(type(handoff_sha256) is str and _SHA256.fullmatch(handoff_sha256) is not None)
    require_operator()
    _check_budget(budget)
    owner = os.getpid(), get_native_id()

    def derive() -> DispatchRequest:
        expected, _ = prepare_dispatch_request(binding, preflight_sha256, reviewed_application_sha256)
        _require(type(budget.run_id) is str and expected.experiment_id == budget.run_id)
        budget.check()
        return expected

    with ExitStack() as stack:
        try:
            approved = derive()
            journal = InspectionJournal.open_empty(stack, directory)
            journal.publish("approval.json", approval_record(approved, handoff_sha256), budget)
        except TimeoutError:
            raise
        except (BootArtifactError, ValueError, OSError) as exc:
            raise ContainmentRejected(_ERROR) from exc

        def check() -> None:
            budget.check()
            journal.check()
            _require(all(item.digest(budget) == journal.digests[name] for name, item in journal.records.items()))
            _require(derive() == approved)
            journal.check()
            budget.check()

        available = True

        def claim(request: DispatchRequest) -> bool:
            nonlocal available
            _require(available and owner == (os.getpid(), get_native_id()))
            # Consume the attempt before examining any untrusted field or invoking site code.
            available = False
            _require(type(request) is DispatchRequest)
            _require(all(type(getattr(request, field.name, None)) is str for field in fields(DispatchRequest)))
            _require(request == approved)
            try:
                check()
                consumed = consumption_record(approved.experiment_id, journal.digests["approval.json"])
                journal.publish("consumed.json", consumed, budget)
                check()
                _require(retain(journal.digests["consumed.json"], budget) is True)
                check()
            except TimeoutError:
                raise TimeoutError("Windows dispatch approval timed out") from None
            except RunCancelled:
                raise RunCancelled("Windows dispatch approval cancelled") from None
            except Exception:
                # The journal may already be durable. Never forward a site exception or retry the claim.
                raise ContainmentRejected(_ERROR) from None
            return True

        try:
            budget.check()
            yield claim
        finally:
            available = False
