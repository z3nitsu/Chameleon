# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise idle verification failure with a read-only provider and private test journals."""

from dataclasses import replace
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from time import monotonic
import unittest
from unittest.mock import patch
from uuid import uuid4

from chameleon import libvirt_control
from chameleon.controller import Budget, CleanupStatus, Controller, Outcome, Phase, RecoveryRequired
from chameleon.libvirt_control import BoundLibvirtControl, LibvirtControlError, _READ_VIRSH, _run_virsh
from chameleon.smoke_backend import SmokeBackend, smoke_run_spec
from chameleon.smoke_cli import load_smoke_lab
from chameleon.smoke_control import SmokeLab, SmokeLibvirtControl
from chameleon.smoke_evidence import SmokeEvidenceStore
from chameleon.smoke_journal import SmokeJournal
from chameleon.worlds import load_world
from test_smoke_evidence import WORLD


class _ReadOnlyBackend(SmokeBackend):
    def restore(self, spec, budget):
        # Keep the harness read-only even if initial verification regresses.
        raise AssertionError("The idle test cannot restore a domain")


def _verify_refusal(case, lab, query):
    """Force a real output ceiling before restore and clear it only after failed recovery."""
    domain = ("--domain", lab.binding.domain_uuid)
    inactive = (*_READ_VIRSH, "dumpxml", *domain, "--inactive")
    allowed = {
        inactive, (*_READ_VIRSH, "dominfo", *domain), (*_READ_VIRSH, "snapshot-current", *domain, "--name"),
        (*_READ_VIRSH, "snapshot-dumpxml", *domain, "--snapshotname", lab.binding.snapshot_name),
    }
    limited = False
    rejected = []

    def read(argv, limit, budget):
        if argv not in allowed:
            raise AssertionError("The idle test permits only the four enrolled read-only requests")
        if limited and argv == inactive:
            try:
                return query(argv, 1, budget)
            except LibvirtControlError as exc:
                if str(exc) == "A bound local virsh command exceeded its output limit":
                    rejected.append(budget.run_id)
                raise
        return query(argv, limit, budget)

    def forbid(*args, **kwargs):
        raise AssertionError("The idle test cannot mutate a domain")

    world = load_world(WORLD)
    spec = smoke_run_spec(world, fixture_id=lab.fixture_id)
    baseline = BoundLibvirtControl(lab.binding, lab.storage, runner=read)
    before = baseline.inspect_idle(Budget(uuid4().hex, monotonic() + 30))
    with TemporaryDirectory() as directory:
        root = Path(directory)
        journal = SmokeJournal(root / "mutations.sqlite3", deployment_sha256=lab.sha256)
        evidence = root / "evidence"
        evidence.mkdir()

        def controller():
            role = SmokeLibvirtControl(lab, journal, runner=read, define=forbid)
            backend = _ReadOnlyBackend(role, SmokeEvidenceStore(evidence), world)
            return Controller(root / "controller.sqlite3", lab.lab_id, backend, lab_binding_sha256=lab.sha256)

        limited = True
        active = controller()
        record = active.run(spec)
        case.assertEqual((record.outcome, record.cleanup), (Outcome.REJECTED, CleanupStatus.FAILED))
        case.assertTrue(record.recovery_required)
        case.assertEqual([(event.phase, event.error) for event in active.events(record.run_id)], [
            (Phase.VALIDATE, None), (Phase.VERIFY_IDLE, None),
            (Phase.VERIFY_IDLE, "LibvirtControlError"), (Phase.FINISH, None),
        ])
        with case.assertRaises(RecoveryRequired):
            controller().run(spec)
        case.assertTrue(controller().recover(expected_run_id=record.run_id).pending)
        case.assertEqual(rejected, [record.run_id, record.run_id])
        limited = False
        restarted = controller()
        recovered = restarted.recover(expected_run_id=record.run_id)
        case.assertEqual((recovered.outcome, recovered.cleanup), (Outcome.REJECTED, CleanupStatus.VERIFIED))
        case.assertFalse(recovered.pending)
        case.assertEqual([event.phase for event in restarted.events(record.run_id)][4:], [
            Phase.RECOVER, Phase.VERIFY_IDLE, Phase.VERIFY_IDLE, Phase.FINISH,
            Phase.RECOVER, Phase.VERIFY_IDLE, Phase.FINISH,
        ])
        case.assertIsNone(journal.pending())
        case.assertEqual(journal.acknowledged_operations(record.run_id), ())
        case.assertIsNone(journal.identity(record.run_id))
        case.assertEqual(list(evidence.iterdir()), [])
    after = baseline.inspect_idle(Budget(uuid4().hex, monotonic() + 30))
    case.assertTrue(replace(after, checked_at_utc=before.checked_at_utc) == before, "The enrolled storage changed")


@unittest.skipUnless(
    sys.platform == "linux" and os.environ.get("CHAMELEON_NATIVE_BLACKOUT_PREFLIGHT_LAB"),
    "requires an explicitly enrolled powered-off Blackout domain",
)
class NativeBlackoutIdleRefusalTests(unittest.TestCase):
    def test_capped_inactive_xml_read_quarantines_until_verification_recovers(self):
        lab = load_smoke_lab(Path(os.environ["CHAMELEON_NATIVE_BLACKOUT_PREFLIGHT_LAB"]))
        _verify_refusal(self, lab, _run_virsh)


class ScriptedBlackoutIdleRefusalTests(unittest.TestCase):
    def test_controller_history_and_read_only_recovery(self):
        from test_libvirt_control import CURRENT, INACTIVE, INFO, POLICY, SNAPSHOT, STORAGE
        from test_smoke_admission import BINDING, BOOT_POLICY, ENROLLED
        from test_virtualization import DOMAIN_INFO, DOMAIN_XML, SNAPSHOT_XML

        lab = SmokeLab("idle-refusal", BINDING, POLICY, DOMAIN_XML, BOOT_POLICY, ENROLLED.qemu_policy, ENROLLED.log_policy)
        replies = {
            CURRENT: BINDING.snapshot_name.encode(), INACTIVE: DOMAIN_XML, INFO: DOMAIN_INFO, SNAPSHOT: SNAPSHOT_XML,
        }

        def query(argv, limit, budget):
            budget.check()
            if len(replies[argv]) > limit:
                raise LibvirtControlError("A bound local virsh command exceeded its output limit")
            return replies[argv]

        with patch.object(libvirt_control, "inspect_storage", return_value=STORAGE):
            _verify_refusal(self, lab, query)
