# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only admission checks on a separately provisioned, powered-off domain."""

from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import replace
from hashlib import sha256
import os
from pathlib import Path
import stat
import sys
from tempfile import TemporaryDirectory
from time import monotonic
import unittest
from uuid import uuid4

from chameleon import boot_artifacts, libvirt_control
from chameleon.controller import Budget, CleanupStatus, Controller, Outcome, Phase, RecoveryRequired
from chameleon.direct_log_provider import _private_monolithic_socket
from chameleon.libvirt_control import BoundLibvirtControl, _READ_VIRSH
from chameleon.paired_admission import _read_only_provider
from chameleon.paired_baseline_capture import require_paired_baseline_domain
from chameleon.paired_lab_assembly import _BASELINE_FIELDS, _fragment
from chameleon.paired_lab_config import _read_reference, load_refusal_endpoint
from chameleon.simulator_link import _required_children
from chameleon.smoke_backend import smoke_run_spec
from chameleon.smoke_cli import _fields
from chameleon.storage import StoragePolicy
from chameleon.virtualization import (
    LabBinding, PreflightError, _MAX_INFO_BYTES, _MAX_XML_BYTES, _canonical_path, _check_domain, _check_domain_info,
    _check_elements, _check_snapshot, _element, _matches_current_snapshot, _parse_pinned_xml, _xml_shape,
)
from chameleon.worlds import load_world
from test_smoke_evidence import WORLD


_SOCKET = Path("/run/libvirt/libvirt-sock-ro")
_URI = f"qemu+unix:///system?mode=legacy&socket={_SOCKET.as_posix()}"
_ADDRESS = ("type domain bus slot function", False)


def _require_single_change(case, baseline, actual, expected, share_path, endpoint):
    """Remove the one reviewed fault from a parsed copy, never from a provider response."""
    devices = _element(actual, "devices")
    enrolled = _required_children(endpoint)
    if expected == "disabled-nic":
        device = _element(devices, "interface")
        _check_elements(device, {
            "": ("type", False), "mac": ("address", False), "model": ("type", False),
            "link": ("state", False), "address": _ADDRESS,
        })
        case.assertEqual(device.attrib, {"type": "ethernet"})
        case.assertEqual(_element(device, "model").attrib, {"type": "virtio"})
        case.assertEqual(_element(device, "link").attrib, {"state": "down"})
        case.assertEqual(_element(device, "mac").attrib, enrolled["mac"])
    elif expected == "read-only-share":
        device = _element(devices, "filesystem")
        _check_elements(device, {
            "": ("type accessmode", False), "source": ("dir", False), "target": ("dir", False),
            "readonly": ("", False), "address": _ADDRESS,
        })
        case.assertEqual(device.attrib, {"type": "mount", "accessmode": "squash"})
        case.assertTrue(_canonical_path(share_path), "The expected empty share must have a canonical path")
        case.assertTrue(_element(device, "source").attrib == {"dir": share_path}, "Unexpected share source")
        case.assertEqual(_element(device, "target").attrib, {"dir": "chameleon-test"})
        _element(device, "readonly")
    else:
        case.fail("Unknown device control")
    # An implicit provider choice cannot establish which reserved port was exercised.
    case.assertEqual(_element(device, "address").attrib, enrolled["address"])
    devices.remove(device)
    case.assertTrue(_xml_shape(actual) == _xml_shape(baseline), "Other inactive domain fields changed")


def _require_rejected(case, binding, policy, read, reason):
    # The controller can only reach the real idle adapter. This backend has no
    # provider mutation, fixture execution, evidence publication or reset path.
    spec = smoke_run_spec(load_world(WORLD))
    completed = []

    def observe(argv, limit, budget):
        raw = read(argv, limit, budget)
        completed.append((budget.run_id, argv[len(_READ_VIRSH)]))
        return raw

    control = BoundLibvirtControl(binding, policy, runner=observe)
    failures = []

    class AdmissionOnly:
        def validate(self, request, budget):
            budget.check()
            case.assertEqual(request, spec)

        def verify_idle(self, budget):
            try:
                control.inspect_idle(budget)
            except PreflightError as error:
                failures.append((budget.run_id, str(error)))
                raise
            return True

        def restore(self, request, budget):
            case.fail("Device refusal must precede restore")

    with TemporaryDirectory() as directory:
        controller = Controller(
            Path(directory) / "controller.sqlite3", "idle-devices", AdmissionOnly(), lab_binding_sha256=binding.sha256,
        )
        record = controller.run(spec)
        # A provider exception can have the same wording as a policy error.
        case.assertEqual(completed, [(record.run_id, command) for command in ("snapshot-current", "dominfo", "dumpxml")])
        case.assertEqual(failures, [(record.run_id, reason)])
        case.assertEqual((record.outcome, record.cleanup), (Outcome.REJECTED, CleanupStatus.FAILED))
        case.assertTrue(record.recovery_required)
        case.assertEqual([(event.phase, event.error) for event in controller.events(record.run_id)], [
            (Phase.VALIDATE, None), (Phase.VERIFY_IDLE, None), (Phase.VERIFY_IDLE, "PreflightError"), (Phase.FINISH, None),
        ])
        with case.assertRaises(RecoveryRequired):
            controller.run(spec)


def _pin_private_share(path: str, stack: ExitStack) -> Callable[[], None]:
    """Keep the disposable source pinned and empty while the domain stays off."""
    if not _canonical_path(path):
        raise PreflightError("The device control requires a canonical share path")
    flags, _ = boot_artifacts._linux_flags()
    chain = boot_artifacts._directory_chain(path, os.geteuid(), flags, stack)
    directory = chain[-1]
    if stat.S_IMODE(directory.initial.st_mode) != 0o700:
        raise PreflightError("The device control share requires operator mode 0700")

    def verify() -> None:
        boot_artifacts._check_chain(chain)
        with os.scandir(directory.fd) as entries:
            if next(entries, None) is not None:
                raise PreflightError("The device control share must be empty")
        boot_artifacts._check_chain(chain)

    verify()
    return verify


def _verify_device_case(case, *, endpoint, binding, policy, baseline_xml, expected, domain_sha256, query, share_path=None):
    case.assertIn(expected, {"clean", "disabled-nic", "read-only-share"})
    case.assertEqual(policy.lab_binding_sha256, binding.sha256)
    case.assertEqual(expected == "clean", domain_sha256 == binding.domain_xml_sha256)
    case.assertEqual(expected == "read-only-share", share_path is not None)
    reviewed = replace(binding, domain_xml_sha256=domain_sha256)
    baseline_name = require_paired_baseline_domain(endpoint, binding, baseline_xml)
    baseline = _parse_pinned_xml(baseline_xml, binding.domain_xml_sha256, "blank baseline")
    domain = ("--domain", binding.domain_uuid)
    inventory = (*_READ_VIRSH, "list", "--all", "--uuid")
    info = (*_READ_VIRSH, "dominfo", *domain)
    current = (*_READ_VIRSH, "snapshot-current", *domain, "--name")
    inactive = (*_READ_VIRSH, "dumpxml", *domain, "--inactive")
    snapshot = (*_READ_VIRSH, "snapshot-dumpxml", *domain, "--snapshotname", binding.snapshot_name)
    provider = _read_only_provider(_URI, query)
    budget = Budget(uuid4().hex, monotonic() + 60)
    check_share = _pin_private_share(share_path, case.enterContext(ExitStack())) if share_path is not None else None

    def read(argv, limit, operation):
        case.assertIn(argv, (inventory, info, current, inactive, snapshot))
        budget.check()
        if check_share is not None:
            check_share()
        raw = provider(argv, limit, operation)
        if check_share is not None:
            check_share()
        if argv == inactive:
            case.assertEqual(sha256(raw).hexdigest(), domain_sha256, "Unreviewed inactive XML")
        return raw

    def observe():
        case.assertTrue(read(inventory, _MAX_INFO_BYTES, budget).split() == [binding.domain_uuid.encode("ascii")])
        name, _ = _check_domain_info(read(info, _MAX_INFO_BYTES, budget), binding.domain_uuid, state="shut off")
        case.assertTrue(_matches_current_snapshot(binding, read(current, _MAX_INFO_BYTES, budget)))
        case.assertEqual(name, baseline_name)
        saved = _parse_pinned_xml(read(snapshot, _MAX_XML_BYTES, budget), binding.snapshot_xml_sha256, "snapshot")
        _check_snapshot(saved, binding, name, baseline=baseline)
        actual = _parse_pinned_xml(read(inactive, _MAX_XML_BYTES, budget), domain_sha256, "controlled domain")
        if expected != "clean":
            _require_single_change(case, baseline, actual, expected, share_path, endpoint)
            _check_domain(actual, binding, name)
        storage = libvirt_control.inspect_storage(binding, policy)
        case.assertTrue(_matches_current_snapshot(binding, read(current, _MAX_INFO_BYTES, budget)))
        case.assertEqual(_check_domain_info(read(info, _MAX_INFO_BYTES, budget), binding.domain_uuid, state="shut off")[0], name)
        return storage

    before = observe()
    checks = []
    if expected == "clean":
        checks.append(BoundLibvirtControl(binding, policy, runner=read).inspect_idle(budget))
    else:
        _require_rejected(case, binding, policy, read, "The domain XML differs from the reviewed digest.")
        _require_rejected(
            case, reviewed, replace(policy, lab_binding_sha256=reviewed.sha256), read,
            "The reviewed XML contains an element outside the Blackout profile.",
        )
    checks.append(observe())
    for measured in checks:
        case.assertTrue(before == replace(measured, checked_at_utc=before.checked_at_utc), "Offline storage changed")
    budget.check()


@unittest.skipUnless(
    sys.platform == "linux" and os.environ.get("CHAMELEON_NATIVE_DEVICE_BASELINE"),
    "requires one authorized powered-off domain on a private monolithic provider",
)
class NativeDeviceRefusalTests(unittest.TestCase):
    def test_enrolled_device_case(self):
        label = "device control baseline"
        data = _fields(_fragment(os.environ["CHAMELEON_NATIVE_DEVICE_BASELINE"], label), _BASELINE_FIELDS, label)
        endpoint = load_refusal_endpoint(Path(os.environ["CHAMELEON_NATIVE_DEVICE_ENDPOINT"]))
        self.assertIsInstance(data["binding"], dict)
        self.assertIsInstance(data["storage"], dict)
        expected_socket = os.environ["CHAMELEON_NATIVE_DEVICE_SOCKET_ID"]
        stack = self.enterContext(ExitStack())
        flags, _ = boot_artifacts._linux_flags()
        chain = boot_artifacts._directory_chain(str(_SOCKET.parent), 0, flags, stack)

        def check_socket():
            boot_artifacts._check_chain(chain)
            entry = _private_monolithic_socket(chain[-1].fd, _SOCKET.name)
            self.assertTrue(f"{entry.device}:{entry.inode}" == expected_socket, "Unexpected provider socket")

        def query(argv, limit, budget):
            check_socket()
            raw = libvirt_control._run_virsh(argv, limit, budget)
            check_socket()
            return raw

        _verify_device_case(
            self, endpoint=endpoint, binding=LabBinding.from_mapping(data["binding"]),
            policy=StoragePolicy.from_mapping(data["storage"]),
            baseline_xml=_read_reference(data["baseline_xml"], limit=_MAX_XML_BYTES, label=label),
            expected=os.environ["CHAMELEON_NATIVE_DEVICE_CASE"],
            domain_sha256=os.environ["CHAMELEON_NATIVE_DEVICE_XML_SHA256"], query=query,
            share_path=os.environ.get("CHAMELEON_NATIVE_DEVICE_SHARE"),
        )
