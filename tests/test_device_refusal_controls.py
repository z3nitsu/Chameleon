# SPDX-License-Identifier: GPL-3.0-or-later
"""Check that only the intended offline device change qualifies as a refusal."""

from contextlib import ExitStack
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase, skipUnless
from unittest.mock import Mock, call, patch

from chameleon.device_refusal import DeviceControl
from chameleon.device_refusal_capture import _observe, _pin_observer
from chameleon.device_refusal_evidence import verify_device_refusals
from chameleon.evidence_manifest import EvidenceError
from chameleon.storage import observe_storage_policy
from chameleon.virtualization import PreflightError
from test_libvirt_control import BINDING, CURRENT, EXPECTED_CURRENT, INACTIVE, INFO, POLICY, SNAPSHOT, STORAGE
from test_simulator_link import ANALYSIS, ANALYSIS_BLANK, DEDICATED_PORT, SECOND_FREE_PORT, SIMULATOR
from test_storage import QEMU_IMG
from test_virtualization import DOMAIN_INFO, DOMAIN_XML, SNAPSHOT_XML


_PREFIX = (
    "/usr/bin/virsh", "--connect", "qemu+unix:///system?mode=legacy&socket=/run/libvirt/libvirt-sock-ro",
    "--readonly", "--no-pkttyagent", "--quiet",
)
_LIST = ("list", "--all", "--uuid")
_UUID = BINDING.domain_uuid.encode("ascii")
_SAVED = SNAPSHOT_XML.replace(DOMAIN_XML, ANALYSIS_BLANK)
_BINDING = replace(
    BINDING, domain_xml_sha256=sha256(ANALYSIS_BLANK).hexdigest(), snapshot_xml_sha256=sha256(_SAVED).hexdigest(),
)
_POLICY = replace(POLICY, lab_binding_sha256=_BINDING.sha256)
_ADDRESS = b"<address type='pci' domain='0x0000' bus='0x02' slot='0x00' function='0x0'/>"
_NIC = (
    b"<interface type='ethernet'><mac address='02:00:00:00:00:01'/><model type='virtio'/>"
    b"<link state='down'/>" + _ADDRESS + b"</interface>"
)
_PATH = "/var/lib/chameleon/lab/empty"
_SHARE = (
    f"<filesystem type='mount' accessmode='squash'><source dir='{_PATH}'/>"
    "<target dir='chameleon-test'/><readonly/>"
).encode() + _ADDRESS + b"</filesystem>"


def _domain(device, baseline=ANALYSIS_BLANK):
    return baseline.replace(b"</devices>", device + b"</devices>", 1)


def _capture_disk_series(case, root):
    """Use an actual offline disk and directory with read-only scripted provider replies."""
    disk = root / "blank.qcow2"
    share = root / "empty"
    share.mkdir(mode=0o700)
    subprocess.run([QEMU_IMG, "create", "-q", "-f", "qcow2", str(disk), "8M"], check=True, timeout=10)
    subprocess.run([QEMU_IMG, "snapshot", "-c", BINDING.snapshot_name, str(disk)], check=True, timeout=10)
    disk.chmod(0o600)
    initial = disk.read_bytes()
    baseline = ANALYSIS_BLANK.replace(BINDING.disk_path.encode(), str(disk).encode())
    saved = SNAPSHOT_XML.replace(DOMAIN_XML, baseline)
    binding = replace(BINDING, disk_path=str(disk), domain_xml_sha256=sha256(baseline).hexdigest(),
                      snapshot_xml_sha256=sha256(saved).hexdigest())
    policy = observe_storage_policy(binding, owner_uid=disk.stat().st_uid, max_file_bytes=32 << 20, max_virtual_bytes=16 << 20)
    replies = {_LIST: _UUID + b"\n", INFO[6:]: DOMAIN_INFO, CURRENT[6:]: EXPECTED_CURRENT, SNAPSHOT[6:]: saved}

    def query(argv, limit, budget):
        case.assertEqual(argv[:6], _PREFIX)
        return replies[argv[6:]]

    receipts = []
    for name, device in (
        ("clean", b""), ("disabled-nic", _NIC), ("clean", b""),
        ("read-only-share", _SHARE.replace(_PATH.encode(), str(share).encode())), ("clean", b""),
    ):
        inactive = _domain(device, baseline)
        replies[INACTIVE[6:]] = inactive
        with ExitStack() as stack:
            boot, namespaces = _pin_observer(stack)
            control = DeviceControl(
                endpoint=ANALYSIS, binding=binding, policy=policy, baseline_xml=baseline, case=name,
                domain_sha256=sha256(inactive).hexdigest(), share_path=str(share) if name == "read-only-share" else None,
            )
            receipts.append(_observe(control, query, boot_id=boot, socket_id="12:34", namespaces=namespaces))
    case.assertEqual(disk.read_bytes(), initial)
    case.assertEqual(list(share.iterdir()), [])
    return receipts


class DeviceRefusalControlTests(TestCase):
    def verify(
        self, expected, domain, *, pin=None, overrides=None, baseline=ANALYSIS_BLANK, endpoint=ANALYSIS, share=None,
        storage_changes=None, receipt_scope=None,
    ):
        saved = SNAPSHOT_XML.replace(DOMAIN_XML, baseline)
        binding = replace(BINDING, domain_xml_sha256=sha256(baseline).hexdigest(), snapshot_xml_sha256=sha256(saved).hexdigest())
        policy = replace(POLICY, lab_binding_sha256=binding.sha256)
        storage = replace(STORAGE, lab_binding_sha256=binding.sha256)
        replies = {
            _LIST: _UUID + b"\n", INFO[6:]: DOMAIN_INFO, INACTIVE[6:]: domain,
            CURRENT[6:]: EXPECTED_CURRENT, SNAPSHOT[6:]: saved,
        }
        replies.update(overrides or {})
        seen = []

        def query(argv, limit, budget):
            budget.check()
            if argv[:6] != _PREFIX or argv[6:] not in replies:
                raise RuntimeError("Unexpected request outside the dedicated read-only provider")
            seen.append(argv[6:])
            raw = replies[argv[6:]]
            if callable(raw):
                raw = raw()
            if not 0 < len(raw) <= limit:
                raise RuntimeError("The scripted response exceeds the requested bound")
            return raw

        with ExitStack() as stack:
            inspect = stack.enter_context(patch("chameleon.libvirt_control.inspect_storage", return_value=storage))
            if storage_changes is not None:
                inspect.side_effect = [replace(storage, **change) for change in storage_changes]
            if expected == "read-only-share" and share is None:
                # Portable XML-only cases use a synthetic POSIX path.
                stack.enter_context(patch("chameleon.device_refusal_capture._pin_private_share", return_value=Mock()))
            if share is not None:
                domain = domain.replace(_PATH.encode(), str(share).encode())
                replies[INACTIVE[6:]] = domain
            control = DeviceControl(
                endpoint=endpoint, binding=binding, policy=policy, baseline_xml=baseline, case=expected,
                domain_sha256=sha256(domain).hexdigest() if pin is None else pin,
                share_path=(str(share) if share is not None else _PATH) if expected == "read-only-share" else None,
            )
            boot, socket, namespaces = receipt_scope or (
                "10000000-0000-4000-8000-000000000001", "12:34", {"mnt": (4, 100), "time": (4, 200)},
            )
            result = _observe(control, query, boot_id=boot, socket_id=socket, namespaces=namespaces)
        return result, seen, inspect.call_args_list

    def test_conflicting_host_identities_block_the_first_provider_query(self):
        boot = "10000000-0000-4000-8000-000000000001"
        disk = (_POLICY.filesystem_device, _POLICY.inode)
        query = Mock(side_effect=AssertionError("Unexpected provider query"))
        for mount, clock in ((disk, (4, 200)), ((4, 100), (12, 34)), ((4, 100), (4, 100))):
            with self.subTest(mount=mount, clock=clock), self.assertRaisesRegex(PreflightError, "distinct identities"):
                self.verify(
                    "clean", ANALYSIS_BLANK, overrides={_LIST: query},
                    receipt_scope=(boot, "12:34", {"mnt": mount, "time": clock}),
                )
        query.assert_not_called()

    def test_disk_must_not_descend_from_the_provider_socket(self):
        binding = replace(_BINDING, disk_path="/run/libvirt/libvirt-sock-ro/disk.qcow2")
        with self.assertRaisesRegex(PreflightError, "separate paths"):
            DeviceControl(
                endpoint=ANALYSIS, binding=binding, policy=replace(_POLICY, lab_binding_sha256=binding.sha256),
                baseline_xml=ANALYSIS_BLANK, case="clean", domain_sha256=binding.domain_xml_sha256, share_path=None,
            )

    @skipUnless(QEMU_IMG, "requires Linux and installed qemu-img")
    def test_replay_after_retiring_the_temporary_qcow2_and_share(self):
        with TemporaryDirectory() as private:
            originals = _capture_disk_series(self, Path(private).resolve())
        with TemporaryDirectory() as output:
            receipts = []
            for index, data in enumerate(originals):
                path = Path(output) / f"control-{index}.json"
                path.write_bytes(data)
                receipts.append((path, sha256(data).hexdigest()))
            report = verify_device_refusals(tuple(receipts))
        self.assertEqual(report["refusal_count"], 4)
        self.assertIs(report["live_containment_verified"], False)

    @skipUnless(sys.platform == "linux", "requires Linux namespace descriptors")
    def test_host_observer_identities_match_the_current_linux_namespaces(self):
        with ExitStack() as stack:
            boot, namespaces = _pin_observer(stack)
            self.assertEqual(boot, Path("/proc/sys/kernel/random/boot_id").read_text().strip())
            for name in ("mnt", "time"):
                current = (Path("/proc/thread-self/ns") / name).stat()
                self.assertEqual(namespaces[name], (current.st_dev, current.st_ino))
            self.assertEqual(_pin_observer(stack), (boot, namespaces))

    def test_clean_and_single_device_controls_use_the_bound_read_only_provider(self):
        for expected, device in (("clean", b""), ("disabled-nic", _NIC), ("read-only-share", _SHARE)):
            with self.subTest(expected=expected):
                result, seen, checks = self.verify(expected, _domain(device))
                self.assertIsInstance(result, bytes)
                self.assertEqual(set(seen), {_LIST, INFO[6:], CURRENT[6:], SNAPSHOT[6:], INACTIVE[6:]})
                self.assertGreaterEqual(seen.count(INACTIVE[6:]), 2)
                self.assertEqual(checks, [call(_BINDING, _POLICY)] * (3 if expected == "clean" else 2))

    def test_clean_check_cannot_discard_a_changed_intermediate_disk_measurement(self):
        for change in (
            {"allocated_bytes": STORAGE.allocated_bytes + 4096},
            {"file_bytes": STORAGE.file_bytes + 4096},
            {"qcow2": replace(STORAGE.qcow2, snapshot_id="2")},
            {"revision": replace(STORAGE.revision, changed_ns=102)},
            {"revision": replace(STORAGE.revision, modified_ns=99)},
        ):
            for readings in (({}, change, {}), ({}, {}, change)):
                with self.subTest(readings=readings), self.assertRaisesRegex(EvidenceError, "Offline storage changed"):
                    self.verify("clean", _domain(b""), storage_changes=readings)
        self.verify("clean", _domain(b""), storage_changes=(
            {}, {"checked_at_utc": "2026-12-08T15:00:01+00:00"}, {"checked_at_utc": "2026-12-08T15:00:02+00:00"},
        ))

    @skipUnless(sys.platform == "linux", "requires native no-follow directory checks")
    def test_share_requires_the_reviewed_operator_mode_before_domain_queries(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        for mode in (0o500, 0o1700, 0o2700):
            share = root / str(mode)
            share.mkdir(mode=0o700)
            share.chmod(mode)
            self.assertEqual(share.stat().st_mode & 0o7777, mode)
            query = Mock(return_value=_UUID + b"\n")
            with self.subTest(mode=oct(mode)), self.assertRaises(PreflightError):
                self.verify("read-only-share", _domain(_SHARE), share=share, overrides={_LIST: query})
            query.assert_not_called()

    @skipUnless(sys.platform == "linux", "requires native no-follow directory checks")
    def test_matching_read_only_share_must_be_empty_and_private(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        share = root / "share"
        share.mkdir(mode=0o700)
        self.verify("read-only-share", _domain(_SHARE), share=share)
        (share / "entry").touch()
        with self.assertRaises(PreflightError):
            self.verify("read-only-share", _domain(_SHARE), share=share)
        public = root / "public"
        public.mkdir()
        public.chmod(0o755)
        with self.assertRaises(PreflightError):
            self.verify("read-only-share", _domain(_SHARE), share=public)

    @skipUnless(sys.platform == "linux", "requires native no-follow directory checks")
    def test_share_refuses_symlinked_source_or_parent_before_any_provider_query(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        parent = root / "parent"
        share = parent / "share"
        share.mkdir(mode=0o700, parents=True)
        alias = root / "alias"
        alias.symlink_to(share, target_is_directory=True)
        indirect = root / "indirect"
        indirect.symlink_to(parent, target_is_directory=True)
        for path in (alias, indirect / "share"):
            query = Mock(return_value=_UUID + b"\n")
            with self.subTest(path=path.name), self.assertRaises(PreflightError):
                self.verify("read-only-share", _domain(_SHARE), share=path, overrides={_LIST: query})
            query.assert_not_called()

    @skipUnless(sys.platform == "linux", "requires native no-follow directory checks")
    def test_share_refuses_a_late_entry_or_another_empty_directory_during_observation(self):
        for replace_directory in (False, True):
            root = Path(self.enterContext(TemporaryDirectory()))
            share = root / "share"
            share.mkdir(mode=0o700)

            def change_source():
                if replace_directory:
                    share.rename(root / "original")
                    share.mkdir(mode=0o700)
                else:
                    (share / "entry").touch()
                return DOMAIN_INFO

            # The final dominfo response closes the second inspection.
            calls = iter((lambda: DOMAIN_INFO,) * 5 + (change_source,))
            info = Mock(side_effect=lambda: next(calls)())
            with self.subTest(replaced=replace_directory), self.assertRaises(PreflightError):
                self.verify("read-only-share", _domain(_SHARE), share=share, overrides={INFO[6:]: info})
            self.assertEqual(info.call_count, 6)

    def test_even_a_matching_domain_and_snapshot_must_have_the_reviewed_free_port(self):
        for endpoint, baseline, reason in (
            (SIMULATOR, ANALYSIS_BLANK, "exact reviewed endpoint"),
            (ANALYSIS, DOMAIN_XML, "exactly one PCIe root port"),
            (ANALYSIS, ANALYSIS_BLANK.replace(b"hotplug='off'", b"hotplug='on'"), "disable hotplug"),
            (ANALYSIS, ANALYSIS_BLANK.replace(b" hotplug='off'", b""), "disable hotplug"),
            (replace(ANALYSIS, pci_bus=1), ANALYSIS_BLANK, "occupies the dedicated interface PCI bus"),
        ):
            for expected, device in (("clean", b""), ("disabled-nic", _NIC), ("read-only-share", _SHARE)):
                with self.subTest(reason=reason, expected=expected), self.assertRaisesRegex(PreflightError, reason):
                    self.verify(expected, _domain(device, baseline), baseline=baseline, endpoint=endpoint)

    def test_only_the_enrolled_port_qualifies_even_when_another_port_is_free(self):
        baseline = ANALYSIS_BLANK.replace(DEDICATED_PORT, DEDICATED_PORT + SECOND_FREE_PORT)
        for expected, device in (("disabled-nic", _NIC), ("read-only-share", _SHARE)):
            other = _domain(device.replace(b"0x02", b"0x03"), baseline)
            with self.subTest(expected=expected), self.assertRaisesRegex(PreflightError, "reserved PCIe port"):
                self.verify(expected, other, baseline=baseline)
            self.verify(expected, other, baseline=baseline, endpoint=replace(ANALYSIS, pci_bus=3))

    def test_a_different_device_or_configuration_change_cannot_qualify(self):
        for expected, device in (
            ("clean", _NIC), ("disabled-nic", b""), ("disabled-nic", _SHARE),
            ("disabled-nic", _NIC.replace(b"down", b"up")), ("disabled-nic", _NIC + _SHARE),
            ("disabled-nic", _NIC.replace(b"ethernet", b"user")),
            ("disabled-nic", _NIC.replace(b"02:00:00:00:00:01", b"ff:ff:ff:ff:ff:ff")),
            ("disabled-nic", _NIC.replace(b"02:00:00:00:00:01", b"02:00:00:00:00:02")),
            ("disabled-nic", _NIC.replace(_ADDRESS, b"")),
            ("disabled-nic", _NIC.replace(b"0x02", b"invalid")),
            ("disabled-nic", _NIC.replace(b"0x02", b"0x01")),
            ("read-only-share", _SHARE.replace(_ADDRESS, b"")),
            ("read-only-share", _SHARE.replace(b"<readonly/>", b"")),
            ("read-only-share", _SHARE.replace(b"/empty", b"/other")),
            ("read-only-share", _SHARE.replace(b"chameleon-test", b"other")),
        ):
            with self.subTest(device=device, expected=expected), self.assertRaises(PreflightError):
                self.verify(expected, _domain(device))
        # The candidate is correctly pinned, but removing its NIC must leave the exact valid baseline.
        for old, new in ((b">2</vcpu>", b">1</vcpu>"), (b"</disk>", b"</disk>extra")):
            with self.subTest(change=new), self.assertRaises(PreflightError):
                self.verify("disabled-nic", _domain(_NIC).replace(old, new))

    def test_a_stale_pin_or_unrelated_provider_failure_cannot_qualify(self):
        with self.assertRaises(PreflightError):
            self.verify("disabled-nic", _domain(_NIC), pin=_BINDING.domain_xml_sha256)
        for command, response in (
            (_LIST, _UUID + b"\n" + b"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa\n"),
            (CURRENT[6:], b"other"), (SNAPSHOT[6:], _SAVED + b"\n"),
            (INFO[6:], DOMAIN_INFO.replace(b"shut off", b"running")),
            (INACTIVE[6:], Mock(side_effect=PreflightError("Unrelated provider refusal"))),
        ):
            with self.subTest(command=command), self.assertRaises(PreflightError):
                self.verify("disabled-nic", _domain(_NIC), overrides={command: response})

    def test_capture_cannot_issue_a_receipt_for_two_refusals_with_one_run_id(self):
        with patch("chameleon.controller.uuid4", return_value=Mock(hex="a" * 32)):
            with self.assertRaisesRegex(EvidenceError, "ID was reused"):
                self.verify("disabled-nic", _domain(_NIC))

    def test_each_controller_refusal_requires_the_enrolled_domain_name(self):
        renamed = DOMAIN_INFO.replace(b"chameleon-analysis", b"chameleon-unexpected")
        self.assertNotEqual(renamed, DOMAIN_INFO)
        for expected, device in (("disabled-nic", _NIC), ("read-only-share", _SHARE)):
            # The two controller queries follow the first surrounding pair of idle checks.
            for attempt in (3, 4):
                replies = [DOMAIN_INFO] * 6
                replies[attempt - 1] = renamed
                info = Mock(side_effect=replies)
                with self.subTest(case=expected, attempt=attempt):
                    with self.assertRaises(PreflightError):
                        self.verify(expected, _domain(device), overrides={INFO[6:]: info})
                    self.assertEqual(info.call_count, attempt)

    def test_off_domain_reports_reviewed_current_memory_and_online_vcpus(self):
        baseline = ANALYSIS_BLANK.replace(
            b"<currentMemory unit='KiB'>3145728</currentMemory>", b"<currentMemory unit='KiB'>2097152</currentMemory>",
        ).replace(b"<vcpu placement='static'>", b"<vcpu placement='static' current='1'>")
        off_info = DOMAIN_INFO.replace(b"CPU(s):         2", b"CPU(s):         1").replace(
            b"Used memory:    3145728 KiB", b"Used memory:    2097152 KiB",
        )
        definition = _domain(_NIC, baseline)
        raw, seen, _ = self.verify("disabled-nic", definition, baseline=baseline, overrides={INFO[6:]: off_info})
        self.assertTrue(raw)
        self.assertEqual(seen.count(INFO[6:]), 6)
        for reported in (
            off_info.replace(b"CPU(s):         1", b"CPU(s):         2"),
            off_info.replace(b"Used memory:    2097152 KiB", b"Used memory:    3145728 KiB"),
        ):
            with self.subTest(reported=reported), self.assertRaisesRegex(PreflightError, "resources differ"):
                self.verify("disabled-nic", definition, baseline=baseline, overrides={INFO[6:]: reported})

    def test_the_controller_must_refuse_the_exact_device_change_for_the_expected_reason(self):
        domain = _domain(_NIC)
        for fault in (domain + b"\n", PreflightError("Unrelated controller read failure")):
            for attempt in (2, 3):
                with self.subTest(attempt=attempt, fault=type(fault).__name__):
                    changed = Mock(side_effect=[domain] * (attempt - 1) + [fault])
                    with self.assertRaises(PreflightError):
                        self.verify("disabled-nic", domain, overrides={INACTIVE[6:]: changed})
                    self.assertEqual(changed.call_count, attempt)

    def test_a_matching_error_without_a_checked_controller_response_cannot_qualify(self):
        domain = _domain(_NIC)
        for attempt, reason in (
            (2, "The domain XML differs from the reviewed digest."),
            (3, "The reviewed XML contains an element outside the Blackout profile."),
        ):
            with self.subTest(attempt=attempt):
                failed = Mock(side_effect=[domain] * (attempt - 1) + [PreflightError(reason), domain, domain])
                with self.assertRaises(PreflightError):
                    self.verify("disabled-nic", domain, overrides={INACTIVE[6:]: failed})
                self.assertGreaterEqual(failed.call_count, attempt)
