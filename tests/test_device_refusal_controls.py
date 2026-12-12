# SPDX-License-Identifier: GPL-3.0-or-later
"""Check that only the intended offline device change qualifies as a refusal."""

from dataclasses import replace
from hashlib import sha256
from unittest import TestCase
from unittest.mock import Mock, call, patch

from chameleon.virtualization import PreflightError
from test_libvirt_control import BINDING, CURRENT, EXPECTED_CURRENT, INACTIVE, INFO, POLICY, SNAPSHOT, STORAGE
from test_libvirt_device_refusal import _verify_device_case
from test_simulator_link import ANALYSIS_BLANK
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
_STORAGE = replace(STORAGE, lab_binding_sha256=_BINDING.sha256)
_NIC = (
    b"<interface type='ethernet'><mac address='52:54:00:aa:bb:cc'/><model type='virtio'/>"
    b"<link state='down'/></interface>"
)
_ADDRESS = b"<address type='pci' domain='0x0000' bus='0x02' slot='0x00' function='0x0'/>"
_PATH = "/var/lib/chameleon/lab/empty"
_SHARE = (
    f"<filesystem type='mount' accessmode='squash'><source dir='{_PATH}'/>"
    "<target dir='chameleon-test'/><readonly/></filesystem>"
).encode()


def _domain(device):
    return ANALYSIS_BLANK.replace(b"</devices>", device + b"</devices>", 1)


class DeviceRefusalControlTests(TestCase):
    def verify(self, expected, domain, *, pin=None, overrides=None):
        replies = {
            _LIST: _UUID + b"\n", INFO[6:]: DOMAIN_INFO, INACTIVE[6:]: domain,
            CURRENT[6:]: EXPECTED_CURRENT, SNAPSHOT[6:]: _SAVED,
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

        with patch("chameleon.libvirt_control.inspect_storage", return_value=_STORAGE) as inspect:
            result = _verify_device_case(
                self, binding=_BINDING, policy=_POLICY, baseline_xml=ANALYSIS_BLANK, expected=expected,
                domain_sha256=sha256(domain).hexdigest() if pin is None else pin, query=query,
                share_path=_PATH if expected == "read-only-share" else None,
            )
        return result, seen, inspect.call_args_list

    def test_clean_and_single_device_controls_use_the_bound_read_only_provider(self):
        for expected, device in (
            ("clean", b""), ("disabled-nic", _NIC), ("read-only-share", _SHARE),
            ("disabled-nic", _NIC.replace(b"</interface>", _ADDRESS + b"</interface>")),
            ("read-only-share", _SHARE.replace(b"</filesystem>", _ADDRESS + b"</filesystem>")),
        ):
            with self.subTest(expected=expected, pci=_ADDRESS in device):
                result, seen, checks = self.verify(expected, _domain(device))
                self.assertIsNone(result)
                self.assertEqual(set(seen), {_LIST, INFO[6:], CURRENT[6:], SNAPSHOT[6:], INACTIVE[6:]})
                self.assertGreaterEqual(seen.count(INACTIVE[6:]), 2)
                self.assertEqual(checks, [call(_BINDING, _POLICY)] * (3 if expected == "clean" else 2))

    def test_a_different_device_or_configuration_change_cannot_qualify(self):
        for expected, device in (
            ("clean", _NIC), ("disabled-nic", b""), ("disabled-nic", _SHARE),
            ("disabled-nic", _NIC.replace(b"down", b"up")), ("disabled-nic", _NIC + _SHARE),
            ("disabled-nic", _NIC.replace(b"ethernet", b"user")),
            ("disabled-nic", _NIC.replace(b"</interface>", b"<address type='pci' bus='invalid'/></interface>")),
            ("disabled-nic", _NIC.replace(b"</interface>", _ADDRESS.replace(b"0x02", b"0x01") + b"</interface>")),
            ("read-only-share", _SHARE.replace(b"<readonly/>", b"")),
            ("read-only-share", _SHARE.replace(b"/empty", b"/other")),
            ("read-only-share", _SHARE.replace(b"chameleon-test", b"other")),
        ):
            with self.subTest(device=device, expected=expected), self.assertRaises((AssertionError, PreflightError)):
                self.verify(expected, _domain(device))
        # The candidate is correctly pinned, but removing its NIC must leave the exact valid baseline.
        for old, new in ((b">2</vcpu>", b">1</vcpu>"), (b"</disk>", b"</disk>extra")):
            with self.subTest(change=new), self.assertRaises((AssertionError, PreflightError)):
                self.verify("disabled-nic", _domain(_NIC).replace(old, new))

    def test_a_stale_pin_or_unrelated_provider_failure_cannot_qualify(self):
        with self.assertRaises((AssertionError, PreflightError)):
            self.verify("disabled-nic", _domain(_NIC), pin=_BINDING.domain_xml_sha256)
        for command, response in (
            (_LIST, _UUID + b"\n" + b"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa\n"),
            (CURRENT[6:], b"other"), (SNAPSHOT[6:], _SAVED + b"\n"),
            (INFO[6:], DOMAIN_INFO.replace(b"shut off", b"running")),
            (INACTIVE[6:], Mock(side_effect=PreflightError("Unrelated provider refusal"))),
        ):
            with self.subTest(command=command), self.assertRaises((AssertionError, PreflightError)):
                self.verify("disabled-nic", _domain(_NIC), overrides={command: response})

    def test_the_controller_must_refuse_the_exact_device_change_for_the_expected_reason(self):
        domain = _domain(_NIC)
        for fault in (domain + b"\n", PreflightError("Unrelated controller read failure")):
            for attempt in (2, 3):
                with self.subTest(attempt=attempt, fault=type(fault).__name__):
                    changed = Mock(side_effect=[domain] * (attempt - 1) + [fault])
                    with self.assertRaises((AssertionError, PreflightError)):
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
                with self.assertRaises((AssertionError, PreflightError)):
                    self.verify("disabled-nic", domain, overrides={INACTIVE[6:]: failed})
                self.assertGreaterEqual(failed.call_count, attempt)
