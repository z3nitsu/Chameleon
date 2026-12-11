# SPDX-License-Identifier: GPL-3.0-or-later

from contextlib import nullcontext
from dataclasses import replace
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from chameleon.evidence_manifest import canonical_json
from chameleon.netem_calibration import CALIBRATION_CASES, NetemCalibrationError, verify_netem_calibration
from chameleon.route_netlink import LinkIdentity
from tools import qualify_netem_guest as guest
from tools.netem_calibration_probe import MAX_CALIBRATION_NS
from test_netem_calibration import _observations


_KERNEL = SimpleNamespace(machine="x86_64", release="7.0.0-44-generic")


class _Stopped(BaseException):
    pass


class NetemQualificationEntryTests(unittest.TestCase):
    def setUp(self):
        self.os = self.enterContext(patch.object(guest, "os", Mock(getpid=Mock(return_value=1))))
        self.os.getresuid.return_value = (0, 0, 0)
        self.os.uname.return_value = _KERNEL
        self.sys = self.enterContext(patch.object(guest, "sys", SimpleNamespace(platform="linux", argv=["qualify"])))
        self.guard = self.enterContext(patch.object(guest, "_check_guest"))
        self.report = self.enterContext(patch.object(guest, "_report"))
        self.qualify = self.enterContext(patch.object(guest, "_qualify", return_value=b'{"verified":true}'))
        self.park = self.enterContext(patch.object(guest, "_park_init", side_effect=_Stopped))
        self.poweroff = self.enterContext(patch.object(guest, "_poweroff", side_effect=_Stopped))

    def test_never_enters_guest_setup_or_poweroff_without_protected_entry(self):
        self.os.getpid.return_value = 3
        self.assertEqual(guest.main(), 2)
        self.report.assert_called_once_with("REFUSED INVOCATION")
        self.guard.assert_not_called()
        self.os.getpid.return_value = 1
        self.os.getresuid.return_value = (0, 65534, 0)
        with self.assertRaises(_Stopped):
            guest.main()
        self.guard.assert_not_called()
        self.os.getresuid.return_value = (0, 0, 0)
        self.guard.side_effect = guest.QualificationError("missing boot marker")
        with self.assertRaises(_Stopped):
            guest.main()
        self.guard.assert_called_once_with(marker=b"chameleon.netem_qualification=1")
        self.park.assert_called_with("REFUSED GUEST_GUARD", reporter=self.report)
        self.qualify.assert_not_called()
        self.poweroff.assert_not_called()

    def test_reports_one_result_and_attempts_guest_poweroff_only_after_guard(self):
        with self.assertRaises(_Stopped):
            guest.main()
        self.assertEqual(self.report.call_args_list, [call("LOOPBACK_ONLY"), call('EVIDENCE {"verified":true}'), call("PASS")])
        self.qualify.assert_called_once_with(_KERNEL.release)
        self.poweroff.assert_called_once_with(reporter=self.report)
        self.report.reset_mock()
        self.qualify.side_effect = ValueError("unsupported\n" + "x" * 140)
        with self.assertRaises(_Stopped):
            guest.main()
        self.assertEqual(self.report.call_count, 2)
        failed = self.report.call_args.args[0]
        self.assertTrue(failed.startswith("FAIL ValueError unsupported?"))
        self.assertEqual(len(failed.removeprefix("FAIL ValueError ")), 100)


class NetemGuestCalibrationTests(unittest.TestCase):
    def setUp(self):
        self.evidence = _observations()
        self.stages = self.evidence["stages"]
        self.calls = []
        self.namespace = Mock()
        self.topology = self.enterContext(patch.object(guest, "_observe_topology", return_value=("fixed topology",)))
        self.tc = self.enterContext(patch.object(guest, "_run_tc", side_effect=self.run_tc))
        self.observe = self.enterContext(patch("tools.netem_calibration_probe.observe_case", side_effect=self.observe_case))
        self.links = self.enterContext(patch.object(guest, "_configure_links"))
        self.owned = self.enterContext(patch.object(guest, "_open_tap", side_effect=[10, 11]))
        self.enterContext(patch.object(guest, "pin_network_namespace", return_value=nullcontext(self.namespace)))
        self.enterContext(patch.object(guest, "_tc_identity", return_value=(2, 3, 4)))
        self.enterContext(patch.object(guest, "monotonic_ns", return_value=100_000_000))
        self.enterContext(patch.object(guest, "_remaining", return_value=1))
        self.reads = iter(stage[key].encode("ascii") for stage in self.stages for key in ("qdisc_before", "qdisc_after"))

    def run_tc(self, argv, deadline):
        self.assertEqual(deadline, (100_000_000 + MAX_CALIBRATION_NS) / 1_000_000_000)
        self.calls.append(argv)
        if argv == guest._VERSION:
            return b"tc utility, iproute2-6.19.0\n"
        if argv == guest._READ:
            return next(self.reads)
        return b""

    def observe_case(self, sender, receiver, case, *, deadline_ns):
        self.assertEqual((sender, receiver, deadline_ns), (10, 11, 100_000_000 + MAX_CALIBRATION_NS))
        self.calls.append(case.name)
        self.assertEqual(self.calls[-2], guest._READ)
        return next(stage["samples"] for stage in self.stages if stage["name"] == case.name)

    def test_retains_original_readbacks_and_reverifies_all_fixed_controls(self):
        retained = guest._qualify(_KERNEL.release)
        self.assertEqual(retained, canonical_json(self.evidence))
        verified = verify_netem_calibration(retained)
        self.assertEqual([stage["qdisc_drop_delta"] for stage in verified["stages"]], [0, 0, 8, 3, 0])
        self.assertEqual([record.args[1] for record in self.owned.call_args_list], ["chqualta0", "eth0"])
        expected = [guest._VERSION]
        for index, case in enumerate(CALIBRATION_CASES):
            if index:
                expected.append(guest._DELETE)
            command = guest._BASELINE
            if case.plan is not None:
                executable, qdisc, _, *fields = guest._add_arguments(case.plan)
                command = (executable, qdisc, "replace", *fields)
            expected.extend((command, guest._READ, case.name, guest._READ))
        self.assertEqual(self.calls, expected)

    def test_bad_before_readback_or_moved_link_refuses_sampling(self):
        self.reads = iter((b"[]\n",))
        with self.assertRaises(NetemCalibrationError):
            guest._qualify(_KERNEL.release)
        self.observe.assert_not_called()

        self.owned.side_effect = (10, 11)
        self.topology.side_effect = (("initial",), ("initial",), ("changed",))
        self.reads = iter((self.stages[0]["qdisc_before"].encode("ascii"),))
        with self.assertRaisesRegex(guest.QualificationError, "topology or tc executable changed"):
            guest._qualify(_KERNEL.release)
        self.observe.assert_not_called()


class NetemGuestTopologyTests(unittest.TestCase):
    def setUp(self):
        self.inventory = [(1, "lo"), (2, guest._BRIDGE), (3, guest._SENDER), (4, guest._RECEIVER)]
        self.links = {
            name: LinkIdentity(index, name, True, 2 if index > 2 else None,
                               "tun" if index > 2 else "bridge" if index == 2 else None,
                               "tap" if index > 2 else None, False if index > 2 else None,
                               xdp_attached=False, num_tx_queues=1, tun_packet_info=False if index > 2 else None)
            for index, name in self.inventory
        }
        self.namespace = Mock()
        self.enterContext(patch.object(guest, "inspect_link", side_effect=lambda _, *, expected_name: self.links[expected_name]))
        self.enterContext(patch.object(guest.socket, "if_nameindex", return_value=self.inventory))
        self.enterContext(patch.object(guest, "_require_sysfs"))
        self.enterContext(patch.object(guest, "_open_directory", side_effect=lambda _stack, name, **_: name))
        self.enterContext(patch.object(guest, "_descend", return_value="net"))
        self.enterContext(patch.object(guest.os, "listdir", side_effect=lambda name: guest._TAPS if name == "brif" else guest._NAMES))
        self.check_tap = self.enterContext(patch.object(guest, "_check_tap"))
        settings = dict.fromkeys(("stp_state", "vlan_filtering", "multicast_snooping"), b"0\n")
        self.owner = b"-1\n"
        addresses = dict(zip((guest._BRIDGE, *guest._TAPS), (guest._BRIDGE_MAC, *guest._HOST_TAP_MACS), strict=True))

        def read(parent, name, _limit):
            if parent == "bridge":
                return settings[name]
            if name == "ifindex":
                return f"{self.links[parent].ifindex}\n".encode("ascii")
            if name == "address":
                return (addresses[parent] + "\n").encode("ascii")
            return self.owner

        self.enterContext(patch.object(guest, "_read_entry", side_effect=read))

    def test_links_must_be_fresh_nonpersistent_private_bridge_members(self):
        self.assertEqual(guest._observe_topology(self.namespace, (10, 11)), tuple(self.links.values()))
        self.assertEqual(self.check_tap.call_args_list, [call(10, guest._SENDER), call(11, guest._RECEIVER)])
        self.owner = b"1000\n"
        with self.assertRaisesRegex(guest.QualificationError, "delegated ownership"):
            guest._observe_topology(self.namespace, (10, 11))
        self.owner = b"-1\n"
        self.links[guest._RECEIVER] = replace(self.links[guest._RECEIVER], persistent=True)
        with self.assertRaisesRegex(guest.QualificationError, "single-queue TAP settings"):
            guest._observe_topology(self.namespace, (10, 11))


if __name__ == "__main__":
    unittest.main()
