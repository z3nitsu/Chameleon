# SPDX-License-Identifier: GPL-3.0-or-later
"""Check retained paired link controls against independent enrollment and firewall facts."""

from base64 import b64decode
from copy import deepcopy
from dataclasses import replace
from struct import pack
import unittest

from chameleon.config import ConfigurationError
from chameleon.evidence_manifest import canonical_json
from chameleon.link_firewall import inspect_link_firewall
from chameleon.link_upper_state import SysfsNetworkView
from chameleon.paired_link_controls import enrolled_controls, verify_link_controls
from test_paired_link_observation_console import observation_receipt
from test_paired_link_qualification_console import TOPOLOGY


_ROLES = ("analysis", "simulator")
_STAGES = ("idle_before", "attached_before", "attached_after", "idle_after")
_COUNTERS = ("rx_packets", "tx_packets", "rx_bytes", "tx_bytes", "rx_errors", "tx_errors", "rx_dropped", "tx_dropped")
_SECOND = 1_000_000_000


def _shift(observation, delta):
    for name in ("topology", "tap_channels", "packet_sockets_before", "packet_sockets_after"):
        for edge in ("before_ns", "after_ns"):
            observation[name][edge] += delta
    for stage in ("before", "after"):
        for reading in observation["tap_channels"][stage].values():
            reading["observed_at_ns"] += delta


def _channels(reading, count):
    reading.update(combined_count=count, reply_hex=pack("<I12xI12xI", 0x3C, 1, count).hex())


def control_report(*, version=2):
    """Build one complete synthetic observation sequence using the retained Linux fixture."""
    receipt = observation_receipt()
    baseline = receipt["link_check"]["link_observation"]
    view = SysfsNetworkView(TOPOLOGY.namespace, **receipt["enrollment"]["sysfs_view"])
    listing = b64decode(receipt["ruleset_base64"], validate=True)
    host_macs = {"bridge": "02:00:00:00:90:01", "analysis": "02:00:00:00:90:02", "simulator": "02:00:00:00:90:03"}
    report = {
        "schema_version": version, "scope": "paired-host-link-controls", "ok": True, "live_containment_verified": False,
        "run_id": baseline["run_id"], "enrollment": receipt["enrollment"], "host_macs": host_macs,
        "vnet_header_bytes": {"analysis": 10, "simulator": 12}, "controls": [],
    }
    for stage, second in zip(_STAGES, (1, 2, 19, 20), strict=True):
        observation = deepcopy(baseline)
        _shift(observation, second * _SECOND)
        if stage.startswith("attached"):
            for edge in ("before", "after"):
                for reading in observation["tap_channels"][edge].values():
                    _channels(reading, 1)
        report[stage] = observation

    counters = {role: dict.fromkeys(_COUNTERS, 0) for role in _ROLES}
    bridge = dict.fromkeys(_COUNTERS, 0)
    for source, peer in (_ROLES, _ROLES[::-1]):
        for control in enrolled_controls(TOPOLOGY, host_macs, source):
            start = (len(report["controls"]) + 3) * _SECOND
            before = deepcopy(counters)
            counters[source]["rx_packets"] += 1
            counters[source]["rx_bytes"] += len(control.frame)
            if control.allowed:
                counters[peer]["tx_packets"] += 1
                counters[peer]["tx_bytes"] += len(control.frame)
            report["controls"].append({
                "direction": source, "control": control.name, "sent": control.frame.hex(),
                "received": control.frame.hex() if control.allowed else None,
                "analysis_ifindex": TOPOLOGY.analysis_ifindex, "simulator_ifindex": TOPOLOGY.simulator_ifindex,
                "bridge_ifindex": TOPOLOGY.link.bridge.ifindex,
                "before_ns": start, "sent_ns": start + 1000, "after_ns": start + 500_001_000,
                "before": before, "after": deepcopy(counters),
                "bridge_before": bridge.copy(), "bridge_after": bridge.copy(),
            })
    first, last = report["controls"][0], report["controls"][-1]
    report["idle_counters"] = deepcopy({
        "before": {**first["before"], "bridge": first["bridge_before"]},
        "after": {**last["after"], "bridge": last["bridge_after"]},
    })
    if version == 3:
        clock = {"boot_id": TOPOLOGY.namespace.boot_id, "time_namespace_device": 4, "time_namespace_inode": 17}
        start = report["idle_before"]["tap_channels"]["before"]["analysis"]["observed_at_ns"]
        finish = report["idle_after"]["topology"]["after_ns"]
        report["clock_before"] = {"clock": clock.copy(), "observed_at_ns": start - 1}
        report["clock_after"] = {"clock": clock.copy(), "observed_at_ns": finish + 1}
    return report, TOPOLOGY, view, listing


class PairedLinkControlTests(unittest.TestCase):
    def setUp(self):
        self.report, self.policy, self.view, listing = control_report()
        self.firewall = inspect_link_firewall(self.policy.link, ruleset_json=listing, exclusive=True)

    def verify(self, document):
        return verify_link_controls(document, self.policy, self.view, firewall=self.firewall)

    def refuse(self, document):
        with self.assertRaises(ConfigurationError):
            self.verify(document)

    def check_changes(self, changes):
        for path, value in changes:
            with self.subTest(path=path, value=value):
                document = deepcopy(self.report)
                target = document
                for key in path[:-1]:
                    target = target[key]
                self.assertNotEqual(canonical_json(target[path[-1]]), canonical_json(value))
                target[path[-1]] = value
                self.refuse(document)

    def test_verifies_both_directions_without_asserting_live_containment(self):
        before = canonical_json(self.report)
        summary = self.verify(self.report)
        self.assertEqual((summary["delivered"], summary["not_delivered"]), (4, 12))
        self.assertIs(summary["live_containment_verified"], False)
        self.assertEqual(summary["ruleset_sha256"], self.firewall.ruleset_sha256)
        self.assertEqual(summary["link_policy_sha256"], self.policy.link.sha256)
        self.assertEqual(summary["run_id"], self.report["run_id"])
        self.assertEqual(canonical_json(self.report), before)

    def test_summary_preserves_each_tap_header_width_across_report_versions(self):
        for version in (1, 2, 3):
            with self.subTest(version=version):
                report, *_ = control_report(version=version)
                if version == 1:
                    report.pop("idle_counters")
                report["vnet_header_bytes"] = {"analysis": 12, "simulator": 10}
                self.assertEqual(self.verify(report)["vnet_header_bytes"], {"analysis": 12, "simulator": 10})

    def test_extended_headers_are_limited_to_known_virtio_layouts(self):
        for sizes in ((10, 24), (20, 12), (24, 20)):
            headers = dict(zip(_ROLES, sizes, strict=True))
            report = self.report | {"vnet_header_bytes": headers}
            self.assertEqual(self.verify(report)["vnet_header_bytes"], headers)
        for size in (13, 16, 19, 21, 23, 25, 24.0):
            with self.subTest(size=size):
                self.check_changes(((("vnet_header_bytes", "simulator"), size),))

    def test_idle_counters_match_every_interface_and_cannot_be_omitted(self):
        self.assertIs(self.verify(self.report)["idle_counters_verified"], True)
        for edge in ("before", "after"):
            for name in (*_ROLES, "bridge"):
                self.check_changes(((("idle_counters", edge, name, "rx_packets"), 99),))
        legacy = deepcopy(self.report)
        legacy["schema_version"] = 1
        self.refuse(legacy)
        legacy.pop("idle_counters")
        self.assertIs(self.verify(legacy)["idle_counters_verified"], False)
        legacy["schema_version"] = 2
        self.refuse(legacy)

    def test_clock_brackets_extend_the_summary_without_changing_legacy_reports(self):
        report, *_ = control_report(version=3)
        raw = canonical_json(report)
        summary = self.verify(report)
        before, after = report["clock_before"], report["clock_after"]
        self.assertEqual(summary, {
            **self.verify(self.report), "clock": before["clock"],
            "started_ns": before["observed_at_ns"], "finished_ns": after["observed_at_ns"],
        })
        self.assertIs(summary["idle_counters_verified"], True)
        self.assertEqual(raw, canonical_json(report))
        for version in (1, 2):
            old = deepcopy(self.report)
            if version == 1:
                old.pop("idle_counters")
            old["schema_version"] = version
            retained = self.verify(old)
            self.assertNotIn("clock", retained)
            self.assertEqual(retained["started_ns"], before["observed_at_ns"] + 1)
            self.assertEqual(retained["finished_ns"], after["observed_at_ns"] - 1)
            self.refuse(old | {"clock_before": before, "clock_after": after})

    def test_clock_cannot_identify_the_enrolled_network_namespace(self):
        report, *_ = control_report(version=3)
        net = self.policy.namespace
        for device, inode in ((net.device + 1, net.inode), (net.device, net.inode + 1), (net.device, net.inode)):
            with self.subTest(device=device, inode=inode):
                for edge in ("clock_before", "clock_after"):
                    report[edge]["clock"].update(time_namespace_device=device, time_namespace_inode=inode)
                check = self.refuse if (device, inode) == (net.device, net.inode) else self.verify
                check(report)

    def test_clock_encloses_every_observation_and_its_full_duration_is_bounded(self):
        report, *_ = control_report(version=3)
        before, after = report["clock_before"], report["clock_after"]
        before["observed_at_ns"] += 1
        after["observed_at_ns"] -= 1
        self.verify(report)
        self.refuse(report | {"clock_before": after, "clock_after": before})
        before["observed_at_ns"] += 1
        self.refuse(report)
        before["observed_at_ns"] -= 1
        after["observed_at_ns"] -= 1
        self.refuse(report)
        after["observed_at_ns"] = before["observed_at_ns"] + 60 * _SECOND
        self.verify(report)
        after["observed_at_ns"] += 1
        self.refuse(report)

    def test_clock_identity_fields_and_idle_traffic_remain_mandatory(self):
        self.report, *_ = control_report(version=3)
        for name in ("clock_before", "clock_after", "idle_counters"):
            with self.subTest(missing=name):
                self.refuse({k: v for k, v in self.report.items() if k != name})
        for name in ("clock_before", "clock_after"):
            sample = self.report[name]
            self.check_changes((
                ((name,), sample | {"unknown": 0}),
                ((name,), {"clock": sample["clock"]}),
                ((name, "clock"), sample["clock"] | {"other": 0}),
                ((name, "clock", "time_namespace_device"), 7),
                ((name, "clock", "time_namespace_inode"), 20),
                ((name, "clock", "time_namespace_inode"), False),
                ((name, "observed_at_ns"), True),
                ((name, "observed_at_ns"), -1),
                ((name, "observed_at_ns"), 2**63),
            ))
        self.check_changes((
            (("schema_version",), 4),
            (("idle_counters", "before", "analysis", "rx_packets"), 123),
            (("idle_counters", "after", "bridge", "rx_packets"), 123),
            (("controls", 1, "received"), self.report["controls"][1]["sent"]),
        ))
        for key in ("clock_before", "clock_after"):
            self.report[key]["clock"]["boot_id"] = "bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee"
        self.refuse(self.report)

    def test_controls_use_the_enrolled_guests_and_observed_bridge(self):
        hosts = self.report["host_macs"]
        bridge = bytes.fromhex(hosts["bridge"].replace(":", ""))
        for source, peer in (_ROLES, _ROLES[::-1]):
            with self.subTest(direction=source):
                controls = enrolled_controls(self.policy, hosts, source)
                self.assertEqual([item.name for item in controls], [
                    "peer-before", "unexpected-source", "bridge-destination", "unknown-peer",
                    "unassigned-address", "outside-subnet", "ipv6", "peer-after",
                ])
                self.assertEqual([item.name for item in controls if item.allowed], ["peer-before", "peer-after"])
                src = bytes.fromhex(getattr(self.policy.link, source).mac_address.replace(":", ""))
                dst = bytes.fromhex(getattr(self.policy.link, peer).mac_address.replace(":", ""))
                first, changed, local, unknown, unassigned, outside, ipv6, last = controls
                self.assertNotEqual(first.frame, last.frame)
                for entry in (first, unassigned, outside, ipv6, last):
                    self.assertEqual(entry.frame[:12], dst + src)
                self.assertEqual(local.frame[:12], bridge + src)
                self.assertEqual(changed.frame[:6], dst)
                self.assertEqual(unknown.frame[6:12], src)
                reserved = {src, dst, *(bytes.fromhex(mac.replace(":", "")) for mac in hosts.values())}
                self.assertNotIn(changed.frame[6:12], reserved)
                self.assertNotIn(unknown.frame[:6], reserved)
                self.assertEqual(ipv6.frame[12:14], b"\x86\xdd")
                self.assertEqual(unassigned.frame[30:34], bytes((192, 0, 2, 99)))
                self.assertEqual(outside.frame[30:34], bytes((198, 51, 100, 1)))

    def test_an_inherited_bridge_address_stays_distinct_from_the_unassigned_control_address(self):
        hosts = self.report["host_macs"]
        hosts["bridge"] = hosts["analysis"] = "02:00:00:00:78:03"
        hosts["simulator"] = "02:00:00:00:78:04"
        addresses = {bytes.fromhex(mac.replace(":", "")) for mac in hosts.values()}
        for role in _ROLES:
            rows = [row for row in self.report["controls"] if row["direction"] == role]
            controls = enrolled_controls(self.policy, hosts, role)
            self.assertNotIn(controls[1].frame[6:12], addresses)
            self.assertNotIn(controls[3].frame[:6], addresses)
            for row, control in zip(rows, controls, strict=True):
                row["sent"] = control.frame.hex()
        self.verify(self.report)

    def test_requires_the_exact_report_shape_and_run_identity(self):
        for key in self.report:
            with self.subTest(missing=key):
                self.refuse({name: value for name, value in self.report.items() if name != key})
        self.refuse(self.report | {"passed": True})
        self.check_changes((
            (("schema_version",), True), (("scope",), "paired-host-link"),
            (("ok",), 1), (("live_containment_verified",), True),
            (("run_id",), "1a339bea04df4292bf634f532122ac33"),
            (("enrollment", "topology", "analysis_ifindex"), 15),
            (("enrollment", "sysfs_view", "mount_id"), 50),
            (("host_macs", "bridge"), "02:00:00:00:90:04"),
            (("host_macs", "analysis"), self.policy.link.simulator.mac_address),
            (("host_macs", "simulator"), "ff:ff:ff:ff:ff:ff"),
            (("host_macs", "simulator"), self.report["host_macs"]["analysis"]),
            (("host_macs", "analysis"), "00:00:00:00:00:00"),
            (("vnet_header_bytes", "analysis"), 11), (("vnet_header_bytes", "simulator"), True),
            (("vnet_header_bytes",), {"analysis": 10}),
        ))
        for invalid in ("0" * 32, self.report["run_id"].upper(), "1a339bea04df1292bf634f532122ac32"):
            with self.subTest(run_id=invalid):
                document = deepcopy(self.report)
                for stage in _STAGES:
                    document[stage]["run_id"] = invalid
                self.refuse(document | {"run_id": invalid})

    def test_requires_independent_policy_mount_and_firewall_pins(self):
        for policy, view, firewall in (
            (replace(self.policy, analysis_ifindex=13), self.view, self.firewall),
            (self.policy, replace(self.view, mount_id=51), self.firewall),
            (self.policy, self.view, replace(self.firewall, ruleset_sha256="f" * 64)),
        ):
            with self.subTest(index=policy.analysis_ifindex, mount=view.mount_id, digest=firewall.ruleset_sha256):
                with self.assertRaises(ConfigurationError):
                    verify_link_controls(self.report, policy, view, firewall=firewall)
        shifted = deepcopy(self.report)
        for row in shifted["controls"]:
            row["bridge_ifindex"] += 10
        self.refuse(shifted)

    def test_all_four_observations_bind_to_the_same_enrollment_and_rules(self):
        for stage in _STAGES:
            self.check_changes((
                ((stage, "run_id"), "1a339bea04df4292bf634f532122ac33"),
                ((stage, "view", "namespace", "inode"), 54),
                ((stage, "topology", "simulator_ifindex"), 15),
                ((stage, "ruleset_generation"), 22),
                ((stage, "firewall", "facts", "ruleset_sha256"), "f" * 64),
                ((stage, "hooks", "matched_registrations"), 6),
                ((stage, "tcx", "slots", 2, "program_count"), 1),
                ((stage, "tcx", "slots", 2, "revision"), 2),
                ((stage, "qdiscs", "root_handles", 1), 131072),
                ((stage, "packet_sockets_after", "before_ns"), 5),
            ))

    def test_both_channel_samples_must_match_the_phase_and_their_raw_replies(self):
        for stage in _STAGES:
            for edge in ("before", "after"):
                for role in _ROLES:
                    with self.subTest(stage=stage, edge=edge, role=role):
                        document = deepcopy(self.report)
                        reading = document[stage]["tap_channels"][edge][role]
                        _channels(reading, 1 - reading["combined_count"])
                        self.refuse(document)
                        reading["combined_count"] = 1 - reading["combined_count"]
                        self.refuse(document)

    def test_all_controls_are_required_in_order_with_original_peer_bytes(self):
        rows = self.report["controls"]
        for shape in (rows[:-1], rows + rows[:1], rows[8:] + rows[:8], [rows[1], rows[0], *rows[2:]]):
            with self.subTest(size=len(shape), first=shape[0]["direction"]):
                self.refuse(self.report | {"controls": shape})
        for start in (0, 8):
            first = rows[start]["sent"]
            self.check_changes((
                (("controls", start, "received"), None),
                (("controls", start + 1, "direction"), rows[8 - start]["direction"]),
                (("controls", start + 2, "received"), rows[start + 2]["sent"]),
                (("controls", start + 3, "sent"), first),
                (("controls", start + 4, "control"), "peer-after"),
                (("controls", start + 5, "received"), ""),
                (("controls", start + 6, "sent"), rows[start + 6]["sent"][:-2] + "ff"),
                (("controls", start + 7, "received"), first),
            ))
            stale = deepcopy(self.report)
            stale["controls"][start + 7].update(sent=first, received=first)
            self.refuse(stale)

    def test_brackets_cover_every_frame_and_the_complete_sequence_is_bounded(self):
        for stage, delta in (
            ("idle_before", _SECOND), ("attached_before", _SECOND),
            ("attached_after", -2 * _SECOND), ("idle_after", -_SECOND),
            ("idle_after", 42 * _SECOND),
        ):
            with self.subTest(stage=stage, delta=delta):
                document = deepcopy(self.report)
                _shift(document[stage], delta)
                self.refuse(document)
        rows = self.report["controls"]
        self.check_changes((
            (("controls", 1, "after_ns"), rows[1]["sent_ns"] + 399_999_999),
            (("controls", 7, "sent_ns"), rows[7]["before_ns"]),
            (("controls", 8, "before_ns"), rows[7]["after_ns"] - 1),
        ))

    def test_attached_boundaries_exclude_the_first_and_last_control_instants(self):
        rows = self.report["controls"]
        opened = self.report["attached_before"]
        _shift(opened, rows[0]["before_ns"] - opened["topology"]["after_ns"])
        self.refuse(self.report)
        _shift(opened, -1)
        closing = self.report["attached_after"]
        _shift(closing, rows[-1]["after_ns"] - closing["tap_channels"]["before"]["analysis"]["observed_at_ns"])
        self.refuse(self.report)
        _shift(closing, 1)
        self.verify(self.report)

    def test_duration_starts_at_first_channel_read_and_ends_at_last_topology_check(self):
        first = self.report["idle_before"]["tap_channels"]["before"]["analysis"]["observed_at_ns"]
        last = self.report["idle_after"]
        _shift(last, first + 60 * _SECOND - last["topology"]["after_ns"])
        summary = self.verify(self.report)
        self.assertEqual((summary["started_ns"], summary["finished_ns"]), (first, first + 60 * _SECOND))
        _shift(last, 1)
        self.refuse(self.report)

    def test_bridge_counters_must_be_complete_and_unchanged_throughout_both_directions(self):
        for metric in _COUNTERS:
            with self.subTest(metric=metric):
                document = deepcopy(self.report)
                for row in document["controls"][8:]:
                    row["bridge_before"][metric] += 1
                    row["bridge_after"][metric] += 1
                self.refuse(document)
        self.check_changes((
            (("controls", 0, "bridge_before"), {}),
            (("controls", 2, "bridge_after", "rx_packets"), 1),
            (("controls", 8, "bridge_before", "tx_bytes"), False),
            (("controls", 15, "bridge_after", "tx_errors"), 2**64),
        ))

    def test_tap_deltas_reject_extra_transfers_even_with_consistent_subsequent_samples(self):
        for index, source, peer in ((1, "analysis", "simulator"), (9, "simulator", "analysis")):
            cases = ((source, "rx_bytes"), (source, "rx_dropped"), (peer, "tx_packets"), (peer, "tx_errors"))
            for role, metric in cases:
                with self.subTest(index=index, role=role, metric=metric):
                    document = deepcopy(self.report)
                    rows = document["controls"]
                    rows[index]["after"][role][metric] += 1
                    for row in rows[index + 1:]:
                        row["before"][role][metric] += 1
                        row["after"][role][metric] += 1
                    self.refuse(document)
