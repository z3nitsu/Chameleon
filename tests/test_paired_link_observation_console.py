# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the retained paired link projection, firewall listing and guest clock bounds."""

from base64 import b64decode, b64encode
from contextlib import redirect_stdout
from dataclasses import asdict
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from chameleon.__main__ import main
from chameleon.config import ConfigurationError
from chameleon.connected_link_observation import ConnectedLinkPreCaptureFacts
from chameleon.evidence_manifest import canonical_json
from chameleon.link_firewall import LinkFirewallFacts
from chameleon.link_firewall_observation import LinkFirewallObservation
from chameleon.link_hook_inventory import LinkHookInventoryFacts
from chameleon.link_qdisc_inventory import LinkQdiscInventoryFacts
from chameleon.link_topology import LinkTopologyProjection
from chameleon.link_upper_state import SysfsNetworkView
from chameleon.packet_socket_observation import PacketSocketAbsence
from chameleon.paired_link_qualification_console import verify_paired_link_qualification_console
from chameleon.tap_channels import TapChannelBracket, TapChannelPair, TapChannelReading
from chameleon.tcx_observation import TCXObservation, TCXSlotObservation
from test_link_firewall import _encode, _saved_fixture
from test_paired_link_qualification_console import PREFIX_V2, TOPOLOGY, channel_receipt


_PREFIX = b"CHAMELEON_PAIRED_LINK_QUALIFICATION_V3 "
_RUN_ID = "1a339bea04df4292bf634f532122ac32"


def _refresh(document):
    check = document["link_check"]
    check["link_observation_sha256"] = sha256(canonical_json(check["link_observation"])).hexdigest()


def _replace_listing(document, listing):
    document["ruleset_base64"] = b64encode(listing).decode("ascii")
    facts = document["link_check"]["link_observation"]["firewall"]["facts"]
    facts["ruleset_sha256"] = sha256(listing).hexdigest()
    _refresh(document)


def observation_receipt() -> dict:
    """Build one complete idle check from the guest recipe and independent native-style inputs."""
    document = channel_receipt()
    check = document["link_check"]
    channels = check.pop("tap_channels")

    def pair(stage):
        return TapChannelPair(*(TapChannelReading(**channels[stage][role]) for role in ("analysis", "simulator")))

    ns, link = TOPOLOGY.namespace, TOPOLOGY.link
    ports = (link.analysis.tap_name, link.simulator.tap_name)
    indices = (link.bridge.ifindex, TOPOLOGY.analysis_ifindex, TOPOLOGY.simulator_ifindex)
    devices = tuple(zip((link.bridge.name, *ports), indices, strict=True))
    listing = _encode(_saved_fixture(link))
    document.update(schema_version=3, check_started_ns=190, check_finished_ns=230,
                    ruleset_base64=b64encode(listing).decode("ascii"))
    facts = ConnectedLinkPreCaptureFacts(
        run_id=_RUN_ID, view=SysfsNetworkView(ns, **document["enrollment"]["sysfs_view"]),
        topology=LinkTopologyProjection(ns, link.sha256, *indices, channels["before_ns"], channels["after_ns"]),
        firewall=LinkFirewallObservation(ns, LinkFirewallFacts(
            link.sha256, document["rendered_firewall_sha256"], sha256(listing).hexdigest(),
            "1.1.6", link.bridge.name, ports,
        )),
        ruleset_generation=21,
        hooks=LinkHookInventoryFacts(namespace=ns, link_policy_sha256=link.sha256, enrolled_devices=devices,
                                     query_count=11, matched_registrations=5),
        qdiscs=LinkQdiscInventoryFacts(namespace=ns, link_policy_sha256=link.sha256, enrolled_devices=devices,
                                       root_handles=(65536, 65536, 65536)),
        tcx=TCXObservation(ns, link.sha256, tuple(
            TCXSlotObservation(index, name, direction, 0, 1)
            for name, index in devices for direction in ("ingress", "egress")
        )),
        packet_sockets_before=PacketSocketAbsence(ns, 201, 202),
        packet_sockets_after=PacketSocketAbsence(ns, 209, 210),
        tap_channels=TapChannelBracket(channels["before_ns"], channels["after_ns"], pair("before"), pair("after")),
    )
    check["link_observation"] = json.loads(canonical_json(asdict(facts)))
    _refresh(document)
    return document


class PairedLinkObservationConsoleTests(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(TemporaryDirectory())) / "console.raw"

    def verify(self, document, *, prefix=_PREFIX):
        raw = prefix + canonical_json(document) + b"\n"
        self.path.write_bytes(raw)
        return verify_paired_link_qualification_console(self.path, sha256=sha256(raw).hexdigest())

    def refuse(self, document, *, prefix=_PREFIX):
        with self.assertRaises(ConfigurationError):
            self.verify(document, prefix=prefix)

    def test_cli_reproduces_complete_receipt_and_original_record_range(self):
        document = observation_receipt()
        encoded = canonical_json(document)
        self.assertLessEqual(len(encoded), 96 * 1024)
        listing = b64decode(document["ruleset_base64"], validate=True)
        self.assertEqual(listing, _encode(_saved_fixture(TOPOLOGY.link)))
        self.assertLessEqual(len(listing), 48 * 1024)
        before = b"[    0.001] boot\n"
        record = _PREFIX + encoded + b"\r\n"
        raw = before + record + b"[    3.310] power down\n"
        self.path.write_bytes(raw)
        output = StringIO()
        digest = sha256(raw).hexdigest()
        with redirect_stdout(output):
            status = main(["evidence", "verify-paired-link-qualification", str(self.path), "--sha256", digest])
        self.assertEqual(status, 0)
        self.assertEqual(json.loads(output.getvalue()), {
            **document, "ok": True, "console_sha256": digest, "record": {"offset": len(before), "length": len(record)},
        })

    def test_requires_version_specific_shape_and_refuses_partial_or_duplicate_claims(self):
        legacy = channel_receipt()
        current = observation_receipt()
        self.refuse(legacy)
        self.refuse(current, prefix=PREFIX_V2)
        self.refuse(current | {"schema_version": 2}, prefix=PREFIX_V2)
        self.refuse(legacy | {"schema_version": 3})
        for key in ("check_started_ns", "check_finished_ns", "ruleset_base64"):
            with self.subTest(missing=key):
                self.refuse({name: value for name, value in current.items() if name != key})
        for change in (
            {"tap_channels": legacy["link_check"]["tap_channels"]}, {"link_observation": None},
            {"link_observation": []}, {"live_containment_verified": True}, {"scope": "other"},
        ):
            with self.subTest(change=list(change)):
                self.refuse(current | {"link_check": current["link_check"] | change})
        del current["link_check"]["link_observation"]
        self.refuse(current)

    def test_outer_console_digest_cannot_replace_the_observation_or_link_enrollment(self):
        for case in ("digest", "stale", "boot", "namespace", "mount", "port"):
            with self.subTest(case=case):
                document = observation_receipt()
                enrollment = document["enrollment"]
                check = document["link_check"]
                if case == "digest":
                    check["link_observation_sha256"] = "e" * 64
                elif case == "stale":
                    check["link_observation"]["ruleset_generation"] += 1
                elif case == "boot":
                    enrollment["topology"]["namespace"]["boot_id"] = "6703ed00-89f1-4496-8620-fbc4cd213ea9"
                elif case == "namespace":
                    enrollment["topology"]["namespace"]["inode"] += 1
                elif case == "mount":
                    enrollment["sysfs_view"]["mount_id"] += 1
                else:
                    enrollment["topology"]["analysis_ifindex"] += 9
                self.refuse(document)

    def test_rejects_resealed_observations_outside_the_idle_link_contract(self):
        cases = (
            (("run_id",), _RUN_ID.upper()),
            (("run_id",), "0" * 32),
            (("run_id",), _RUN_ID[:12] + "1" + _RUN_ID[13:]),
            (("run_id",), _RUN_ID[:16] + "f" + _RUN_ID[17:]),
            (("view", "mount_inode"), 3),
            (("topology", "bridge_ifindex"), 14),
            (("topology", "namespace", "inode"), 17),
            (("topology", "after_ns"), 221),
            (("topology", "before_ns"), 199),
            (("firewall", "facts", "rendered_policy_sha256"), "0" * 64),
            (("firewall", "facts", "ruleset_sha256"), "e" * 64),
            (("firewall", "facts", "nftables_version"), "2.0.0"),
            (("firewall", "facts", "ingress_taps", 1), "chana0"),
            (("ruleset_generation",), 0),
            (("ruleset_generation",), 2**32),
            (("hooks", "query_count"), 10),
            (("hooks", "matched_registrations"), 6),
            (("hooks", "enrolled_devices", 1, 1), 12),
            (("qdiscs", "root_handles", 0), 1),
            (("qdiscs", "root_handles"), [65536, 65536]),
            (("tcx", "slots", 1, "program_count"), 1),
            (("tcx", "slots", 2, "revision"), True),
            (("tcx", "slots", 3, "direction"), "ingress"),
            (("tcx", "slots", 4, "interface_name"), "chana0"),
            (("tcx", "slots", 5, "ifindex"), 11),
            (("tcx", "slots"), []),
            (("packet_sockets_before", "namespace", "inode"), 17),
            (("packet_sockets_before", "before_ns"), 199),
            (("packet_sockets_before", "after_ns"), 201),
            (("packet_sockets_after", "before_ns"), 201),
            (("packet_sockets_after", "after_ns"), 216),
            (("tap_channels", "before", "analysis", "reply_hex"), "00" * 36),
            (("tap_channels", "before", "simulator", "observed_at_ns"), 195),
            (("tap_channels", "after", "analysis", "combined_count"), 1),
            (("tap_channels", "after", "simulator", "ifindex"), 11),
            (("tap_channels", "after_ns"), 221),
            (("live_containment_verified",), True),
        )
        for path, value in cases:
            with self.subTest(path=path, value=value):
                document = observation_receipt()
                target = document["link_check"]["link_observation"]
                for key in path[:-1]:
                    target = target[key]
                self.assertNotEqual(canonical_json(target[path[-1]]), canonical_json(value))
                target[path[-1]] = value
                _refresh(document)
                self.refuse(document)

    def test_guest_subprocess_window_covers_both_channel_pairs_and_topology(self):
        for start, finish in (
            (-1, 230), (True, 230), (190.0, 230), (190, 230.0), (190, 2**64), (196, 230),
            (190, 219), (230, 190), (190, 190 + 45_000_000_001),
        ):
            with self.subTest(start=start, finish=finish):
                self.refuse(observation_receipt() | {"check_started_ns": start, "check_finished_ns": finish})
        self.verify(observation_receipt() | {"check_started_ns": 195, "check_finished_ns": 220})
        self.verify(observation_receipt() | {"check_started_ns": 190, "check_finished_ns": 190 + 45_000_000_000})

    def test_command_deadline_does_not_override_individual_socket_read_limits(self):
        document = observation_receipt()
        document["check_finished_ns"] += 2_000_000_000
        observation = document["link_check"]["link_observation"]
        channels = observation["tap_channels"]
        for role in ("analysis", "simulator"):
            channels["after"][role]["observed_at_ns"] += 2_000_000_000
        channels["after_ns"] += 2_000_000_000
        observation["topology"]["after_ns"] = channels["after_ns"]
        observation["packet_sockets_after"]["after_ns"] += 2_000_000_000
        _refresh(document)
        self.refuse(document)

    def test_rejects_partial_or_ambiguous_observations_with_fresh_digests(self):
        for key in ("view", "topology", "firewall", "hooks", "qdiscs", "tcx", "tap_channels", "packet_sockets_before"):
            for value in (None, {}, {"extra": True}):
                with self.subTest(key=key, value=value):
                    document = observation_receipt()
                    observation = document["link_check"]["link_observation"]
                    if value is None:
                        del observation[key]
                    elif value:
                        observation[key].update(value)
                    else:
                        observation[key] = value
                    _refresh(document)
                    self.refuse(document)

    def test_accepts_complete_listing_at_the_decoded_limit(self):
        document = observation_receipt()
        listing = b64decode(document["ruleset_base64"]).ljust(48 * 1024)
        _replace_listing(document, listing)
        self.assertGreater(len(canonical_json(document)), 64 * 1024)
        self.verify(document)

    def test_listing_requires_exact_canonical_binary_encoding(self):
        document = observation_receipt()
        listing = b64decode(document["ruleset_base64"])
        listing += b" " * ((1 - len(listing)) % 3)
        _replace_listing(document, listing)
        encoded = document["ruleset_base64"]
        self.verify(document)
        for value in (None, 42, "", "!" + encoded, " " + encoded, encoded + "=", encoded[:-3]):
            with self.subTest(kind=type(value).__name__):
                self.refuse(document | {"ruleset_base64": value})
        # Changing an unused bit preserves the decoded listing.
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        alternate = encoded[:-3] + alphabet[alphabet.index(encoded[-3]) + 1] + "=="
        self.assertEqual(b64decode(alternate, validate=True), b64decode(encoded, validate=True))
        self.refuse(document | {"ruleset_base64": alternate})

    def test_rechecks_rule_semantics_even_with_updated_ruleset_and_observation_digests(self):
        listing = _encode(_saved_fixture(TOPOLOGY.link))
        unrelated = {"table": {"family": "ip", "name": "unrelated", "handle": 100}}
        for changed in (
            listing.replace(b'"drop": null', b'"accept": null', 1),
            _encode([*_saved_fixture(TOPOLOGY.link), unrelated]), listing.ljust(48 * 1024 + 1),
        ):
            with self.subTest(size=len(changed)):
                self.assertNotEqual(changed, listing)
                document = observation_receipt()
                _replace_listing(document, changed)
                self.refuse(document)
