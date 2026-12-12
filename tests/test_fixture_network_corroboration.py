# SPDX-License-Identifier: GPL-3.0-or-later
"""Match sealed fixture receipts with independent retained DNS and HTTP bytes."""

from base64 import b64decode
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from io import BytesIO, StringIO
import json
import unittest
from unittest.mock import patch

from chameleon.__main__ import main
from chameleon.controller import EvidenceStatus, Outcome
from chameleon.evidence import EvidenceBundle, _raw_path
from chameleon.events import RawReference
from chameleon.fixture_network_corroboration import FixtureNetworkCorroborationError, corroborate_fixture_network
from chameleon.packet_capture_pcap import PacketCapturePcap
from chameleon.paired_http_console import encode_http_console_limit, encode_http_console_row
from fixtures import blackout_smoke_supervisor as supervisor
from test_fixture_receipts import network
from test_http_log import LINE
from test_network_smoke_evidence import result, transcript
from test_network_smoke_store import RUN
from test_paired_dns_capture_evidence import capture, envelope, tcp_control
from test_paired_dns_capture_store import _SCOPE, _peer_frame
from test_paired_dns_measurement import udp_checksum_frame
from test_pcap import A_RECORD, QUESTION, dns
import test_fixture_profile_report as profile_fixture
import test_paired_http_store as paired_fixture
import test_paired_network_smoke_store as startup_fixture


def fixture_console(*, rcode=0, status=200):
    _, trace, _ = transcript(0)
    stdout = (
        network("dns_reply", outcome="observed", rcode=rcode)
        + network("http_reply", outcome="observed", status_code=status)
        + network("fixture_completed", exit_code=0)
    )
    recorded = supervisor._Capture(outcome="exited", returncode=0)
    recorded.trace.append(trace)
    recorded.stdout.append(stdout)
    output = BytesIO()
    supervisor._emit(output, recorded, prefix=supervisor._NETWORK_PREFIX)
    return result(output.getvalue())


def exchange(*, transaction=123, rcode=0, request_flags=0, reply_question=QUESTION, answers=None):
    request = _peer_frame(dns(transaction=transaction, flags=request_flags))
    if answers is None:
        answers = (A_RECORD,) if not rcode else ()
    response = _peer_frame(dns(transaction=transaction, flags=0x8400 | rcode, question=reply_question,
                               answers=answers), response=True)
    return request, response


def handshake():
    query, response = exchange()
    return (
        query[:12] + tcp_control(0x02, 10)[12:],
        response[:12] + tcp_control(0x12, 30, 11, reply=True)[12:],
        query[:12] + tcp_control(0x10, 11, 31)[12:],
    )


def stage_paired_readiness(staged, *, retain_scope, include_tcp=False):
    staged._reserve(dns_scope=_SCOPE, include_tcp=include_tcp)
    admission = None
    if retain_scope:
        startup = startup_fixture.PairedNetworkSmokeStoreTests()
        staged.addCleanup(startup.doCleanups)
        startup.setUp()
        startup.prefix = staged.prefix
        admission = replace(startup._host_admission(host_boot_id=_SCOPE[0].boot_id), capture_scope=_SCOPE)
    staged.store.stage_simulator_readiness(RUN, staged.prefix, host_admission=admission)


class FixtureNetworkCorroborationTests(unittest.TestCase):
    def paired(
        self, *, frames=(), http_lines=(), include_tcp=False, fixture=True, retain_dns=True, retain_http=True, http_limit=False,
        pcap=None, kernel_drops=1, unretained=0, retain_scope=False,
    ):
        staged = paired_fixture.PairedHttpStoreTests()
        self.addCleanup(staged.doCleanups)
        staged.setUp()
        stage_paired_readiness(staged, retain_scope=retain_scope, include_tcp=include_tcp)
        if fixture:
            staged.store.stage_capture(RUN, fixture_console())
        if retain_dns:
            pcap = capture(*frames) if pcap is None else pcap
            observation = envelope(
                pcap, run_id=RUN, kernel_packets=pcap.record_count + kernel_drops + unretained, kernel_drops=kernel_drops,
            )
            staged.store.stage_dns_capture(RUN, replace(observation, include_tcp=include_tcp))
        if retain_http:
            offset = 0
            rows = []
            for line in http_lines:
                rows.append(encode_http_console_row(line, offset=offset))
                offset += len(line)
            if http_limit:
                rows.append(encode_http_console_limit(offset=offset))
            staged.store.stage_http_capture(RUN, staged._evidence(staged.prefix + b"".join(rows)))
        if fixture:
            return staged.store.publish(staged._terminal())
        terminal = staged._terminal(outcome=Outcome.CANCELLED, exit_code=None, evidence=EvidenceStatus.PARTIAL)
        return staged.store.publish(terminal)

    def corroborate(self, bundle, *, scope=_SCOPE):
        return corroborate_fixture_network(bundle, manifest_sha256=bundle.manifest.sha256, expected_dns_scope=scope)

    def assert_references(self, bundle, report, frames):
        dns_pair, = report["dns"]["independent"]["pairs"]
        for key, frame in zip(("request", "response"), frames, strict=True):
            receipt = dns_pair[key]
            self.assertEqual(bundle.inspect(RawReference.from_mapping(receipt["raw_ref"]))[16:], frame)
            self.assertEqual(receipt["observed_at"]["clock_domain"], "host-pcap")
        http_pair, = report["http"]["independent"]["pairs"]
        self.assertEqual(http_pair["request"]["raw_ref"], http_pair["response"]["raw_ref"])
        self.assertEqual(bundle.inspect(RawReference.from_mapping(http_pair["response"]["raw_ref"])), LINE)
        for kind in ("dns", "http"):
            raw = bundle.inspect(RawReference.from_mapping(report[kind]["fixture_receipt"]["raw_ref"]))
            self.assertIn(f'"event": "{kind}_reply"'.encode(), raw)
        original_exit = bundle.inspect(RawReference.from_mapping(report["trace_exit"]["raw_ref"]))
        self.assertIn(b"+++ exited with 0 +++", original_exit)

    def test_unique_reviewed_exchanges_match_original_bytes_in_both_packet_profiles(self):
        frames = exchange()
        for include_tcp in (False, True):
            with self.subTest(include_tcp=include_tcp):
                captured = (*frames, frames[0][:12] + tcp_control(0x02, 10, 0)[12:]) if include_tcp else frames
                bundle = self.paired(frames=captured, http_lines=(LINE,), include_tcp=include_tcp, http_limit=True)
                report = self.corroborate(bundle)
                self.assertEqual((report["experiment_id"], report["manifest_sha256"]), (RUN, bundle.manifest.sha256))
                self.assertEqual(report["recorded_exit_code"], 0)
                self.assertEqual(report["evidence_status"], "complete")
                for kind, code in (("dns", 0), ("http", 200)):
                    self.assertEqual(report[kind]["status"], "corroborated")
                    self.assertEqual(report[kind]["independent"]["pairs"][0]["code"], code)
                version = report["dns"]["independent"]["pairs"][0]["request"]["collector"]["version"]
                self.assertEqual(version, "2" if include_tcp else "1")
                self.assertEqual(report["dns"]["independent"]["health"]["kernel_drops"], 1)
                self.assertIsNone(report["dns"]["independent"]["health"]["capture_limit"])
                tap = report["dns"]["tap_observation"]
                self.assertEqual(tap["status"], "capture-gaps")
                self.assertEqual(tap["request"]["timestamp_ns"], "100000000123")
                self.assertEqual(tap["response"]["timestamp_ns"], "100000000246")
                self.assertIsNone(tap["timestamp_delta_ns"])
                self.assertEqual(report["http"]["independent"]["health"]["limit_reasons"], ["guest-export-limit"])
                if include_tcp:
                    self.assertIn({"code": "outside-scope", "count": 1}, report["dns"]["independent"]["issues"])
                self.assert_references(bundle, report, frames)

    def test_full_and_partial_dns_checksums_preserve_the_corroborated_records(self):
        request, reply = exchange()
        for first, second in (("full", "partial"), ("partial", "full")):
            with self.subTest(request=first, reply=second):
                frames = (udp_checksum_frame(request, first), udp_checksum_frame(reply, second))
                bundle = self.paired(frames=frames, http_lines=(LINE,), kernel_drops=0)
                report = self.corroborate(bundle)
                self.assertEqual(report["dns"]["independent"]["status"], "matched")
                self.assert_references(bundle, report, frames)

    def test_invalid_tap_dns_frames_cannot_corroborate_a_matching_fixture_code(self):
        request, reply = exchange()
        for kind, frames in (
            ("IPv4 query", (request[:24] + bytes([request[24] ^ 1]) + request[25:], reply)),
            ("UDP reply", (request, reply[:40] + b"\xde\xad" + reply[42:])),
            ("excess padding", (request, reply + b"\0" * 6)),
        ):
            for combined in (False, True):
                with self.subTest(kind=kind, combined=combined):
                    bundle = self.paired(frames=frames, http_lines=(LINE,), include_tcp=combined, kernel_drops=0)
                    report = self.corroborate(bundle)
                    self.assertEqual(report["dns"]["independent"]["status"], "invalid")
                    self.assertEqual(report["dns"]["independent"]["pairs"], [])
                    self.assertIsNone(report["dns"]["tap_observation"]["timestamp_delta_ns"])
                    self.assertEqual(report["http"]["status"], "corroborated")

    def test_tap_observation_preserves_original_nanoseconds_across_second_boundary(self):
        query, reply = exchange()
        pcap = PacketCapturePcap()
        pcap.append(query, seconds=1_800_000_000, nanoseconds=999_999_831)
        pcap.append(reply, seconds=1_800_000_001, nanoseconds=74)
        bundle = self.paired(pcap=pcap, kernel_drops=0)
        dns = self.corroborate(bundle)["dns"]
        self.assertEqual(dns["status"], "corroborated")
        tap = dns["tap_observation"]
        self.assertEqual((tap["status"], tap["clock"], tap["timestamp_delta_ns"]), ("paired-timestamps", "host-realtime", 243))
        pair, = dns["independent"]["pairs"]
        for role, timestamp, frame in (
            ("request", "1800000000999999831", query), ("response", "1800000001000000074", reply),
        ):
            with self.subTest(role=role):
                self.assertEqual(tap[role], {key: pair[role][key] for key in ("event_id", "raw_ref")} | {"timestamp_ns": timestamp})
                self.assertEqual(bundle.inspect(RawReference.from_mapping(tap[role]["raw_ref"]))[16:], frame)

    def test_transport_timing_uses_only_the_scoped_original_handshake_records(self):
        query, response = exchange()
        controls = handshake()
        pcap = capture(query, response)
        stamps = (1_800_000_000_999_999_831, 1_800_000_001_000_000_074, 1_800_000_001_000_000_086)
        for stamp, frame in zip(stamps, controls, strict=True):
            seconds, nanos = divmod(stamp, 1_000_000_000)
            pcap.append(frame, seconds=seconds, nanoseconds=nanos)
        bundle = self.paired(pcap=pcap, include_tcp=True, kernel_drops=0, retain_scope=True)
        report = self.corroborate(bundle, scope=None)
        tap = report["tcp_tap"]
        self.assertEqual((tap["status"], tap["clock"], tap["syn_to_syn_ack_ns"]), ("paired-timestamps", "host-realtime", 243))
        self.assertEqual(tap["capture_completeness"], "unknown")
        self.assertEqual(report["http"]["status"], "missing-independent")
        self.assertEqual(report["dns"]["status"], "corroborated")
        events = {event.event_id: event for event in bundle.verify()}
        for role, stamp, frame in zip(("syn", "syn_ack", "ack"), stamps, controls, strict=True):
            with self.subTest(role=role):
                self.assertEqual(tap[role]["timestamp_ns"], str(stamp))
                ref = RawReference.from_mapping(tap[role]["raw_ref"])
                self.assertEqual(bundle.inspect(ref)[16:], frame)
                if role == "syn_ack":
                    self.assertNotIn("event_id", tap[role])
                else:
                    self.assertEqual(events[tap[role]["event_id"]].raw_ref, ref)
        self.assertIsNone(self.corroborate(bundle, scope=(_SCOPE[0], _SCOPE[1] + 1))["tcp_tap"])
        unscoped = self.paired(pcap=pcap, include_tcp=True, kernel_drops=0)
        self.assertIsNone(self.corroborate(unscoped, scope=None)["tcp_tap"])
        self.assertEqual(self.corroborate(unscoped)["tcp_tap"], tap)
        self.assertIsNone(self.corroborate(self.paired(frames=(query, response)))["tcp_tap"])
        for drops, missing in ((1, 0), (0, 1)):
            partial = self.paired(pcap=pcap, include_tcp=True, kernel_drops=drops, unretained=missing)
            observation = self.corroborate(partial)["tcp_tap"]
            self.assertEqual(observation["status"], "capture-gaps")
            self.assertIsNone(observation["syn_to_syn_ack_ns"])

    def test_cli_pins_the_original_syn_ack_and_refuses_ambiguous_or_changed_captures(self):
        def invoke(bundle, pin):
            argv = ["evidence", "inspect-tcp-syn-ack", str(bundle._path.parent), RUN, "--manifest-sha256", pin]
            with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
                code = main(argv)
            return code, stdout.getvalue(), stderr.getvalue()

        syn, middle, ack = handshake()
        for drops in (0, 1):
            bundle = self.paired(frames=(syn, middle, ack), include_tcp=True, kernel_drops=drops, retain_scope=True)
            pin = bundle.manifest.sha256
            code, stdout, stderr = invoke(bundle, pin)
            self.assertEqual((code, stderr), (0, ""))
            raw = json.loads(stdout)
            self.assertEqual((raw["ok"], raw["manifest_sha256"], raw["event_id"]), (True, pin, "syn-ack"))
            ref = self.corroborate(bundle, scope=None)["tcp_tap"]["syn_ack"]["raw_ref"]
            self.assertEqual(raw["raw_ref"], ref)
            record = b64decode(raw["data"], validate=True)
            self.assertEqual(record, bundle.inspect(RawReference.from_mapping(ref)))
            self.assertEqual(record[16:], middle)
        self.assertEqual(invoke(bundle, "0" * 64)[:2], (1, ""))
        path = _raw_path(bundle._path, ref["artifact_id"])
        path.write_bytes(path.read_bytes()[:-1])
        self.assertEqual(invoke(bundle, pin)[:2], (1, ""))
        for frames, scoped in (((syn, syn, middle, ack), True), ((syn, middle), True), ((syn, middle, ack), False)):
            missing = self.paired(frames=frames, include_tcp=True, kernel_drops=0, retain_scope=scoped)
            self.assertEqual(invoke(missing, missing.manifest.sha256)[:2], (1, ""))

    def test_unique_query_remains_attributable_without_a_linked_reply(self):
        query, _ = exchange()
        for unretained, status in ((0, "query-observed"), (1, "capture-gaps")):
            with self.subTest(unretained=unretained):
                bundle = self.paired(frames=(query,), kernel_drops=0, unretained=unretained)
                dns = self.corroborate(bundle)["dns"]
                self.assertEqual(dns["independent"]["status"], "no-linked-exchange")
                tap = dns["tap_observation"]
                self.assertEqual(tap["status"], status)
                self.assertEqual(tap["request"]["timestamp_ns"], "100000000123")
                self.assertEqual(bundle.inspect(RawReference.from_mapping(tap["request"]["raw_ref"]))[16:], query)
                self.assertIsNone(tap["response"])
                self.assertIsNone(tap["timestamp_delta_ns"])

    def test_nonincreasing_tap_timestamps_never_produce_a_numeric_interval(self):
        query, reply = exchange()
        for reply_stamp, status in ((123, "timestamps-not-increasing"), (122, "unavailable")):
            with self.subTest(reply_stamp=reply_stamp):
                pcap = PacketCapturePcap()
                pcap.append(query, seconds=100, nanoseconds=123)
                pcap.append(reply, seconds=100, nanoseconds=reply_stamp)
                tap = self.corroborate(self.paired(pcap=pcap, kernel_drops=0))["dns"]["tap_observation"]
                self.assertEqual(tap["status"], status)
                self.assertIsNone(tap["timestamp_delta_ns"])

    def test_different_retained_codes_report_conflict_without_hiding_original_receipts(self):
        http_unavailable = LINE.replace(b'"status":"200"', b'"status":"503"')
        self.assertNotEqual(http_unavailable, LINE)
        bundle = self.paired(frames=exchange(rcode=3), http_lines=(http_unavailable,))
        report = self.corroborate(bundle)
        self.assertEqual((report["dns"]["status"], report["http"]["status"]), ("mismatch", "mismatch"))
        self.assertEqual(report["dns"]["fixture_receipt"]["rcode"], 0)
        self.assertEqual(report["dns"]["independent"]["pairs"][0]["code"], 3)
        self.assertEqual(report["http"]["fixture_receipt"]["status_code"], 200)
        self.assertEqual(report["http"]["independent"]["pairs"][0]["code"], 503)

    def test_repeated_plausible_exchanges_are_ambiguous_even_when_all_codes_agree(self):
        bundle = self.paired(frames=(*exchange(), *exchange(transaction=124)), http_lines=(LINE, LINE))
        report = self.corroborate(bundle)
        for kind in ("dns", "http"):
            self.assertEqual(report[kind]["status"], "ambiguous")
            self.assertEqual(report[kind]["independent"]["matching_pairs"], 2)
        self.assertEqual(report["dns"]["tap_observation"]["status"], "ambiguous")
        self.assertIsNone(report["dns"]["tap_observation"]["timestamp_delta_ns"])

    def test_wrong_wire_profile_and_unretained_evidence_remain_distinct(self):
        numeric_host = LINE.replace(b'"host":"fixture.test"', b'"host":"192.0.2.2"')
        self.assertNotEqual(numeric_host, LINE)
        bundle = self.paired(frames=exchange(request_flags=0x0100), http_lines=(numeric_host,))
        report = self.corroborate(bundle)
        self.assertEqual(report["dns"]["independent"]["status"], "no-linked-exchange")
        self.assertEqual(report["http"]["independent"]["status"], "no-linked-exchange")
        for kind in ("dns", "http"):
            with self.subTest(kind=kind):
                self.assertEqual(report[kind]["status"], "missing-independent")
        bundle = self.paired(retain_dns=False, retain_http=False)
        report = self.corroborate(bundle)
        for kind in ("dns", "http"):
            self.assertEqual(report[kind]["status"], "missing-independent")
            self.assertEqual(report[kind]["independent"]["status"], "missing-artifacts")

    def test_dns_reply_must_echo_the_fixed_question_bytes_and_duplicate_replies_are_ambiguous(self):
        altered = exchange(reply_question=QUESTION.replace(b"fixture", b"Fixture"))
        report = self.corroborate(self.paired(frames=altered))
        self.assertEqual(report["dns"]["status"], "missing-independent")
        self.assertEqual(report["dns"]["independent"]["status"], "no-linked-exchange")
        request, response = exchange()
        report = self.corroborate(self.paired(frames=(request, response, response)))
        self.assertEqual(report["dns"]["status"], "ambiguous")
        self.assertEqual(report["dns"]["independent"]["matching_pairs"], 1)

    def test_dns_requires_independent_scope_and_invalid_http_remains_visible(self):
        bundle = self.paired(frames=exchange(), http_lines=(b'{"malformed":true}\n',))
        missing_scope = self.corroborate(bundle, scope=None)
        self.assertEqual(missing_scope["dns"]["status"], "scope-required")
        self.assertEqual(missing_scope["http"]["status"], "invalid")
        wrong_scope = (_SCOPE[0], _SCOPE[1] + 1)
        invalid = self.corroborate(bundle, scope=wrong_scope)
        self.assertEqual(invalid["dns"]["status"], "invalid")
        for report in (missing_scope, invalid):
            self.assertEqual(report["dns"]["tap_observation"], {
                "status": "unavailable", "clock": "host-realtime", "request": None, "response": None,
                "timestamp_delta_ns": None,
            })
        with self.assertRaisesRegex(FixtureNetworkCorroborationError, "independently enrolled"):
            self.corroborate(bundle, scope=(_SCOPE[0], True))

    def test_dns_uses_verified_sealed_scope_and_refuses_a_conflicting_external_pin(self):
        frames = exchange()
        bundle = self.paired(frames=frames, http_lines=(LINE,), retain_scope=True, kernel_drops=0)
        report = self.corroborate(bundle, scope=None)
        self.assertEqual(report, self.corroborate(bundle))
        self.assertEqual(report["dns"]["status"], "corroborated")
        self.assertEqual(report["dns"]["tap_observation"]["status"], "paired-timestamps")
        self.assert_references(bundle, report, frames)

        conflict = self.corroborate(bundle, scope=(_SCOPE[0], _SCOPE[1] + 1))["dns"]
        self.assertEqual(conflict["independent"]["status"], "invalid")
        self.assertEqual(conflict["independent"]["pairs"], [])
        self.assertEqual(conflict["tap_observation"]["status"], "unavailable")

    def test_durable_tap_scope_does_not_supply_missing_capture_or_complete_partial_capture(self):
        absent = self.paired(retain_scope=True, retain_dns=False)
        report = self.corroborate(absent, scope=None)["dns"]
        self.assertEqual(report["independent"]["status"], "missing-artifacts")
        self.assertEqual(report["tap_observation"]["status"], "unavailable")

        query, _ = exchange()
        partial = self.paired(frames=(query,), retain_scope=True)
        report = self.corroborate(partial, scope=None)["dns"]
        self.assertEqual(report["independent"]["status"], "no-linked-exchange")
        self.assertEqual(report["tap_observation"]["status"], "capture-gaps")
        self.assertIsNone(report["tap_observation"]["response"])

    def test_blackout_unavailable_and_absent_fixture_do_not_make_a_network_claim(self):
        profiles = profile_fixture.FixtureProfileReportTests()
        self.addCleanup(profiles.doCleanups)
        profiles.setUp()
        available = self.corroborate(profiles.bundle(fixture_exit=1), scope=None)
        absent = self.corroborate(profiles.bundle(), scope=None)
        self.assertEqual(available["recorded_exit_code"], 1)
        self.assertIsNone(absent["trace_exit"])
        for kind in ("dns", "http"):
            self.assertEqual(available[kind]["status"], "unavailable")
            self.assertEqual(available[kind]["independent"]["status"], "not-selected")
            self.assertEqual(available[kind]["independent"]["matching_pairs"], 0)
            self.assertEqual(absent[kind]["status"], "missing-fixture")
        paired = self.corroborate(self.paired(frames=exchange(), http_lines=(LINE,), fixture=False))
        for kind in ("dns", "http"):
            self.assertEqual(paired[kind]["status"], "missing-fixture")
            self.assertEqual(paired[kind]["independent"]["status"], "matched")

    def test_manifest_pin_precedes_artifact_reads_and_trace_projection_is_reverified(self):
        profiles = profile_fixture.FixtureProfileReportTests()
        self.addCleanup(profiles.doCleanups)
        profiles.setUp()
        bundle = profiles.bundle(fixture_exit=1)
        with patch.object(EvidenceBundle, "verify", side_effect=AssertionError("artifact read before pin")):
            with self.assertRaisesRegex(FixtureNetworkCorroborationError, "selected manifest"):
                corroborate_fixture_network(bundle, manifest_sha256="0" * 64)
        forged = profiles.bundle(forged_trace_ref=True)
        with self.assertRaises(FixtureNetworkCorroborationError):
            self.corroborate(forged, scope=None)

    def test_cli_checks_both_sources_and_refuses_wrong_manifest_or_changed_bytes(self):
        bundle = self.paired(frames=exchange(), http_lines=(LINE,), retain_scope=True)
        namespace, ifindex = _SCOPE

        def invoke(digest, *, explicit_scope=False):
            argv = ["evidence", "corroborate-network-smoke", str(bundle._path.parent), RUN, "--manifest-sha256", digest]
            if explicit_scope:
                argv.extend(("--dns-scope", namespace.boot_id, str(namespace.device), str(namespace.inode), str(ifindex)))
            with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
                code = main(argv)
            return code, stdout.getvalue(), stderr.getvalue()

        digest = bundle.manifest.sha256
        code, stdout, stderr = invoke(digest)
        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual(json.loads(stdout), {"ok": True, **self.corroborate(bundle)})
        self.assertEqual(invoke(digest, explicit_scope=True), (code, stdout, stderr))
        code, stdout, stderr = invoke("0" * 64)
        self.assertEqual((code, stdout), (1, ""))
        self.assertIn("selected manifest", json.loads(stderr)["error"])

        raw = _raw_path(bundle._path, "fixture-stdout")
        original = raw.read_bytes()
        raw.write_bytes(b"!" + original[1:])
        code, stdout, stderr = invoke(digest)
        self.assertEqual((code, stdout), (1, ""))
        self.assertIs(json.loads(stderr)["ok"], False)


if __name__ == "__main__":
    unittest.main()
