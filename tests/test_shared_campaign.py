# SPDX-License-Identifier: GPL-3.0-or-later
"""Repeated shared sessions with scripted guests and real journals, rosters and reports."""

from contextlib import ExitStack, nullcontext
from dataclasses import replace
from hashlib import sha256
import json
from multiprocessing import get_context
import os
from pathlib import Path
import shutil
import socket
import ssl
import struct
import sys
from tempfile import TemporaryDirectory
from threading import Event
import unittest
from unittest.mock import patch

from chameleon.application_campaign import _comparison, _write
from chameleon.application_group import _dispatch
from chameleon.application_guest import plan_settings
from chameleon.application_leases import GuestReservations
from chameleon.application_recovery import lock_root
from chameleon.application_roster import verify_shared
from chameleon.application_run import verify_run
from chameleon.application_services import server_context
from chameleon.campaign_rebuild import rebuild_campaign
from chameleon.comparison_verification import summarize_report, verify_comparison_report
from chameleon.config import ConfigurationError
from chameleon.evidence import EvidenceBundle
from chameleon.evidence_manifest import canonical_json
from chameleon.html_report import _verified_html
from chameleon.linux_file_publication import rename_noreplace
from chameleon.qemu_native_firmware import QemuNativeFirmwareError
from chameleon.shared_campaign import (
    plan_shared_campaign, run_shared_campaign, summarize_shared_campaign, verify_shared_campaign,
)
from test_application_group import observation
from test_application_outage_group import _schedule
from test_application_roster import save
from test_application_run import image, stage_facts
from test_application_services import API, DNS, HEALTH, HTTP, create_origin_files, tls_request
from test_application_trace import journal
from test_application_worlds import world_console


@unittest.skipUnless(sys.platform == "linux" and os.geteuid(), "Unprivileged Linux shared guest journals")
class SharedCampaignTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.store, self.output, self.evidence = root / "store", root / "reports", root / "evidence"
        self.runs = {name: root / name for name in ("alpha", "beta")}
        for directory in (self.store, self.output, self.evidence, *self.runs.values()):
            directory.mkdir(mode=0o700)
        self.key = root / "key"
        save(self.key, b"synthetic key")
        save(root / "cert", b"synthetic certificate")
        self.groups = root / "baseline", root / "candidate"
        for path in self.groups:
            machines = [
                dict(id=name, profile=str(root / f"{name}.json"), application_sha256="1" * 64,
                     broken=False, delay_ms=0, loss_percent=0, seed=1)
                for name in self.runs
            ]
            if path == self.groups[1]:
                machines[0]["delay_ms"] = 25
                machines[1]["broken"] = True
            save(path, canonical_json(dict(version=1, environment="team", certificate=str(root / "cert"),
                                           certificate_sha256="a" * 64, machines=machines)))
        self.changes = {}
        pool = Path(self.enterContext(TemporaryDirectory(dir="/tmp")))
        self.enterContext(patch("chameleon.application_leases.pool_path", return_value=pool))
        self.capacity = {"estimated_max_guests": 16}
        self.enterContext(patch("chameleon.application_capacity.shared_capacity", return_value=self.capacity))
        self.enterContext(patch("chameleon.application_group.prepare_guest", self.prepare))
        self.context = self.enterContext(patch("chameleon.application_services.server_context"))
        self.provider = self.enterContext(patch("chameleon.application_run.provision", side_effect=self.provision))
        self.dispatch = self.enterContext(patch("chameleon.shared_campaign._dispatch", wraps=_dispatch))

    def tearDown(self):
        self.assertEqual(GuestReservations().other_guests(), 0)

    def prepare(self, profile, store, pin, *, service, certificate, scheduler, module):
        settings = plan_settings(None, service, scheduler)
        settings["profile_sha256"] = sha256(profile.name.encode()).hexdigest()
        if service.delay_ms:
            settings.update(self.changes)
        manifest = journal(b"", run_id="a" * 32, application_sha256=pin, **settings)["plan.json"]
        return replace(image(self.runs[service.machine]), manifest=manifest, service=service, scheduler=scheduler)

    def guest_console(self, service):
        return world_console("blackout")

    def provision(self, guest, serial, budget, record, channel):
        facts = stage_facts()
        if guest.service.machine == "beta":
            facts["owner"].update(pid=44, process_inode=92, pidfd_inode=201)
        facts["admitted"].update(channel.identity)
        for stage in ("dispatch", "owner", "admitted"):
            record(stage, facts[stage])
        facts["retired"]["services"] = self.collect_services(
            channel, budget, lambda: record("resumed", facts["resumed"])
        )
        raw = (self.guest_console(guest.service).replace(b"3 blackout", b"4 shared")
               .replace(b"NETWORK disabled", b"NETWORK shared").replace(b"END 3", b"END 4"))
        if guest.scheduler:
            policy = guest.service
            queue = f"CHAMELEON NETEM lo 1: 128 {policy.delay_ms} {policy.loss_percent} {policy.seed} 12 0 0\n"
            raw = (raw.replace(b"4 shared", b"5 packets").replace(b"END 4", b"END 5")
                   .replace(b"CHAMELEON EXIT", queue.encode() + b"CHAMELEON EXIT"))
        os.write(serial, raw)
        record("retired", facts["retired"])

    def collect_services(self, channel, budget, resumed):
        channel.admission.wait(timeout=10)
        channel.admitted = True
        resumed()
        start = dict(attempt=1, started_ns=75, frame_bytes=50, frame_sha256="c" * 64)
        channel.tls_checkpoint(1, start)
        channel.tls_starts.append(start)
        item = observation(channel.port.policy, "https")
        channel.checkpoint(item)
        channel.port.attempts.append(item)
        channel.complete = True
        return dict(complete=True, attempts=[item], tls_starts=[start])

    def preview(self, groups=None, repeat=2):
        return plan_shared_campaign(self.groups if groups is None else groups, self.store, repeat=repeat)

    def start(self, groups=None, **changes):
        options = dict(repeat=2, key=self.key, output=self.output, evidence=self.evidence, authorized=True)
        if "plan_sha256" not in changes:
            options["plan_sha256"] = self.preview()["plan_sha256"]
        return run_shared_campaign(groups or self.groups, self.store, **(options | changes))

    def test_independent_schedule_requires_matching_enrollment_and_plan_pin(self):
        enrollment = json.loads(self.groups[0].read_bytes())
        schedule = _schedule()
        with self.assertRaises(ConfigurationError):
            plan_shared_campaign(self.groups[:1], self.store, repeat=3, schedule=schedule)
        enrollment["version"] = 4
        for entry in enrollment["machines"]:
            del entry["broken"]
            entry.update(dns_response="address", http_status=200, https_status=200)
        self.groups[0].write_bytes(canonical_json(enrollment))
        with self.assertRaises(ConfigurationError):
            plan_shared_campaign(self.groups[:1], self.store, repeat=3, schedule=_schedule(1))
        review = plan_shared_campaign(self.groups[:1], self.store, repeat=3, schedule=schedule)
        schedule["groups"][1]["machines"][0].update(dns_response="address", https_status=503)
        with self.assertRaises(ConfigurationError):
            self.start(self.groups[:1], repeat=3, schedule=schedule, plan_sha256=review["plan_sha256"])
        self.dispatch.assert_not_called()

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL required for a private test origin")
    def test_example_schedule_through_private_channels_and_verified_reports(self):
        """Check framed DNS, HTTP and TLS with scripted guests and the real simulator."""
        cert, self.key = create_origin_files(self.store.parent)
        self.context.side_effect = server_context
        client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client.load_verify_locations(cafile=str(cert))

        def collect(channel, budget, resumed):
            with ExitStack() as stack:
                stream = channel.attach(stack)
                stream.settimeout(4)
                incoming = stack.enter_context(stream.makefile("rb"))

                def exchange(op, data):
                    stream.sendall(struct.pack("!cH", op, len(data)) + data)
                    reply, size = struct.unpack("!cH", incoming.read(3))
                    self.assertLessEqual(size, 8192)
                    payload = incoming.read(size)
                    self.assertEqual(len(payload), size)
                    return reply, payload

                channel.start(budget)
                channel.release()
                resumed()
                try:
                    op, dns = exchange(b"D", DNS)
                    if op == b"D":
                        self.assertIn(dns[3] & 15, (0, 3))
                        self.assertEqual(exchange(b"H", HTTP)[0], b"H")
                        root = tls_request(self, exchange, client, "fixture.test", HTTP)
                        for target in (b"/health", b"/version"):
                            reply = tls_request(self, exchange, client, API, HEALTH.replace(b"/health", target))
                            self.assertEqual(reply.split(b"\r\n")[0], root.split(b"\r\n")[0])
                    else:
                        self.assertEqual((op, dns), (b"X", b""))
                    stream.shutdown(socket.SHUT_WR)
                finally:
                    incoming.close()
                    stream.close()
                    services = channel.finish(resumed=True)
                self.assertTrue(services["complete"])
                return services

        # A complete service journal can accompany an incomplete guest trace.
        # Only alpha's first delayed repetition reports partial coverage.
        record = b"CHAMELEON FILE create 13 61\n"
        delayed = iter((True, False, False))

        def console(service):
            if service.machine == "alpha" and service.delay_ms == 25:
                raw = world_console("blackout")
                return raw.replace(b"2048 complete\n", b"2048 partial\n") if next(delayed) else raw
            return world_console("blackout", files=record)

        self.guest_console = console
        self.collect_services = collect
        enrollment = json.loads(self.groups[0].read_bytes())
        enrollment.update(version=4, certificate=str(cert), certificate_sha256=sha256(cert.read_bytes()).hexdigest())
        for entry in enrollment["machines"]:
            del entry["broken"]
            entry.update(dns_response="address", http_status=200, https_status=200)
        self.groups[0].write_bytes(canonical_json(enrollment))
        path = Path(__file__).resolve().parents[1] / "examples" / "campaigns" / "service-responses.v2.json"
        schedule = json.loads(path.read_bytes())
        pin = plan_shared_campaign(self.groups[:1], self.store, repeat=3, schedule=schedule)["plan_sha256"]
        result = self.start(self.groups[:1], repeat=3, schedule=schedule, plan_sha256=pin)
        self.assertTrue(result["ok"], result)
        self.assertEqual(self.provider.call_count, 36)
        self.assertTrue(verify_shared_campaign(self.output, self.evidence, result["campaign_sha256"])["ok"])
        control = [0, 200, 200, 200, 200]
        changes = [[3, 200, 200, 200, 200], [0, 503, 200, 200, 200], [0, 200, 503, 503, 503], control, [None]]
        partial = result["sessions"][12]["machines"]["alpha"]["run_id"]
        service_order = {}
        for number, codes in enumerate(changes, 2):
            for machine in ("alpha", "beta"):
                path = self.output / f"comparison-{number:02}-{machine}.json"
                self.assertEqual(path.with_suffix(".html").read_bytes(), _verified_html(path, self.evidence, None)[1])
                if number == 5:
                    self.check_delayed_files(json.loads(path.read_bytes()), machine, partial, record)
                if number == 4:
                    rows = json.loads(path.read_bytes())["application_responses"]
                    self.assertEqual(sum(row["observed_codes_differ"] for row in rows), 3 if machine == "alpha" else 0)
                summary = summarize_report(path, self.evidence, report_sha256=sha256(path.read_bytes()).hexdigest())
                service_order[number, machine] = summary["service_order"]
                for side in ("baseline", "candidate"):
                    pattern, = summary["service_sequences"][side]["patterns"]
                    self.assertEqual(pattern["run_indexes"], [0, 1, 2])
                    want = codes if machine == "alpha" and side == "candidate" else control
                    sequence = pattern["sequence"]
                    self.assertEqual([item["code"] for item in sequence], want)
                    self.assertEqual([item["protocol"] for item in sequence],
                                     ["dns", "http", "https", "https", "https"][:len(want)])
                    if want == [None]:
                        self.assertEqual(sequence[0]["outcome"], "dropped")
        self.check_campaign_summary(result, pin, partial, service_order)

    def check_campaign_summary(self, result, pin, partial, service_order):
        review = summarize_shared_campaign(self.output, self.evidence, result["campaign_sha256"])
        self.assertEqual(review["plan_sha256"], pin)
        self.assertEqual(review["campaign_sha256"], result["campaign_sha256"])
        self.assertEqual(review["repeat"], 3)
        self.assertEqual([{key: row[key] for key in original} for row, original in
                          zip(review["comparisons"], result["comparisons"], strict=True)], result["comparisons"])
        for pair in review["comparisons"]:
            number, machine = pair["candidate_group"], pair["machine"]
            self.assertEqual(pair["service_order"], service_order[number, machine])
            difference = pair["service_order"]["first_consistent_difference"]
            expected = {2: 1, 3: 2, 4: 3, 6: 1}.get(number) if machine == "alpha" else None
            self.assertEqual(difference and difference["ordinal"], expected)
            self.assertEqual(pair["service_order"]["shared_patterns"], int(expected is None))
            self.assertIs(pair["policy_changed"], machine == "alpha")
            self.assertEqual(pair["layer"], "response")
            responses = pair["responses"]
            expected_changes = {2: 1, 3: 1, 4: 3}.get(number, 0) if machine == "alpha" else 0
            self.assertEqual(responses["different_code_sets"], expected_changes)
            if expected_changes:
                change = responses["first_difference"]
                for side in ("baseline", "candidate"):
                    item, = change[side]["codes"]
                    self.assertEqual(item["observed_runs"], 3)
                    ref = change[side]["example"]
                    bundle = EvidenceBundle.open(self.evidence, ref["experiment_id"])
                    event, = [event for event in bundle.verify() if event.event_id == ref["event_id"]]
                    self.assertEqual(event.raw_ref.to_dict(), ref["raw_ref"])
                    attempt = json.loads(bundle.inspect(event.raw_ref))
                    self.assertEqual(attempt["code"], item["code"])
                    self.assertEqual(attempt["protocol"], {2: "dns", 3: "http", 4: "https"}[number])
            else:
                self.assertIsNone(responses["first_difference"])
            if number == 6 and machine == "alpha":
                self.assertEqual(responses["unpaired"], 5)
                self.assertTrue(all(run["simulator"]["dropped"] == 1 for run in pair["candidate"]["runs"]))
                dropped = difference["candidate"]
                self.assertIsNone(dropped["code"])
                self.assertEqual(dropped["outcome"], "dropped")
                self.assertEqual(dropped["experiment_id"], pair["candidate"]["runs"][0]["experiment_id"])
                bundle = EvidenceBundle.open(self.evidence, dropped["experiment_id"])
                event, = [e for e in bundle.verify() if e.event_id == dropped["event_id"]]
                self.assertEqual(event.raw_ref.to_dict(), dropped["raw_ref"])
                self.assertEqual(json.loads(bundle.inspect(event.raw_ref))["outcome"], "dropped")
            if number == 5 and machine == "alpha":
                files = pair["findings"]["first_indeterminate"]
                self.assertEqual(files["event_type"], "file-create")
                self.assertEqual(files["candidate"]["indeterminate_reasons"],
                                 {"coverage-partial": 1, "clock-domain-unqualified": 2})
                incomplete = [run["experiment_id"] for run in pair["candidate"]["runs"]
                              if run["file_create_coverage"] == "partial"]
                self.assertEqual(incomplete, [partial])

    def check_delayed_files(self, report, machine, partial, record):
        finding, = [item for item in report["findings"] if item["event_type"] == "file-create"]
        candidate = finding["candidate"]
        observed = [finding["baseline"]]
        self.assertEqual(candidate["observed_absence_runs"], 0)
        if machine == "alpha":
            self.assertEqual(finding["classification"], "indeterminate")
            self.assertEqual(candidate["indeterminate_runs"], 3)
            self.assertIn(partial, {run["experiment_id"] for run in candidate["runs"]})
            for run in candidate["runs"]:
                self.assertIsNone(run["observed_count"])
                expected = "coverage-partial" if run["experiment_id"] == partial else "clock-domain-unqualified"
                self.assertEqual(run["comparison_limited_by"], expected)
        else:
            self.assertEqual(finding["classification"], "observed-in-both")
            observed.append(candidate)
        for cohort in observed:
            self.assertEqual(cohort["observed_runs"], 3)
            for run in cohort["runs"]:
                bundle = EvidenceBundle.open(self.evidence, run["experiment_id"])
                ref, = run["references"]
                event, = [item for item in bundle.verify() if item.event_id == ref["event_id"]]
                self.assertEqual(ref["raw_ref"], event.raw_ref.to_dict())
                self.assertEqual(bundle.inspect(event.raw_ref), record)

    def test_review_binds_enrollments_order_repeat_and_guest_inputs(self):
        review = self.preview()
        self.assertTrue(review["ok"])
        self.assertIs(review["execution_allowed"], False)
        plan, pin = review["plan"], review["plan_sha256"]
        self.assertEqual(plan["repeat"], 2)
        self.assertEqual([g["enrollment_sha256"] for g in plan["groups"]],
                         [sha256(path.read_bytes()).hexdigest() for path in self.groups])
        self.assertEqual(pin, sha256(canonical_json(plan)).hexdigest())
        for changes in ({"authorized": False}, {"authorized": 1}, {"plan_sha256": "0" * 64},
                        {"groups": self.groups[::-1]}, {"repeat": 3}):
            with self.subTest(changes=changes), self.assertRaises(ConfigurationError):
                self.start(**({"plan_sha256": pin} | changes))
        self.groups[1].write_bytes(self.groups[1].read_bytes() + b" ")
        with self.assertRaises(ConfigurationError):
            self.start(plan_sha256=pin)
        self.dispatch.assert_not_called()
        self.assertEqual(list(self.output.iterdir()), [])

    def test_one_roster_reserved_through_both_enrollments_and_session_dispatch(self):
        observer = GuestReservations()
        prepared = []

        def prepare(*args, **kwargs):
            prepared.append(observer.other_guests())
            return self.prepare(*args, **kwargs)

        def dispatch(*args, **kwargs):
            self.assertEqual(observer.other_guests(), 3)
            result = _dispatch(*args, **kwargs)
            self.assertEqual(observer.other_guests(), 3)
            self.capacity["estimated_max_guests"] = 2
            return result

        self.dispatch.side_effect = dispatch
        with ExitStack() as peer, patch("chameleon.application_group.prepare_guest", side_effect=prepare):
            GuestReservations().claim(peer, 1)
            with patch.object(GuestReservations, "claim") as claim:
                pin = self.preview()["plan_sha256"]
                claim.assert_not_called()
            self.assertEqual(prepared, [1] * 4)
            self.capacity["estimated_max_guests"] = 2
            with self.assertRaises(ConfigurationError):
                self.start(plan_sha256=pin)
            self.assertEqual(prepared, [1] * 4)
            self.capacity["estimated_max_guests"] = 3
            result = self.start(plan_sha256=pin)
            self.assertEqual(prepared, [1] * 4 + [3] * 4)
            self.assertEqual(observer.other_guests(), 1)
        self.assertFalse(result["ok"])
        self.assertEqual(result["admission_check"], "guest-capacity")
        self.assertEqual(self.dispatch.call_count, 1)
        self.assertEqual(len(list(self.evidence.iterdir())), 2)
        self.assertFalse((self.output / "campaign.json").exists())

    def test_variant_preparation_error_releases_whole_roster(self):
        pin = self.preview()["plan_sha256"]

        def prepare(*args, **kwargs):
            if kwargs["service"].delay_ms:
                self.assertEqual(GuestReservations().other_guests(), 2)
                raise ConfigurationError("bad variant")
            return self.prepare(*args, **kwargs)

        with patch("chameleon.application_group.prepare_guest", side_effect=prepare):
            with self.assertRaisesRegex(ConfigurationError, "bad variant"):
                self.start(plan_sha256=pin)
        self.dispatch.assert_not_called()

    def test_larger_variant_rejected_before_loading_its_first_image(self):
        pin = self.preview()["plan_sha256"]
        candidate = self.groups[1]
        group = json.loads(candidate.read_bytes())
        group["machines"].append(dict(group["machines"][0], id="gamma", profile=str(candidate.parent / "gamma.json")))
        save(candidate, canonical_json(group))
        with patch("chameleon.application_group.prepare_guest", wraps=self.prepare) as prepare:
            with self.assertRaises(ConfigurationError):
                self.start(plan_sha256=pin)
        prepared = [call.kwargs["service"] for call in prepare.call_args_list]
        self.assertEqual([(p.machine, p.delay_ms) for p in prepared], [("alpha", 0), ("beta", 0)])
        self.dispatch.assert_not_called()

    def test_bounds_and_incompatible_plans(self):
        for groups in ((), self.groups[:1], self.groups[:1] * 2, self.groups * 5):
            with self.subTest(groups=groups), self.assertRaises(ConfigurationError):
                self.preview(groups)
        for repeat in (True, 1, 2.0, 9):
            with self.subTest(repeat=repeat), self.assertRaises(ConfigurationError):
                self.preview(repeat=repeat)
        candidate = self.groups[1]
        original = json.loads(candidate.read_bytes())
        for change in (dict(environment="green"), dict(certificate_sha256="b" * 64),
                       dict(machines=original["machines"][:1]),
                       dict(version=2, netem=dict(module=None, module_sha256=None))):
            save(candidate, canonical_json(original | change))
            with self.subTest(change=change), self.assertRaises(ConfigurationError):
                self.preview()
        save(candidate, canonical_json(original))
        for change in (dict(profile_sha256="a" * 64), dict(kernel_sha256="b" * 64),
                       dict(schema_version=2, runtime=dict(loader_sha256="a" * 64, libc_sha256="b" * 64))):
            self.changes = change
            with self.subTest(change=change), self.assertRaises(ConfigurationError):
                self.preview()
        self.dispatch.assert_not_called()

    def enable_packet_shaping(self):
        for path in self.groups:
            group = json.loads(path.read_bytes())
            group.update(version=2, netem=dict(module=None, module_sha256=None))
            save(path, canonical_json(group))

    def test_packet_shaping_may_change_delay_with_the_same_scheduler(self):
        self.enable_packet_shaping()
        baseline, candidate = self.preview(repeat=8)["plan"]["groups"]
        first, second = (group["machines"]["alpha"]["plan"] for group in (baseline, candidate))
        self.assertEqual(first["scheduler"], second["scheduler"])
        self.assertEqual((first["service"]["delay_ms"], second["service"]["delay_ms"]), (0, 25))
        self.dispatch.assert_not_called()

    def test_used_and_overlapping_destinations_never_dispatch(self):
        for changes in (dict(output=self.evidence), dict(output=self.store), dict(evidence=self.runs["beta"])):
            with self.subTest(changes=changes), self.assertRaises(ConfigurationError):
                self.start(**changes)
        for root in (self.output, self.evidence):
            prior = root / "prior"
            save(prior, b"retained")
            with self.assertRaises(ConfigurationError):
                self.start()
            self.assertEqual(prior.read_bytes(), b"retained")
            prior.unlink()
        self.dispatch.assert_not_called()

    def test_reports_bind_each_machine_to_its_own_repeated_sessions(self):
        result = self.start()
        self.assertTrue(result["ok"], result)
        self.assertEqual(len(result["sessions"]), 4)
        self.assertEqual(len(result["comparisons"]), 2)
        self.assertEqual(self.provider.call_count, 8)
        digests = [sha256(canonical_json(group)).hexdigest() for group in self.preview()["plan"]["groups"]]
        order = [call.args[2] for call in self.dispatch.call_args_list]
        self.assertEqual(order, [d for d in digests for _ in range(2)])
        sessions = {}
        for machine, root in self.runs.items():
            for path in root.glob("*/receipt.json"):
                receipt = json.loads(path.read_bytes())
                binding = receipt["service_session"]
                members = sessions.setdefault(binding["session"], {})
                self.assertNotIn(machine, members)
                members[machine] = binding["group_sha256"], receipt["run_id"]
        self.assertEqual(len(sessions), 4)
        for members in sessions.values():
            self.assertEqual(members.keys(), self.runs.keys())
            self.assertEqual(len({digest for digest, run in members.values()}), 1)
        reports = list(self.output.glob("*.html"))
        self.assertEqual(len(reports), 2)

        def cohort(machine, digest):
            return frozenset(s[machine][1] for s in sessions.values() if s[machine][0] == digest)

        remaining = {cohort(machine, digests[0]): machine for machine in self.runs}
        for html in reports:
            path = html.with_suffix(".json")
            report = verify_comparison_report(path, self.evidence)
            baseline = frozenset(item.experiment_id for item in report.baseline)
            candidate = {item.experiment_id for item in report.candidate}
            machine = remaining.pop(baseline)
            self.assertEqual(candidate, cohort(machine, digests[1]))
            self.assertEqual((len(baseline), len(candidate)), (2, 2))
            self.assertEqual(html.read_bytes(), _verified_html(path, self.evidence, None)[1])
            row, = json.loads(path.read_bytes())["application_responses"]
            self.assertIs(row["observed_codes_differ"], machine == "beta")
        self.assertTrue(verify_shared_campaign(self.output, self.evidence, result["campaign_sha256"])["ok"])

    def test_changed_index_reports_and_console_are_refused_offline(self):
        self.enable_packet_shaping()
        digest = self.start()["campaign_sha256"]
        with self.assertRaises(ConfigurationError):
            verify_shared_campaign(self.output, self.evidence, "0" * 64)
        with self.assertRaises(ConfigurationError):
            summarize_shared_campaign(self.output, self.evidence, "0" * 64)
        html = self.output / "comparison-02-beta.html"
        console = next(self.evidence.glob("*/artifact-application-console.raw"))
        for target in (self.output / "campaign.json", self.output / "session-04.json", html,
                       html.with_suffix(".json"), console):
            data = target.read_bytes()
            target.write_bytes(data + b" ")
            with self.subTest(target=target), self.assertRaises(ConfigurationError):
                verify_shared_campaign(self.output, self.evidence, digest)
            with self.subTest(target=target), self.assertRaises(ConfigurationError):
                summarize_shared_campaign(self.output, self.evidence, digest)
            target.write_bytes(data)
        self.key.unlink()
        self.assertTrue(verify_shared_campaign(self.output, self.evidence, digest)["ok"])
        summary = summarize_shared_campaign(self.output, self.evidence, digest)
        self.assertTrue(summary["ok"])
        self.assertEqual(self.provider.call_count, 8)
        self.assertEqual(self.dispatch.call_count, 4)

    def test_cancellation_after_retirement_prevents_the_next_session(self):
        def cancel_after_dispatch(*args, cancel):
            result = _dispatch(*args, cancel=cancel)
            cancel.set()
            return result

        self.dispatch.side_effect = cancel_after_dispatch
        result = self.start()
        self.assertFalse(result["ok"])
        self.assertEqual(self.dispatch.call_count, 1)
        self.assertEqual(len(result["sessions"]), 1)
        self.assertFalse((self.output / "campaign.json").exists())
        for root in self.runs.values():
            receipt, = root.glob("*/receipt.json")
            self.assertEqual(json.loads(receipt.read_bytes())["cleanup"], "retired")

    def test_cancellation_during_report_publication_skips_remaining_comparisons(self):
        cancel = Event()
        receipts = self.output.parent / "receipts"
        receipts.mkdir(mode=0o700)
        pin = receipts / "records.json"

        def compare(*args, **kwargs):
            result = _comparison(*args, **kwargs)
            cancel.set()
            return result

        with patch("chameleon.shared_campaign.cancellation_signals", return_value=nullcontext(cancel)), \
                patch("chameleon.shared_campaign_records._comparison", side_effect=compare) as comparisons:
            result = self.start(records_receipt=pin)
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "cancelled")
        self.assertEqual(comparisons.call_count, 1)
        self.assertEqual(len(result["sessions"]), 4)
        sealed = {"schema_version": 1, "plan_sha256": result["plan_sha256"], "sessions": result["sessions"]}
        self.assertEqual(result["records_sha256"], sha256(canonical_json(sealed)).hexdigest())
        self.assertEqual(json.loads(pin.read_bytes()), {
            "schema_version": 1, "kind": "shared", "plan_sha256": result["plan_sha256"],
            "records_sha256": result["records_sha256"],
        })
        dest = self.output.parent / "rebuilt"
        dest.mkdir(mode=0o700)
        rebuilt = rebuild_campaign(self.output, self.evidence, dest, result["plan_sha256"],
                                   records_sha256=result["records_sha256"])
        self.assertTrue(verify_shared_campaign(dest, self.evidence, rebuilt["campaign_sha256"])["ok"])
        self.assertFalse((self.output / "campaign.json").exists())

    def crash_controller(self, target, hook):
        plan = self.preview()["plan_sha256"]
        receipt = self.output.parent / "receipts" / "records.json"
        receipt.parent.mkdir(mode=0o700)

        def controller():
            with patch(target, lambda *args, **kwargs: hook(receipt, *args, **kwargs)):
                self.start(plan_sha256=plan, records_receipt=receipt)

        # Inherit the scripted guest providers and keep the abrupt exit confined to this child.
        child = get_context("fork").Process(target=controller)
        child.start()
        try:
            child.join(60)
            self.assertEqual(child.exitcode, 37)
        finally:
            if child.is_alive():
                child.kill()
                child.join(5)
            child.close()
        return plan, receipt

    def rebuild_from_receipt(self, plan, receipt):
        saved = json.loads(receipt.read_bytes())
        self.assertEqual(saved["plan_sha256"], plan)

        def originals():
            return {p: (p.stat().st_mtime_ns, sha256(p.read_bytes()).digest())
                    for root in (self.output, self.evidence, receipt.parent, *self.runs.values())
                    for p in root.rglob("*") if p.is_file()}

        before = originals()
        dest = self.output.parent / "rebuilt"
        dest.mkdir(mode=0o700)
        rebuilt = rebuild_campaign(self.output, self.evidence, dest, plan, records_sha256=saved["records_sha256"])
        verified = verify_shared_campaign(dest, self.evidence, rebuilt["campaign_sha256"])
        self.assertTrue(verified["ok"])
        self.assertEqual(len(verified["comparisons"]), 2)
        sealed = {"schema_version": 1, "plan_sha256": plan, "sessions": verified["sessions"]}
        self.assertEqual(saved["records_sha256"], sha256(canonical_json(sealed)).hexdigest())
        self.assertEqual(originals(), before)
        return dest, rebuilt["campaign_sha256"]

    def interrupt_receipt(self, *, renamed):
        def interrupt(receipt, directory_fd, source, destination):
            publishing = destination == receipt.name and os.path.samestat(os.fstat(directory_fd), receipt.parent.stat())
            if publishing and not renamed:
                os._exit(37)
            rename_noreplace(directory_fd, source, destination)
            if publishing:
                os._exit(37)

        plan, receipt = self.crash_controller("chameleon.linux_file_publication.rename_noreplace", interrupt)
        retained, = receipt.parent.iterdir()
        self.assertEqual(json.loads(retained.read_bytes())["plan_sha256"], plan)
        self.assertEqual(len(list(self.output.glob("session-*.json"))), 4)
        self.assertEqual(len(list(self.evidence.glob("*/manifest.json"))), 8)
        self.assertFalse(any(self.output.glob("comparison-*")))
        self.assertFalse((self.output / "campaign.json").exists())

        dest = self.output.parent / "rebuilt"
        dest.mkdir(mode=0o700)
        with self.assertRaisesRegex(ConfigurationError, "exactly one export or campaign digest"):
            rebuild_campaign(self.output, self.evidence, dest, plan)
        self.assertFalse(any(dest.iterdir()))
        return retained, receipt

    def test_exit_before_export_receipt_rename_leaves_only_staging_file(self):
        pending, receipt = self.interrupt_receipt(renamed=False)
        self.assertFalse(receipt.exists())
        self.assertRegex(pending.name, r"^\.receipt-[0-9a-f]{32}\.pending$")

    def test_exit_after_receipt_rename_leaves_unconfirmed_name_before_directory_sync(self):
        retained, receipt = self.interrupt_receipt(renamed=True)
        self.assertEqual(retained, receipt)

    def test_rebuild_from_separate_receipt_after_controller_exits_during_publication(self):
        def after_comparison(receipt, *args, **kwargs):
            self.assertTrue(receipt.is_file())
            _comparison(*args, **kwargs)
            os._exit(37)

        plan, receipt = self.crash_controller("chameleon.shared_campaign_records._comparison", after_comparison)
        self.assertFalse((self.output / "campaign.json").exists())
        self.assertEqual({p.name for p in self.output.glob("comparison-*")},
                         {"comparison-02-alpha.json", "comparison-02-alpha.html"})
        self.rebuild_from_receipt(plan, receipt)

    def test_rebuild_after_index_installation_without_acknowledgement(self):
        def after_write(receipt, path, data):
            _write(path, data)
            if path == self.output / "campaign.json":
                self.assertTrue(receipt.is_file())
                os._exit(37)

        plan, receipt = self.crash_controller("chameleon.shared_campaign._write", after_write)
        installed = (self.output / "campaign.json").read_bytes()
        dest, digest = self.rebuild_from_receipt(plan, receipt)
        self.assertEqual(installed, (dest / "campaign.json").read_bytes())
        self.assertTrue(verify_shared_campaign(self.output, self.evidence, digest)["ok"])

    def test_receipt_facts_are_checked_even_when_artifact_hash_matches(self):
        pin = self.start()["campaign_sha256"]
        path = next(self.evidence.glob("*/artifact-application-receipt.raw"))
        receipt = json.loads(path.read_bytes())
        receipt["stages"]["retired"]["facts"] = None
        raw = canonical_json(receipt)
        save(path, raw)
        manifest_path = path.parent / "manifest.json"
        manifest = json.loads(manifest_path.read_bytes())
        artifact, = [a for a in manifest["artifacts"] if a["artifact_id"] == "application-receipt"]
        artifact.update(sha256=sha256(raw).hexdigest(), size_bytes=len(raw))
        save(manifest_path, canonical_json(manifest) + b"\n")
        with self.assertRaises(ConfigurationError):
            verify_shared_campaign(self.output, self.evidence, pin)

    def test_failed_second_checkpoint_keeps_both_sessions_and_reusable_group_preview(self):
        def fail(path, content):
            if path.name == "session-02.json":
                raise OSError("private error")
            _write(path, content)

        with patch("chameleon.shared_campaign._write", side_effect=fail):
            result = self.start()
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "checkpoint-failed")
        self.assertNotIn("private error", json.dumps(result))
        self.assertEqual(self.dispatch.call_count, 2)
        self.assertEqual(len(result["sessions"]), 2)
        for session in result["sessions"]:
            members = [(self.runs[name] / item["run_id"], item["receipt_sha256"])
                       for name, item in session["machines"].items()]
            report = verify_shared(self.output / "group-01.json", session["plan_sha256"], members)
            self.assertEqual(report["session"], session["session"])
        self.assertFalse((self.output / "campaign.json").exists())

    def test_destinations_stay_leased_and_lost_journal_headroom_prevents_next_dispatch(self):
        def capacity(*_):
            for root in (self.output, self.evidence):
                with ExitStack() as stack, self.assertRaises(BlockingIOError):
                    lock_root(stack, root)
            if self.dispatch.called:
                raise ConfigurationError("Insufficient journal space")

        with patch("chameleon.shared_campaign._check_storage", side_effect=capacity):
            result = self.start()
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "admission-failed")
        self.assertEqual(result["admission_check"], "journal-capacity")
        self.assertEqual(self.dispatch.call_count, 1)
        self.assertEqual(len(list(self.evidence.iterdir())), 2)
        self.assertFalse((self.output / "campaign.json").exists())

    def test_multiple_slow_profiles_use_separate_reports_and_keep_the_same_control(self):
        extra = self.groups[0].parent / "other"
        group = json.loads(self.groups[1].read_bytes())
        group["machines"][0].update(delay_ms=50)
        group["machines"].reverse()
        save(extra, canonical_json(group))
        self.groups += (extra,)
        result = self.start()
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["sessions"]), 6)
        self.assertEqual(len(result["comparisons"]), 4)
        first, second = [verify_comparison_report(self.output / f"comparison-{number:02}-alpha.json",
                                                   self.evidence) for number in (2, 3)]
        self.assertEqual(first.baseline, second.baseline)
        self.assertTrue(set(first.candidate).isdisjoint(second.candidate))
        self.assertTrue(verify_shared_campaign(self.output, self.evidence, result["campaign_sha256"])["ok"])

    def test_mixed_sessions_stop_dispatch_and_retain_individual_journals(self):
        prior = []

        def mix(*args, **kwargs):
            result = _dispatch(*args, **kwargs)
            if prior:
                result["machines"]["beta"] = prior[0]["machines"]["beta"]
            prior.append(result)
            return result

        self.dispatch.side_effect = mix
        result = self.start()
        self.assertFalse(result["ok"])
        self.assertEqual(self.dispatch.call_count, 2)
        self.assertFalse((self.output / "campaign.json").exists())
        for root in self.runs.values():
            receipts = list(root.glob("*/receipt.json"))
            self.assertEqual(len(receipts), 2)
            for path in receipts:
                self.assertTrue(verify_run(path.parent, sha256(path.read_bytes()).hexdigest())["ok"])

    def test_firmware_failure_reports_only_a_safe_machine_hint_outside_the_checkpoint(self):
        private = "/private/secret-firmware/rom.bin"

        def fail(guest, *args):
            if guest.service.machine == "beta":
                raise QemuNativeFirmwareError(f"Cannot read {private}")
            self.provision(guest, *args)

        self.provider.side_effect = fail
        result = self.start()
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "incomplete-session")
        self.assertEqual(self.dispatch.call_count, 1)
        self.assertNotIn("secret-firmware", json.dumps(result))
        self.assertEqual(set(result["provider_hints"]), {"beta"})
        hint = result["provider_hints"]["beta"]
        self.assertIsInstance(hint, str)
        self.assertIn("firmware", hint.lower())
        self.assertIn("0444", hint)
        saved = json.loads((self.output / "session-01.json").read_bytes())
        self.assertEqual(result["sessions"], [saved])
        self.assertEqual(set(saved), {"plan_sha256", "session", "machines"})
        self.assertEqual(set(saved["machines"]), {"alpha", "beta"})
        for member in saved["machines"].values():
            self.assertEqual(set(member), {
                "run_id", "receipt_sha256", "run_ok", "outcome", "cleanup", "service_complete",
            })
        failed = saved["machines"]["beta"]
        self.assertEqual((failed["outcome"], failed["cleanup"]), ("provider-error", "not-started"))
        raw = (self.runs["beta"] / failed["run_id"] / "receipt.json").read_bytes()
        self.assertEqual(sha256(raw).hexdigest(), failed["receipt_sha256"])
        self.assertNotIn(b"secret-firmware", raw)
        self.assertEqual(set(json.loads(raw)), {
            "schema_version", "run_id", "plan_sha256", "console_lease", "ok", "outcome", "cleanup", "result",
            "console_bytes", "console_sha256", "stages", "started_ns", "finished_ns", "service_session", "integrity",
        })
        self.assertEqual(list(self.evidence.iterdir()), [])
        self.assertFalse((self.output / "campaign.json").exists())

    def test_unconfirmed_member_blocks_the_whole_session_before_export(self):
        def unresolved(*args, **kwargs):
            result = _dispatch(*args, **kwargs)
            result["machines"]["beta"] = {"ok": False, "outcome": "unresolved", "cleanup": "unconfirmed"}
            return result

        self.dispatch.side_effect = unresolved
        result = self.start()
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "incomplete-session")
        self.assertEqual(self.dispatch.call_count, 1)
        saved = json.loads((self.output / "session-01.json").read_bytes())
        self.assertEqual(saved, result["sessions"][0])
        self.assertIsNone(saved["machines"]["beta"]["receipt_sha256"])
        self.assertEqual(saved["machines"]["beta"]["cleanup"], "unconfirmed")
        self.assertEqual(len(saved["machines"]["alpha"]["receipt_sha256"]), 64)
        self.assertEqual(list(self.evidence.iterdir()), [])
        self.assertFalse((self.output / "campaign.json").exists())

    def test_cross_session_and_unplanned_records_are_refused(self):
        pin = self.start()["campaign_sha256"]
        first = self.output / "session-01.json"
        second = self.output / "session-02.json"
        raw = second.read_bytes()
        swapped = json.loads(raw)
        swapped["machines"]["alpha"] = json.loads(first.read_bytes())["machines"]["alpha"]
        for replacement in (canonical_json(swapped), first.read_bytes(), (self.output / "session-03.json").read_bytes()):
            save(second, replacement)
            with self.assertRaises(ConfigurationError):
                verify_shared_campaign(self.output, self.evidence, pin)
        save(second, raw)
        for directory in (self.output, self.evidence):
            extra = directory / "unknown"
            extra.touch()
            with self.assertRaises(ConfigurationError):
                verify_shared_campaign(self.output, self.evidence, pin)
            extra.unlink()
        self.assertTrue(verify_shared_campaign(self.output, self.evidence, pin)["ok"])

    def test_nonzero_application_exits_are_distinct_from_session_completeness(self):
        raw = world_console("blackout").replace(b"RESULT exit 0", b"RESULT exit 7")
        with patch("test_shared_campaign.world_console", return_value=raw):
            result = self.start()
        self.assertTrue(result["ok"])
        for session in result["sessions"]:
            self.assertFalse(session["group_ok"])
            for member in session["machines"].values():
                self.assertEqual(member["outcome"], "guest-nonzero")
                self.assertTrue(member["service_complete"])
        self.assertTrue(verify_shared_campaign(self.output, self.evidence, result["campaign_sha256"])["ok"])
