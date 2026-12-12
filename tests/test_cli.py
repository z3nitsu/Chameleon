# SPDX-License-Identifier: GPL-3.0-or-later

import contextlib
import io
import json
import sys
import tempfile
import unittest
from dataclasses import asdict
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, call, patch, sentinel

from chameleon.__main__ import main
from chameleon.evidence import EvidenceBundle, EvidenceWriter
from chameleon.evidence_manifest import EvidenceError
from chameleon.events import EventType, RawReference
from chameleon.network_smoke_evidence import ingest_network_smoke_capture
from test_network_smoke_evidence import metadata, result, transcript

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


@contextlib.contextmanager
def fixture_profile_report_stub(**options):
    report = Mock(**options)
    module = SimpleNamespace(report_fixture_profiles=report)
    with patch.dict(sys.modules, {"chameleon.fixture_profile_report": module}):
        yield report


class CommandLineTests(unittest.TestCase):
    def test_world_command_reports_canonical_hash(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            result = main(["world", "validate", str(EXAMPLES / "blackout.v1.json")])
        self.assertEqual(result, 0)
        report = json.loads(stdout.getvalue())
        self.assertTrue(report["ok"])
        self.assertEqual(report["world"]["name"], "blackout")
        self.assertRegex(report["world_sha256"], r"^[0-9a-f]{64}$")

    def test_network_command_revalidates_the_shareable_enterprise_plan(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            result = main(["network", "validate", str(EXAMPLES / "enterprise-network.v1.json")])
        self.assertEqual(result, 0)
        report = json.loads(stdout.getvalue())
        self.assertTrue(report["ok"])
        self.assertEqual(len(report["environment"]["machines"]), 4)
        self.assertEqual(len(report["environment"]["networks"]), 2)
        self.assertRegex(report["environment_sha256"], r"^[0-9a-f]{64}$")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "environment.json"
            path.write_text(json.dumps(report["environment"], indent=2), encoding="utf-8")
            rerun = io.StringIO()
            with contextlib.redirect_stdout(rerun):
                self.assertEqual(main(["network", "validate", str(path)]), 0)
            self.assertEqual(json.loads(rerun.getvalue()), report)

    def test_network_adapter_check_accepts_shaping_only_on_the_ethernet_data_path(self) -> None:
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main(["network", "check-adapter", str(EXAMPLES / "enterprise-network.v1.json"),
                         "--adapter", "qemu-ethernet"])
        self.assertEqual((code, stderr.getvalue()), (0, ""))
        report = json.loads(stdout.getvalue())
        self.assertIs(report["ok"], True)
        self.assertEqual(report["scope"], "declared-network-capabilities")
        self.assertEqual(report["adapter"], "qemu-ethernet")
        self.assertRegex(report["environment_sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(report["missing"], [])
        dns_only = io.StringIO()
        with contextlib.redirect_stdout(dns_only):
            self.assertEqual(main(["network", "check-adapter", str(EXAMPLES / "enterprise-network.v1.json"),
                                   "--adapter", "qemu-dns"]), 1)
        dns_missing = json.loads(dns_only.getvalue())["missing"]
        shaping = {(item["machine_id"], item["capability"]) for item in dns_missing
                   if item["capability"] in ("latency", "seeded-loss")}
        self.assertEqual(shaping, {("application-server", "latency"), ("application-server", "seeded-loss")})
        self.assertIn("dns-tcp", {item["capability"] for item in dns_missing})
        self.assertIn("http-tcp", {item["capability"] for item in dns_missing})
        self.assertEqual([(item["peer_id"], item["destination_port"]) for item in dns_missing if item["capability"] == "peer-tcp"],
                         [("application-server", 8443)])

    def test_socket_diagnostic_readiness_checks_the_pinned_namespace(self) -> None:
        stdout, stderr = io.StringIO(), io.StringIO()
        with (
            patch("chameleon.host_link_identity.pin_network_namespace", return_value=contextlib.nullcontext(sentinel.pin)),
            patch("chameleon.unix_diag_capability.hold_unix_diag_capability",
                  return_value=contextlib.nullcontext(SimpleNamespace(source="built-in"))) as hold,
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
        ):
            code = main(["network", "check-unix-diag"])
        self.assertEqual((code, stderr.getvalue()), (0, ""))
        hold.assert_called_once_with(sentinel.pin)
        self.assertEqual(json.loads(stdout.getvalue()),
                         {"ok": True, "scope": "read-only-linux-prerequisites", "handler": "built-in"})

    def test_kvm_check_reports_the_system_api_on_stdout(self) -> None:
        report = {"scope": "kvm-system-api", "ok": True, "api_version": 12, "vm_creation_verified": False}
        stdout, stderr = io.StringIO(), io.StringIO()
        with (
            patch("chameleon.qemu_kvm.check_kvm_api", return_value=(0, report)) as check,
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
        ):
            code = main(["network", "check-kvm"])
        check.assert_called_once_with()
        self.assertEqual((code, stderr.getvalue()), (0, ""))
        self.assertEqual(json.loads(stdout.getvalue()), report)

    def test_kvm_check_reports_a_refusal_on_stderr(self) -> None:
        report = {"scope": "kvm-system-api", "ok": False, "error": "KVM system API verification was refused.",
                  "vm_creation_verified": False}
        stdout, stderr = io.StringIO(), io.StringIO()
        with (
            patch("chameleon.qemu_kvm.check_kvm_api", return_value=(1, report)) as check,
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
        ):
            code = main(["network", "check-kvm"])
        check.assert_called_once_with()
        self.assertEqual((code, stdout.getvalue()), (1, ""))
        self.assertEqual(json.loads(stderr.getvalue()), report)

    def test_kvm_check_refuses_extra_arguments_before_calling_the_probe(self) -> None:
        stdout, stderr = io.StringIO(), io.StringIO()
        with (
            patch("chameleon.qemu_kvm.check_kvm_api") as check,
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
            self.assertRaises(SystemExit) as caught,
        ):
            main(["network", "check-kvm", "--operator-authorized"])
        check.assert_not_called()
        self.assertEqual((caught.exception.code, stdout.getvalue()), (2, ""))
        self.assertIn("unrecognized arguments: --operator-authorized", stderr.getvalue())

    def test_world_compile_reports_broken_profile_without_deployment(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            result = main(["world", "compile", str(EXAMPLES / "broken-internet.v1.json")])
        self.assertEqual(result, 0)
        report = json.loads(stdout.getvalue())
        self.assertEqual(report["scope"], "configuration-only")
        self.assertEqual(report["services"]["dns"]["response"], "nxdomain")
        self.assertEqual(report["services"]["http"]["status_code"], 503)
        self.assertIn("return 503", report["files"]["nginx.conf"])

    def test_export_can_be_validated_as_a_standalone_world(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(main(["world", "export", str(EXAMPLES / "slow-internet.v1.json")]), 0)
            path = Path(root) / "shared.json"
            path.write_text(output.getvalue(), encoding="utf-8")
            report = io.StringIO()
            with contextlib.redirect_stdout(report):
                self.assertEqual(main(["world", "validate", str(path)]), 0)
            self.assertEqual(json.loads(report.getvalue())["world"], json.loads(output.getvalue()))

    def test_static_preflight_output_never_implies_live_containment(self) -> None:
        stdout = io.StringIO()
        with (
            contextlib.redirect_stdout(stdout),
            patch("chameleon.virtualization.StaticPreflight") as preflight,
        ):
            preflight.return_value.check.return_value.to_dict.return_value = {
                "scope": "static-blackout",
                "live_containment_verified": False,
            }
            result = main(["preflight", str(EXAMPLES / "lab-binding.example.json")])
        self.assertEqual(result, 0)
        report = json.loads(stdout.getvalue())
        self.assertEqual(report["scope"], "static-blackout")
        self.assertFalse(report["live_containment_verified"])
        binding = preflight.return_value.check.call_args.args[0]
        self.assertEqual(str(binding.domain_uuid), "12345678-1234-4234-8234-123456789abc")
        self.assertEqual(report["lab_binding_sha256"], binding.sha256)

    def test_paused_preflight_is_read_only_and_separate_from_offline_preflight(self) -> None:
        stdout = io.StringIO()
        with (
            contextlib.redirect_stdout(stdout),
            patch("chameleon.virtualization.PausedPreflight") as paused,
            patch("chameleon.virtualization.StaticPreflight") as offline,
        ):
            paused.return_value.check.return_value.to_dict.return_value = {
                "scope": "paused-blackout-domain", "live_containment_verified": False
            }
            result = main(["preflight", str(EXAMPLES / "lab-binding.example.json"), "--paused"])
        self.assertEqual(result, 0)
        offline.assert_not_called()
        paused.return_value.check.assert_called_once()
        self.assertEqual(json.loads(stdout.getvalue())["scope"], "paused-blackout-domain")
        self.assertFalse(json.loads(stdout.getvalue())["live_containment_verified"])

    def test_preflight_requires_the_bound_snapshot_to_remain_current(self) -> None:
        from test_libvirt_control import (
            ACTIVE, BINDING, CURRENT, EXPECTED_CURRENT, INACTIVE, INFO, POLICY, REASON, SNAPSHOT, STORAGE,
        )
        from test_virtualization import ACTIVE_XML, DOMAIN_INFO, DOMAIN_XML, PAUSED_INFO, PAUSED_REASON, SNAPSHOT_XML

        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        binding, policy = folder / "binding.json", folder / "storage.json"
        binding.write_text(json.dumps(asdict(BINDING)), encoding="utf-8")
        policy.write_text(json.dumps(asdict(POLICY)), encoding="utf-8")

        def query(argv, limit):
            observed.append(argv)
            if argv == CURRENT:
                return b"different" if observed.count(CURRENT) == wrong_marker else EXPECTED_CURRENT + b"\n"
            self.assertIn(argv, replies)
            self.assertLessEqual(len(replies[argv]), limit)
            return replies[argv]

        def inspect(enrolled, storage):
            self.assertEqual((enrolled, storage), (BINDING, POLICY))
            observed.append(sentinel.disk)
            return STORAGE

        for options in ([], ["--paused"], ["--storage-policy", str(policy)]):
            replies = {INFO: DOMAIN_INFO, INACTIVE: DOMAIN_XML, SNAPSHOT: SNAPSHOT_XML}
            expected = [CURRENT, INACTIVE, SNAPSHOT, CURRENT]
            if "--paused" in options:
                replies.update({INFO: PAUSED_INFO, REASON: PAUSED_REASON, ACTIVE: ACTIVE_XML})
                expected = [CURRENT, INACTIVE, SNAPSHOT, ACTIVE, CURRENT]
            if "--storage-policy" in options:
                expected = [*expected, sentinel.disk, *expected]
            for wrong_marker in (None, *range(1, expected.count(CURRENT) + 1)):
                with self.subTest(mode=options[:1], wrong_marker=wrong_marker):
                    observed = []
                    stdout, stderr = io.StringIO(), io.StringIO()
                    with (
                        contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr),
                        patch("chameleon.virtualization._run_virsh", query),
                        patch("chameleon.storage.inspect_storage", inspect),
                    ):
                        code = main(["preflight", str(binding), *options])
                    if wrong_marker is not None:
                        self.assertEqual((code, stdout.getvalue()), (1, ""))
                        error = json.loads(stderr.getvalue())
                        self.assertIs(error["ok"], False)
                        self.assertIn("current", error["error"])
                        self.assertEqual(observed.count(CURRENT), wrong_marker)
                        self.assertEqual(sentinel.disk in observed, wrong_marker > 2)
                        continue
                    self.assertEqual((code, stderr.getvalue()), (0, ""))
                    report = json.loads(stdout.getvalue())
                    self.assertIs(report["ok"], True)
                    self.assertIs(report["live_containment_verified"], False)
                    self.assertEqual(report["lab_binding_sha256"], BINDING.sha256)
                    self.assertEqual(report.get("storage"), STORAGE.to_dict() if sentinel.disk in expected else None)
                    self.assertEqual([op for op in observed if op not in (INFO, REASON)], expected)

    def test_unsafe_input_exits_nonzero_and_does_not_call_hypervisor(self) -> None:
        stderr = io.StringIO()
        stdout = io.StringIO()
        with (
            tempfile.TemporaryDirectory() as folder,
            contextlib.redirect_stderr(stderr),
            contextlib.redirect_stdout(stdout),
            patch("chameleon.virtualization.StaticPreflight") as preflight,
        ):
            path = Path(folder) / "invalid.json"
            binding = json.loads((EXAMPLES / "lab-binding.example.json").read_text(encoding="utf-8"))
            binding["domain_uuid"] = "--help"
            path.write_text(json.dumps(binding), encoding="utf-8")
            self.assertNotEqual(main(["preflight", str(path)]), 0)
        preflight.assert_not_called()
        self.assertEqual(stdout.getvalue(), "")
        self.assertFalse(json.loads(stderr.getvalue())["ok"])

    def test_compare_fixture_profiles_uses_the_requested_cohorts_and_candidate_root(self) -> None:
        baseline, candidate = "1" * 32, "2" * 32
        root = Path("baseline-evidence")
        report = {"scope": "fixture-profiles", "observations": [{"baseline": baseline, "candidate": candidate}]}
        for alternate in (None, Path("candidate-evidence")):
            with self.subTest(candidate_root=alternate):
                output = io.StringIO()
                argv = ["compare", str(root), "--fixture-profiles", "--baseline", baseline, "--candidate", candidate]
                if alternate is not None:
                    argv.extend(["--candidate-root", str(alternate)])
                with (
                    contextlib.redirect_stdout(output),
                    patch("chameleon.evidence.EvidenceBundle.open", side_effect=[sentinel.baseline, sentinel.candidate]) as opened,
                    fixture_profile_report_stub(return_value=report) as profiles,
                    patch("chameleon.comparison.compare_bundles") as strict,
                ):
                    self.assertEqual(main(argv), 0)
                self.assertEqual(opened.call_args_list, [call(root, baseline), call(alternate or root, candidate)])
                profiles.assert_called_once_with([sentinel.baseline], [sentinel.candidate])
                strict.assert_not_called()
                self.assertEqual(json.loads(output.getvalue()), {"ok": True, **report})

    def test_compare_without_fixture_profiles_keeps_strict_comparison(self) -> None:
        output = io.StringIO()
        with (
            contextlib.redirect_stdout(output),
            patch("chameleon.evidence.EvidenceBundle.open", side_effect=[sentinel.baseline, sentinel.candidate]),
            fixture_profile_report_stub() as profiles,
            patch("chameleon.comparison.compare_bundles") as strict,
        ):
            strict.return_value.to_dict.return_value = {"findings": []}
            self.assertEqual(main(["compare", "evidence", "--baseline", "1" * 32, "--candidate", "2" * 32]), 0)
        strict.assert_called_once_with([sentinel.baseline], [sentinel.candidate])
        profiles.assert_not_called()
        self.assertEqual(json.loads(output.getvalue()), {"ok": True, "findings": []})

    def test_compare_fixture_profiles_uses_the_error_envelope_for_an_invalid_bundle(self) -> None:
        output, errors = io.StringIO(), io.StringIO()
        with (
            contextlib.redirect_stdout(output),
            contextlib.redirect_stderr(errors),
            patch("chameleon.evidence.EvidenceBundle.open", side_effect=EvidenceError("Could not open sealed evidence")),
            fixture_profile_report_stub() as profiles,
        ):
            self.assertEqual(main([
                "compare", "evidence", "--fixture-profiles", "--baseline", "1" * 32, "--candidate", "2" * 32,
            ]), 1)
        profiles.assert_not_called()
        self.assertEqual(output.getvalue(), "")
        self.assertEqual(json.loads(errors.getvalue()), {"ok": False, "error": "Could not open sealed evidence"})

    def test_compare_fixture_profiles_reads_sealed_bundles_across_deployments(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            sources = {}
            for side, run_id, world, pin, exit_code in (
                ("baseline", "1" * 32, "blackout", "a" * 64, 1),
                ("candidate", "2" * 32, "broken-internet", "b" * 64, 0),
            ):
                root = base / side
                root.mkdir()
                run = metadata(run_id, world)
                run["lab"]["binding_sha256"] = pin
                capture, trace, stdout = transcript(exit_code)
                writer = EvidenceWriter(root, run)
                observed = ingest_network_smoke_capture(writer, result(capture))
                writer.seal(
                    ended_at="2026-12-08T00:00:02Z", outcome="completed", exit_code=observed.exit_code, cleanup="verified",
                    coverage=[item.to_dict() for item in observed.coverage], limitations=list(observed.limitations),
                )
                sources[side] = (root, run_id, trace, stdout)

            before, after = sources["baseline"], sources["candidate"]
            argv = ["compare", str(before[0]), "--baseline", before[1], "--candidate", after[1], "--candidate-root", str(after[0])]
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(main([*argv, "--fixture-profiles"]), 0)

            report = json.loads(output.getvalue())
            self.assertTrue(report["ok"])
            self.assertEqual(report["scope"], "descriptive-fixture-profiles")
            self.assertNotIn("findings", report)
            for side, (root, run_id, trace, stdout) in sources.items():
                run = report[side]["runs"][0]
                self.assertEqual(run["experiment_id"], run_id)
                receipts = run["fixture_receipts"]
                expected_outcome = "unavailable" if side == "baseline" else "observed"
                self.assertEqual((receipts["dns"]["outcome"], receipts["http"]["outcome"]), (expected_outcome,) * 2)
                bundle = EvidenceBundle.open(root, run_id)
                for probe, raw in zip(("dns", "http"), stdout.splitlines(keepends=True)[:2], strict=True):
                    self.assertEqual(bundle.inspect(RawReference.from_mapping(receipts[probe]["raw_ref"])), raw)
                trace_exit = run["trace"]["references"][-1]
                self.assertEqual(bundle.inspect(RawReference.from_mapping(trace_exit["raw_ref"])), trace.splitlines(keepends=True)[-1])
                self.assertEqual(trace_exit["event_type"], EventType.PROCESS_EXIT.value)
                self.assertEqual(run["trace"]["recorded_exit_reference"]["raw_ref"], trace_exit["raw_ref"])
                self.assertEqual(run["recorded_exit_code"], 1 if side == "baseline" else 0)
            candidate = report["candidate"]["runs"][0]["fixture_receipts"]
            self.assertEqual((candidate["dns"]["rcode"], candidate["http"]["status_code"]), (3, 503))

            output, errors = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                self.assertEqual(main(argv), 1)
            self.assertEqual(output.getvalue(), "")
            failure = json.loads(errors.getvalue())
            self.assertFalse(failure["ok"])
            self.assertIn("incompatible lab", failure["error"])

    def test_research_service_publishes_endpoint_and_closes_on_interrupt(self) -> None:
        output = io.StringIO()
        with (
            tempfile.TemporaryDirectory() as root,
            contextlib.redirect_stdout(output),
            patch("chameleon.research_http.create_research_server") as factory,
        ):
            server = factory.return_value
            server.origin = "http://127.0.0.1:43210"
            server.bearer_token = "test-capability"
            server.serve_forever.side_effect = KeyboardInterrupt()
            self.assertEqual(main(["research", "serve", root]), 0)
        self.assertEqual(factory.call_args.kwargs["port"], 0)
        server.serve_forever.assert_called_once_with()
        server.__exit__.assert_called_once()
        self.assertEqual(json.loads(output.getvalue()), {"origin": server.origin, "bearer_token": server.bearer_token})

    def test_research_service_reports_bind_failure_without_printing_credentials(self) -> None:
        output, errors = io.StringIO(), io.StringIO()
        with (
            tempfile.TemporaryDirectory() as root,
            contextlib.redirect_stdout(output),
            contextlib.redirect_stderr(errors),
            patch("chameleon.research_http.create_research_server", side_effect=OSError("internal detail")),
        ):
            self.assertEqual(main(["research", "serve", root, "--port", "8090"]), 1)
        self.assertEqual(output.getvalue(), "")
        self.assertEqual(json.loads(errors.getvalue()), {"ok": False, "error": "Could not bind the research API to IPv4 loopback"})
