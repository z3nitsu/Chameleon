# SPDX-License-Identifier: GPL-3.0-or-later

from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import unittest

from chameleon.cgroup_workload_evidence import (
    CGROUP_WORKLOAD_ARTIFACT,
    ISOLATION_CGROUP_WORKLOAD_SCOPE,
    MAX_CGROUP_WORKLOAD_BYTES,
    NativeCgroupWorkload,
    encode_cgroup_workload,
    verify_cgroup_workload,
)
from chameleon.config import decode_json_object
from chameleon.evidence_manifest import EvidenceError, canonical_json
from chameleon.native_workload_profile import native_workload_profile
from chameleon.network_environment import validate_network_environment
from chameleon.qemu_batch_journal import BatchGeneration
from chameleon.qemu_udp_probe_config import _configuration
from cgroup_fixtures import memory_sample
from test_qemu_udp_probe_config import _document, _firmware_document


_PHASES = ("before", "admitted", "retired")
_NAMESPACES = {"pid": {"device": 4, "inode": 1}, "time": {"device": 4, "inode": 2}}


def snapshot(
    start: int, end: int, processes: int, *, peak: int, usage: int, pids: frozenset[int] | None = None,
) -> dict[str, object]:
    observation = {
        "schema_version": 1, "scope": "current-cgroup-v2-counters", "scope_sha256": "d" * 64,
        "window_start_ns": start, "window_end_ns": end, "process_count": processes,
        "descendants": 0, "dying_descendants": 0,
        "memory_current_bytes": 14, "lifetime_memory_peak_bytes": peak,
        "cpu_usage_usec": usage, "cpu_user_usec": usage - 2, "cpu_system_usec": 2,
        "raw": {
            "memory.current": "14\n", "memory.peak": f"{peak}\n",
            "cpu.stat": f"usage_usec {usage}\nuser_usec {usage - 2}\nsystem_usec 2\n",
            "cgroup.stat": "nr_descendants 0\nnr_dying_descendants 0\n",
        },
    }
    if pids is not None:
        observation["schema_version"] = 2
        observation["membership"] = {
            "before": "".join(f"{pid}\n" for pid in sorted(pids)),
            "after": "".join(f"{pid}\n" for pid in sorted(pids, reverse=True)),
        }
    return observation


class CgroupWorkloadEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.workload = NativeCgroupWorkload(
            run_id="b" * 32, boot_id="12345678-abcd-4321-9876-567890abcdef", controller_pid=6,
            guests=(BatchGeneration(12, 2, "a" * 64), BatchGeneration(7, 1, "c" * 64)),
            before=snapshot(1, 2, 1, peak=18, usage=5),
            admitted=snapshot(2, 3, 3, peak=28, usage=7),
            retired=snapshot(6, 8, 1, peak=33, usage=14),
        )
        self.raw = encode_cgroup_workload(self.workload)
        controller = frozenset({self.workload.controller_pid})
        members = controller.union(guest.pid for guest in self.workload.guests)
        self.exact_workload = replace(
            self.workload,
            before=snapshot(1, 2, 1, peak=18, usage=5, pids=controller),
            admitted=snapshot(2, 3, 3, peak=28, usage=7, pids=members),
            retired=snapshot(6, 8, 1, peak=33, usage=14, pids=controller),
        )

    def verify(self, raw: bytes, **changes):
        arguments = {
            "run_id": self.workload.run_id, "boot_id": self.workload.boot_id,
            "guests": self.workload.guests, "broker_window": (2, 6), "first_resume_ns": 3,
        }
        return verify_cgroup_workload(raw, **(arguments | changes))

    def profiled_workload(self):
        topology, document = _document()
        document["policy"]["firmware"] = _firmware_document()
        lab = _configuration(document, validate_network_environment(topology))
        profile = native_workload_profile(lab.policy, (lab.sender.guest, lab.receiver.guest))
        return replace(self.exact_workload, launch_profile=profile)

    def measured_workload(self, *, limit=1048576):
        base = self.profiled_workload()
        return replace(
            base,
            before=memory_sample(base.before, limit=limit, events=(2, 3, 7, 2, 1)),
            admitted=memory_sample(base.admitted, limit=limit, events=(3, 5, 11, 3, 1)),
            retired=memory_sample(base.retired, limit=limit, events=(3, 7, 13, 5, 3)),
        )

    def namespace_document(self, workload, identities=_NAMESPACES):
        document = decode_json_object(encode_cgroup_workload(workload))
        document["schema_version"] = 5
        for phase in _PHASES:
            document[phase].update(schema_version=4, observer_namespaces=deepcopy(identities))
        return document

    def reject_namespace_samples(self, workload, document):
        roster = dict.fromkeys(workload.launch_profile["guests"])
        samples = {phase: document[phase] for phase in _PHASES}
        with self.assertRaises(EvidenceError):
            encode_cgroup_workload(replace(workload, **samples))
        with self.assertRaises(EvidenceError):
            self.verify(canonical_json(document) + b"\n", domain_initrds=roster)

    def test_observer_namespaces_extend_the_measured_workload_without_upgrading_legacy_samples(self):
        workload = self.measured_workload()
        roster = dict.fromkeys(workload.launch_profile["guests"])
        legacy = encode_cgroup_workload(workload)
        self.assertEqual(decode_json_object(legacy)["schema_version"], 4)
        summary = self.verify(legacy, domain_initrds=roster)
        self.assertNotIn("observer_namespaces", summary)
        maximum = 2**64 - 1
        boundary = {"pid": {"device": maximum, "inode": 1}, "time": {"device": 1, "inode": maximum}}
        for identities in (_NAMESPACES, boundary):
            with self.subTest(identities=identities):
                document = self.namespace_document(workload, identities)
                raw = canonical_json(document) + b"\n"
                observed = replace(workload, **{phase: document[phase] for phase in _PHASES})
                self.assertEqual(encode_cgroup_workload(observed), raw)
                self.assertEqual(self.verify(raw, domain_initrds=roster), summary | {
                    "observer_namespaces": identities, "artifact_sha256": sha256(raw).hexdigest(),
                })
                with self.assertRaises(EvidenceError):
                    encode_cgroup_workload(replace(observed, launch_profile=None))

    def test_observer_namespaces_must_agree_across_all_three_phases(self):
        workload = self.measured_workload()
        for phase in _PHASES:
            for name in ("pid", "time"):
                for field in ("device", "inode"):
                    with self.subTest(phase=phase, name=name, field=field):
                        document = self.namespace_document(workload)
                        document[phase]["observer_namespaces"][name][field] += 10
                        self.reject_namespace_samples(workload, document)
            with self.subTest(mixed=phase):
                document = self.namespace_document(workload)
                document[phase] = getattr(workload, phase)
                self.reject_namespace_samples(workload, document)

    def test_uniform_invalid_namespace_identities_cannot_pass_as_stable(self):
        workload = self.measured_workload()
        for name in ("pid", "time"):
            for field in ("device", "inode"):
                for value in (0, -1, True, False, 1.0, "1", None, 2**64):
                    with self.subTest(name=name, field=field, value=value):
                        identities = deepcopy(_NAMESPACES)
                        identities[name][field] = value
                        self.reject_namespace_samples(workload, self.namespace_document(workload, identities))
        for identities in (
            None, [], {"pid": _NAMESPACES["pid"]}, _NAMESPACES | {"mnt": {"device": 4, "inode": 3}},
            _NAMESPACES | {"time": _NAMESPACES["pid"]}, _NAMESPACES | {"pid": {"inode": 1}},
            _NAMESPACES | {"time": _NAMESPACES["time"] | {"extra": 1}},
        ):
            with self.subTest(identities=identities):
                self.reject_namespace_samples(workload, self.namespace_document(workload, identities))

    def test_namespace_fields_require_matching_sample_and_envelope_versions(self):
        workload = self.measured_workload()
        roster = dict.fromkeys(workload.launch_profile["guests"])
        legacy = decode_json_object(encode_cgroup_workload(workload))
        current = self.namespace_document(workload)
        for document in (legacy | {"schema_version": 5}, current | {"schema_version": 4}):
            with self.subTest(envelope=document["schema_version"]):
                with self.assertRaises(EvidenceError):
                    self.verify(canonical_json(document) + b"\n", domain_initrds=roster)
        for version in (3, 4):
            with self.subTest(sample=version):
                document = self.namespace_document(workload)
                document["schema_version"] = version + 1
                for phase in _PHASES:
                    if version == 4:
                        document[phase].pop("observer_namespaces")
                    else:
                        document[phase]["schema_version"] = 3
                self.reject_namespace_samples(workload, document)

    def test_local_event_deltas_are_distinct_from_leaf_max_and_legacy_absence(self):
        legacy = self.profiled_workload()
        roster = dict.fromkeys(legacy.launch_profile["guests"])
        old = encode_cgroup_workload(legacy)
        self.assertEqual(decode_json_object(old)["schema_version"], 3)
        self.assertNotIn("memory_control", self.verify(old, domain_initrds=roster))
        for limit in (None, 0, 1048576, 2**64 - 1):
            with self.subTest(limit=limit):
                workload = self.measured_workload(limit=limit)
                for index, phase in enumerate((workload.before, workload.admitted, workload.retired)):
                    extra = f"oom_group_kill {index}\n"
                    events = phase["raw"]["memory.events.local"]
                    phase["raw"]["memory.events.local"] = extra + events if index == 1 else events + extra
                raw = encode_cgroup_workload(workload)
                document = decode_json_object(raw)
                self.assertEqual(document["schema_version"], 4)
                for name in ("before", "admitted", "retired"):
                    self.assertEqual(document[name], getattr(workload, name))
                    self.assertEqual(document[name]["schema_version"], 3)
                report = self.verify(raw, domain_initrds=roster)
                self.assertEqual(report["launch_profile"], legacy.launch_profile)
                self.assertEqual(report["membership_verification"], "exact-pid-set")
                self.assertEqual(report["artifact_sha256"], sha256(raw).hexdigest())
                self.assertEqual(report["memory_control"], {
                    "limit_bytes": limit,
                    "events_delta": {"low": 1, "high": 4, "max": 6, "oom": 3, "oom_kill": 2},
                })

    def test_limit_drift_and_event_rollbacks_fail_before_publication_and_after_resealing(self):
        workload = self.measured_workload()
        roster = dict.fromkeys(workload.launch_profile["guests"])
        raw = encode_cgroup_workload(workload)
        events = workload.admitted["raw"]["memory.events.local"]
        for label, fields in (
            ("within sample", {"memory.max.after": "max\n"}),
            ("between samples", {"memory.max.before": "max\n", "memory.max.after": "max\n"}),
            ("counter fell before admission", {"memory.events.local": events.replace("low 3", "low 1")}),
            ("counter fell after admission", {"memory.events.local": events.replace("high 5", "high 9")}),
            ("additional counter", {"memory.events.local": events + "oom_group_kill 1\n"}),
            ("duplicate counter", {"memory.events.local": events + "oom 2\n"}),
        ):
            with self.subTest(label=label):
                document = decode_json_object(raw)
                document["admitted"]["raw"].update(fields)
                with self.assertRaises(EvidenceError):
                    encode_cgroup_workload(replace(workload, admitted=document["admitted"]))
                with self.assertRaises(EvidenceError):
                    self.verify(canonical_json(document) + b"\n", domain_initrds=roster)

    def test_uniform_invalid_limits_or_events_cannot_pass_as_stable_samples(self):
        workload = self.measured_workload()
        roster = dict.fromkeys(workload.launch_profile["guests"])
        raw = encode_cgroup_workload(workload)
        events = workload.admitted["raw"]["memory.events.local"]
        for limit, counters in (
            *((value, events) for value in ("max", "max\r\n", "MAX\n", "01\n", "0\n1\n", f"{2**64}\n", None, 0)),
            *(("max\n", events.replace(row + "\n", "")) for row in events.splitlines()),
            ("max\n", events.replace("max 11", f"max {2**64}")),
            ("max\n", events.replace("low 3", "low ３")),
        ):
            with self.subTest(limit=limit, counters=counters), self.assertRaises(EvidenceError):
                document = decode_json_object(raw)
                for name in ("before", "admitted", "retired"):
                    document[name]["raw"].update({
                        "memory.max.before": limit, "memory.max.after": limit, "memory.events.local": counters,
                    })
                self.verify(canonical_json(document) + b"\n", domain_initrds=roster)

    def test_additional_local_event_counters_must_also_be_monotonic(self):
        workload = self.measured_workload()
        roster = dict.fromkeys(workload.launch_profile["guests"])
        raw = encode_cgroup_workload(workload)
        document = decode_json_object(raw)
        for name, count in (("before", 1), ("admitted", 0), ("retired", 1)):
            document[name]["raw"]["memory.events.local"] += f"oom_group_kill {count}\n"
        with self.assertRaises(EvidenceError):
            self.verify(canonical_json(document) + b"\n", domain_initrds=roster)

    def test_memory_samples_require_the_profile_exact_roster_and_matching_envelope(self):
        workload = self.measured_workload()
        roster = dict.fromkeys(workload.launch_profile["guests"])
        raw = encode_cgroup_workload(workload)
        with self.assertRaises(EvidenceError):
            encode_cgroup_workload(replace(workload, launch_profile=None))
        with self.assertRaises(EvidenceError):
            encode_cgroup_workload(replace(workload, admitted=self.exact_workload.admitted))
        for label, change in (
            ("missing profile", lambda doc: doc.pop("launch_profile")),
            ("downgraded envelope", lambda doc: doc.update(schema_version=3)),
            ("older sample", lambda doc: doc.update(admitted=self.exact_workload.admitted)),
            ("missing limit", lambda doc: doc["before"]["raw"].pop("memory.max.before")),
            ("extra summary", lambda doc: doc["retired"].update(memory_control={})),
            ("changed membership", lambda doc: doc["admitted"]["membership"].update(after="13\n7\n6\n")),
        ):
            with self.subTest(label=label), self.assertRaises(EvidenceError):
                document = decode_json_object(raw)
                change(document)
                self.verify(canonical_json(document) + b"\n", domain_initrds=roster)

    def test_sorts_generations_and_returns_original_counter_measurements(self):
        document = decode_json_object(self.raw)
        self.assertEqual([row["pid"] for row in document["guests"]], [7, 12])
        self.assertEqual(document["schema_version"], 1)
        for phase in ("before", "admitted", "retired"):
            self.assertNotIn("membership", document[phase])
        self.assertEqual(self.raw, encode_cgroup_workload(replace(self.workload, guests=self.workload.guests[::-1])))
        self.assertEqual(self.verify(self.raw), {
            "scope": "native-udp-batch-cgroup-v2", "scope_sha256": "d" * 64,
            "membership_verification": "count-only",
            "window_start_ns": 1, "window_end_ns": 8, "guest_count": 2,
            "cpu_usage_delta_usec": 9, "memory_peak_before_bytes": 18, "lifetime_memory_peak_bytes": 33,
            "peak_increased_during_observation": True,
            "artifact": CGROUP_WORKLOAD_ARTIFACT, "artifact_sha256": sha256(self.raw).hexdigest(),
        })

    def test_exact_membership_preserves_both_original_read_orders_and_counter_summary(self):
        raw = encode_cgroup_workload(self.exact_workload)
        document = decode_json_object(raw)
        self.assertEqual(document["schema_version"], 2)
        for phase, membership in (
            ("before", {"before": "6\n", "after": "6\n"}),
            ("admitted", {"before": "6\n7\n12\n", "after": "12\n7\n6\n"}),
            ("retired", {"before": "6\n", "after": "6\n"}),
        ):
            with self.subTest(phase=phase):
                self.assertEqual(document[phase]["schema_version"], 2)
                self.assertEqual(document[phase]["membership"], membership)
        self.assertEqual(self.verify(raw), self.verify(self.raw) | {
            "membership_verification": "exact-pid-set", "artifact_sha256": sha256(raw).hexdigest(),
        })

    def test_isolation_scope_requires_exact_membership_and_cannot_be_read_as_a_udp_batch(self):
        raw = encode_cgroup_workload(replace(self.exact_workload, scope=ISOLATION_CGROUP_WORKLOAD_SCOPE))
        report = self.verify(raw, expected_scope=ISOLATION_CGROUP_WORKLOAD_SCOPE)
        self.assertEqual((report["scope"], report["membership_verification"]), (ISOLATION_CGROUP_WORKLOAD_SCOPE, "exact-pid-set"))
        with self.assertRaisesRegex(EvidenceError, "run, boot or scope"):
            self.verify(raw)
        with self.assertRaisesRegex(EvidenceError, "run, boot or scope"):
            self.verify(encode_cgroup_workload(self.exact_workload), expected_scope=ISOLATION_CGROUP_WORKLOAD_SCOPE)
        with self.assertRaisesRegex(EvidenceError, "exact process membership"):
            encode_cgroup_workload(replace(self.workload, scope=ISOLATION_CGROUP_WORKLOAD_SCOPE))
        count_only = decode_json_object(self.raw)
        count_only["scope"] = ISOLATION_CGROUP_WORKLOAD_SCOPE
        with self.assertRaisesRegex(EvidenceError, "exact process membership"):
            self.verify(canonical_json(count_only) + b"\n", expected_scope=ISOLATION_CGROUP_WORKLOAD_SCOPE)

    def test_exact_membership_rejects_controller_or_guest_substitution_and_boundary_drift(self):
        raw = encode_cgroup_workload(self.exact_workload)
        for label, change in (
            ("controller", lambda doc: doc.update(controller_pid=8)),
            ("admitted", lambda doc: doc["admitted"]["membership"].update(before="6\n7\n13\n", after="13\n7\n6\n")),
            ("drift", lambda doc: doc["admitted"]["membership"].update(after="12\n6\n13\n")),
            ("before", lambda doc: doc["before"]["membership"].update(after="7\n")),
            ("retired", lambda doc: doc["retired"]["membership"].update(before="12\n")),
        ):
            with self.subTest(label=label):
                document = decode_json_object(raw)
                change(document)
                with self.assertRaisesRegex(EvidenceError, "expected phase roster"):
                    self.verify(canonical_json(document) + b"\n")

    def test_distinct_guest_processes_cannot_share_one_launch_argument_digest(self):
        first, second = self.exact_workload.guests
        guests = (first, replace(second, argv_sha256=first.argv_sha256))
        with self.assertRaisesRegex(EvidenceError, "argument digest"):
            encode_cgroup_workload(replace(self.exact_workload, guests=guests))

        document = decode_json_object(encode_cgroup_workload(self.exact_workload))
        for row in document["guests"]:
            row["argv_sha256"] = first.argv_sha256
        with self.assertRaisesRegex(EvidenceError, "argument digest"):
            self.verify(canonical_json(document) + b"\n", guests=guests)

    def test_exact_membership_rejects_unframed_duplicate_and_nonascii_pid_reads(self):
        raw = encode_cgroup_workload(self.exact_workload)
        for after in ("12\n7\n6", "12\n7\n6\n6\n", "12\r\n7\r\n6\r\n", "12\n７\n6\n"):
            with self.subTest(after=after), self.assertRaises(EvidenceError):
                document = decode_json_object(raw)
                document["admitted"]["membership"]["after"] = after
                self.verify(canonical_json(document) + b"\n")

    def test_mixed_snapshot_versions_cannot_be_encoded_or_resealed(self):
        raw = encode_cgroup_workload(self.exact_workload)
        for initial, substitute in ((self.workload, self.exact_workload), (self.exact_workload, self.workload)):
            with self.subTest(version=initial.before["schema_version"]):
                with self.assertRaises(EvidenceError):
                    encode_cgroup_workload(replace(initial, retired=substitute.retired))
                document = decode_json_object(self.raw if initial is self.workload else raw)
                document["retired"] = substitute.retired
                with self.assertRaises(EvidenceError):
                    self.verify(canonical_json(document) + b"\n")

    def test_exact_membership_does_not_override_chronology_or_raw_counter_limits(self):
        raw = encode_cgroup_workload(self.exact_workload)
        with self.assertRaisesRegex(EvidenceError, "bracket native broker"):
            self.verify(raw, first_resume_ns=2)
        for phase, fields in (
            ("admitted", {"window_start_ns": 1}),
            ("retired", snapshot(6, 8, 1, peak=25, usage=14, pids=frozenset({6}))),
        ):
            with self.subTest(phase=phase), self.assertRaisesRegex(EvidenceError, "overlap or cumulative counters"):
                document = decode_json_object(raw)
                document[phase].update(fields)
                self.verify(canonical_json(document) + b"\n")

    def test_equal_lifetime_peaks_do_not_imply_zero_memory_usage(self):
        raw = encode_cgroup_workload(replace(
            self.workload,
            admitted=snapshot(2, 3, 3, peak=18, usage=7),
            retired=snapshot(6, 8, 1, peak=18, usage=14),
        ))
        report = self.verify(raw)
        self.assertEqual(report["lifetime_memory_peak_bytes"], 18)
        self.assertIs(report["peak_increased_during_observation"], False)

    def test_refuses_foreign_pins_and_inconsistent_broker_timing(self):
        changes = (
            {"run_id": "e" * 32}, {"boot_id": "abcdef01-abcd-4321-9876-567890abcdef"},
            {"guests": (replace(self.workload.guests[0], start_ticks=3), self.workload.guests[1])},
            {"first_resume_ns": 2}, {"first_resume_ns": 6}, {"broker_window": (1, 6)},
            {"broker_window": (3, 6)}, {"broker_window": (2, 7)}, {"broker_window": (2, True)},
        )
        for arguments in changes:
            with self.subTest(arguments=arguments), self.assertRaises(EvidenceError):
                self.verify(self.raw, **arguments)

    def test_refuses_resealed_counter_scope_and_roster_inconsistency(self):
        for field, value in (("process_count", True), ("cpu_usage_usec", 8), ("scope_sha256", "a" * 64)):
            with self.subTest(field=field), self.assertRaises(EvidenceError):
                document = decode_json_object(self.raw)
                document["admitted"][field] = value
                self.verify(canonical_json(document) + b"\n")
        document = decode_json_object(self.raw)
        document["guests"][0]["start_ticks"] = True
        with self.assertRaises(EvidenceError):
            self.verify(canonical_json(document) + b"\n")
        document = decode_json_object(self.raw)
        document["controller_pid"] = self.workload.guests[1].pid
        with self.assertRaises(EvidenceError):
            self.verify(canonical_json(document) + b"\n")

    def test_refuses_malformed_raw_counters_descendants_and_counter_rollbacks(self):
        for field, value in (
            ("cpu.stat", "usage_usec 7\nuser_usec 5\nsystem_usec 2\nusage_usec 7\n"),
            ("memory.peak", "028\n"),
            ("cgroup.stat", "nr_descendants 0\nnr_dying_descendants 1\n"),
        ):
            with self.subTest(field=field), self.assertRaises(EvidenceError):
                document = decode_json_object(self.raw)
                document["admitted"]["raw"][field] = value
                self.verify(canonical_json(document) + b"\n")
        for peak, usage in ((25, 14), (33, 6)):
            with self.subTest(peak=peak, usage=usage), self.assertRaises(EvidenceError):
                encode_cgroup_workload(replace(self.workload, retired=snapshot(6, 8, 1, peak=peak, usage=usage)))

    def test_refuses_noncanonical_duplicate_and_oversized_artifacts(self):
        duplicate_run = b'{"run_id":"' + self.workload.run_id.encode("ascii") + b'",' + self.raw[1:]
        for raw in (self.raw[:-1], b" " + self.raw, duplicate_run, b" " * (MAX_CGROUP_WORKLOAD_BYTES + 1)):
            with self.subTest(extent=len(raw)), self.assertRaises(EvidenceError):
                self.verify(raw)


if __name__ == "__main__":
    unittest.main()
