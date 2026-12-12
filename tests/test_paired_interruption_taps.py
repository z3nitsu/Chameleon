# SPDX-License-Identifier: GPL-3.0-or-later
"""Check supplemental TAP diagnostics against offline interruption captures."""

from copy import deepcopy
from dataclasses import replace
import json
import unittest

from chameleon.config import ConfigurationError
from chameleon.events import MAX_COUNTER
from chameleon.paired_interruption_taps import tap_report, verify_tap_report
from chameleon.paired_tap_features import TAP_FEATURE_NAMES, LiveTapSample, PairedTapFeatures, TapFeatures
import test_paired_interruption_prefix as packets


class PairedInterruptionTapTests(unittest.TestCase):
    def setUp(self):
        fixture = packets.PairedInterruptionPrefixTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.fixture = fixture
        self.lab, self.prefix = fixture.lab, fixture.sample
        topology = self.lab.analysis.topology
        names = TAP_FEATURE_NAMES
        device = TapFeatures(topology.analysis_ifindex, names[:2], (), names[::2], names[-2:])
        self.idle = PairedTapFeatures(topology.namespace, device, replace(device, ifindex=topology.simulator_ifindex))
        live = replace(self.idle, analysis=replace(device, active=()))
        self.sample = LiveTapSample(self.prefix.run_id, 110, 113, 0, live)
        self.report = tap_report(self.lab, self.prefix, self.idle, [self.sample], self.idle)

    def refuse(self, report):
        with self.assertRaises(ConfigurationError):
            verify_tap_report(report, self.lab, self.prefix)

    def test_preserves_only_observed_feature_masks_and_sample_windows(self):
        first = self.sample
        partial = replace(first, before_ns=113, after_ns=120, drained_records=1)
        both = replace(first, before_ns=130, after_ns=135, drained_records=2)
        for samples in ([first], [partial], [both], [first, partial], [first, both]):
            with self.subTest(counts=[s.drained_records for s in samples]):
                original = tap_report(self.lab, self.prefix, self.idle, samples, self.idle)
                decoded = json.loads(json.dumps(original, sort_keys=True))
                report = verify_tap_report(decoded, self.lab, self.prefix)
                self.assertEqual(report, original)
                self.assertEqual(report["selected_names"], list(TAP_FEATURE_NAMES))
                self.assertEqual(report["idle_before"]["analysis"]["active"], list(TAP_FEATURE_NAMES[:2]))
                self.assertEqual(len(report["live"]), len(samples))
                for row, sample in zip(report["live"], samples, strict=True):
                    self.assertEqual((row["before_ns"], row["after_ns"], row["drained_records"]),
                                     (sample.before_ns, sample.after_ns, sample.drained_records))
                    self.assertEqual(row["analysis"]["active"], [])
                    self.assertEqual(row["simulator"]["never_changed"], list(TAP_FEATURE_NAMES[-2:]))
                decoded["live"][0]["analysis"]["active"].append(TAP_FEATURE_NAMES[0])
                self.assertEqual(report, original)

    def test_closed_fields_clock_and_selected_features(self):
        for path in ((), ("idle_before",), ("live", 0), ("idle_after", "analysis"), ("live", 0, "simulator")):
            for extra in (False, True):
                with self.subTest(path=path, extra=extra):
                    report = deepcopy(self.report)
                    value = report
                    for key in path:
                        value = value[key]
                    if extra:
                        value["other"] = None
                    else:
                        value.popitem()
                    self.refuse(report)
        for changes in ({"clock": "realtime"}, {"scope": "guest"}, {"idle_after": None},
                        {"selected_names": list(reversed(TAP_FEATURE_NAMES))}, {"selected_names": TAP_FEATURE_NAMES}):
            self.refuse(self.report | changes)

    def test_device_roles_and_masks_require_exact_indices_and_ordered_distinct_names(self):
        names = TAP_FEATURE_NAMES
        for role, peer in (("analysis", "simulator"), ("simulator", "analysis")):
            report = deepcopy(self.report)
            row = report["live"][0]
            device = row[role]
            for index in (row[peer]["ifindex"], float(device["ifindex"]), True):
                row[role] = device | {"ifindex": index}
                self.refuse(report)
            for key in ("active", "available", "requested", "never_changed"):
                for invalid in (None, names, "rx-gro", [[]], [False], ["other"], [names[0]] * 2, [names[1], names[0]]):
                    with self.subTest(role=role, field=key, invalid=invalid):
                        row[role] = device | {key: invalid}
                        self.refuse(report)

    def test_sample_count_and_drain_order_are_bounded_by_original_capture(self):
        row = self.report["live"][0]
        later = row | {"before_ns": 113, "after_ns": 115, "drained_records": 1}
        latest = self.prefix.before.before_ns + self.lab.run_spec.timeout_seconds * 1_000_000_000
        for invalid in (None, [], (row,), [None], [row, later, later], [row, later | {"drained_records": 0}],
                        [row | {"drained_records": 1}, later], [row, later | {"before_ns": 112}]):
            self.refuse(self.report | {"live": invalid})
        for changes in (
            {"before_ns": 109}, {"before_ns": 110.0}, {"after_ns": 110}, {"after_ns": 113.0}, {"after_ns": 121},
            {"drained_records": 2, "before_ns": 129, "after_ns": 131},
            {"drained_records": 2, "before_ns": 130, "after_ns": latest + 1},
            {"drained_records": 2, "before_ns": 130, "after_ns": MAX_COUNTER + 1},
            *({"drained_records": value} for value in (-1, 3, 1.0, True, None)),
        ):
            self.refuse(self.report | {"live": [row | changes]})

    def test_requires_enrolled_capture_and_original_live_identities(self):
        fixture = self.fixture
        foreign = replace(self.idle.namespace, inode=self.idle.namespace.inode + 1)
        changed = replace(fixture.before, namespace=foreign)
        for prefix in (None, fixture.prefix(fixture.request), replace(self.prefix, include_tcp=True),
                       fixture.prefix(fixture.request, fixture.reply, before=changed)):
            with self.assertRaises(ConfigurationError):
                verify_tap_report(self.report, self.lab, prefix)
        for sample in (replace(self.sample, run_id="f" * 32),
                       replace(self.sample, features=replace(self.idle, namespace=foreign))):
            with self.assertRaises(ConfigurationError):
                tap_report(self.lab, self.prefix, self.idle, [sample], self.idle)
        for mask in ([], ("other",), TAP_FEATURE_NAMES[::-1]):
            idle = replace(self.idle, analysis=replace(self.idle.analysis, active=mask))
            with self.assertRaises(ConfigurationError):
                tap_report(self.lab, self.prefix, idle, [self.sample], self.idle)
