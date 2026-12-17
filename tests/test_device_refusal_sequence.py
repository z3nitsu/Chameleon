# SPDX-License-Identifier: GPL-3.0-or-later
"""Replay five private device receipts collected with a scripted powered-off provider."""

from base64 import b64encode
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import asdict, replace
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.__main__ import main
from chameleon.device_refusal_evidence import DeviceProviderIdentity, _decode, encode_device_control, verify_device_refusals
from chameleon.evidence_manifest import EvidenceError, canonical_json
import test_device_refusal_controls as controls


_SCOPE = ("10000000-0000-4000-8000-000000000001", "12:34", {"mnt": (4, 100), "time": (4, 200)})
_REVIEWED = (411, 567, "a" * 64, sha256(b"/usr/sbin/libvirtd\0--config\0/etc/libvirt/libvirtd.conf\0").hexdigest())
_PROVIDER = DeviceProviderIdentity(
    *_REVIEWED, listener_inode=1977, root_device=9, root_inode=8, root_mount_id=5,
    pid_namespace_device=4, pid_namespace_inode=300,
)
_CONTROLS = (
    ("clean", b""), ("disabled-nic", controls._NIC), ("clean", b""),
    ("read-only-share", controls._SHARE), ("clean", b""),
)


def _cli(receipts, *extra):
    args = ["evidence", "verify-device-refusals", *extra]
    for path, digest in receipts:
        args.extend(("--receipt", str(path), digest))
    with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
        code = main(args)
    return code, out.getvalue(), err.getvalue()


def _replace_identity(row, old, new):
    """Keep the individual query labels consistent when reusing an identity."""
    if row["observation_id"] == old:
        row["observation_id"] = new
    for query in row["queries"]:
        if query[0] == old:
            query[0] = new
    for rejection in row["rejected"]:
        if rejection["run_id"] == old:
            rejection["run_id"] = new


class DeviceRefusalSequenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture = controls.DeviceRefusalControlTests()
        cls.originals = []
        cls.with_provider = []
        try:
            with patch("chameleon.device_refusal_capture.encode_device_control", wraps=encode_device_control) as encode:
                for case, device in _CONTROLS:
                    raw, _, _ = fixture.verify(case, controls._domain(device), receipt_scope=_SCOPE)
                    cls.originals.append(raw)
                    args, kwargs = encode.call_args
                    cls.with_provider.append(encode_device_control(*args, **(kwargs | {"provider": _PROVIDER})))
        finally:
            fixture.doCleanups()

    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.receipts = tuple(self._write(i, raw) for i, raw in enumerate(self.originals))
        for target in (
            "subprocess.Popen", "chameleon.libvirt_control._run_virsh",
            "chameleon.libvirt_control.inspect_storage", "chameleon.storage._open_disk",
        ):
            self.enterContext(patch(target, side_effect=AssertionError("Offline review touched a live provider or disk")))

    def _write(self, index, raw):
        path = self.root / f"control-{index}.json"
        path.write_bytes(raw)
        path.chmod(0o600)
        return path, sha256(raw).hexdigest()

    def _provider_receipts(self):
        return tuple(self._write(f"provider-{i}", raw) for i, raw in enumerate(self.with_provider))

    def _private(self, text):
        for value in (str(self.root), self.root.name, controls._PATH, controls.BINDING.disk_path, "/run/libvirt/"):
            self.assertNotIn(value, text)

    def _refuse(self, receipts):
        with self.assertRaises(EvidenceError) as caught:
            verify_device_refusals(receipts)
        self._private(str(caught.exception))

    def _refuse_resealed(self, index, row):
        raw = canonical_json(row) + b"\n"
        self.assertNotEqual(raw, self.originals[index])
        changed = self._write("changed", raw)
        self._refuse((*self.receipts[:index], changed, *self.receipts[index + 1:]))

    def test_offline_report_binds_each_observation_and_keeps_private_inputs_out_of_cli_output(self):
        report = verify_device_refusals(self.receipts)
        self.assertEqual((report["schema_version"], report["scope"]), (1, "powered-off-device-refusals"))
        self.assertIs(report["live_containment_verified"], False)
        self.assertEqual(report["refusal_count"], 4)
        self.assertIs(report["reviewed_domains_verified"], False)
        self.assertNotIn("provider", report)
        self.assertNotIn("reviewed_provider_verified", report)
        for item, (case, _), raw in zip(report["observations"], _CONTROLS, self.originals, strict=True):
            receipt = json.loads(raw)
            self.assertEqual(item["case"], case)
            self.assertEqual(item["observation_id"], receipt["observation_id"])
            self.assertEqual(item["rejected_run_ids"], [refusal["run_id"] for refusal in receipt["rejected"]])
            self.assertEqual(item["receipt_sha256"], sha256(raw).hexdigest())
        code, out, err = _cli(self.receipts)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(json.loads(out), {"ok": True, **report})
        self._private(out)
        self.assertNotIn(b64encode(controls.ANALYSIS_BLANK).decode("ascii"), out)
        self.assertEqual([path.read_bytes() for path, _ in self.receipts], self.originals)

    def test_provider_receipts_keep_independent_review_separate_from_recorded_identity(self):
        for original, current in zip(self.originals, self.with_provider, strict=True):
            self.assertEqual(current, canonical_json({
                **json.loads(original), "schema_version": 2, "provider": asdict(_PROVIDER),
            }) + b"\n")
        receipts = self._provider_receipts()
        recorded = verify_device_refusals(receipts)
        self.assertEqual(recorded["schema_version"], 2)
        self.assertEqual(recorded["provider"], asdict(_PROVIDER))
        self.assertIs(recorded["reviewed_provider_verified"], False)
        self.assertIs(recorded["live_containment_verified"], False)
        reviewed = verify_device_refusals(receipts, reviewed_provider=_REVIEWED)
        self.assertEqual(reviewed, recorded | {"reviewed_provider_verified": True})
        self._private(json.dumps(reviewed))
        with self.assertRaises(EvidenceError):
            verify_device_refusals(self.receipts, reviewed_provider=_REVIEWED)
        for index, value in enumerate((412, 568, "c" * 64, "d" * 64)):
            changed = (*_REVIEWED[:index], value, *_REVIEWED[index + 1:])
            with self.subTest(index=index), self.assertRaises(EvidenceError):
                verify_device_refusals(receipts, reviewed_provider=changed)

    def test_incomplete_or_mistyped_provider_review_fails_before_reading_receipts(self):
        with patch("chameleon.device_refusal_evidence.read_saved_report", side_effect=AssertionError):
            for invalid in (
                list(_REVIEWED), _REVIEWED[:-1], (*_REVIEWED, 5), (411.0, *_REVIEWED[1:]),
                (2**31, *_REVIEWED[1:]), (411, True, *_REVIEWED[2:]), (411, 2**64, *_REVIEWED[2:]),
                (411, 567, "A" * 64, _REVIEWED[3]), (*_REVIEWED[:3], None),
            ):
                with self.subTest(invalid=invalid), self.assertRaises(EvidenceError):
                    verify_device_refusals(self.receipts, reviewed_provider=invalid)

    def test_device_controls_refuse_mixed_versions_and_individually_valid_provider_changes(self):
        receipts = self._provider_receipts()
        for index in range(len(receipts)):
            with self.subTest(legacy_position=index):
                self._refuse((*receipts[:index], self.receipts[index], *receipts[index + 1:]))
        row = json.loads(self.with_provider[2])
        for key, value in row["provider"].items():
            with self.subTest(field=key):
                other = value + 1 if type(value) is int else "f" * 64
                changed = row | {"provider": row["provider"] | {key: other}}
                raw = canonical_json(changed) + b"\n"
                if key == "argv_sha256":
                    with self.assertRaises(EvidenceError):
                        _decode(raw)
                else:
                    self.assertNotEqual(_decode(raw).provider, _PROVIDER)
                self._refuse((*receipts[:2], self._write("substitution", raw), *receipts[3:]))

    def test_provider_receipt_schema_and_identity_require_exact_fields_and_ranges(self):
        row = json.loads(self.with_provider[0])
        identity = row["provider"]
        for change in (
            {"schema_version": 1}, {"schema_version": 2.0}, {"schema_version": 3}, {"provider": None},
            {"provider": identity | {"extra": True}}, {"provider": {k: v for k, v in identity.items() if k != "pid"}},
        ):
            with self.subTest(change=change), self.assertRaises(EvidenceError):
                _decode(canonical_json(row | change))
        with self.assertRaises(EvidenceError):
            _decode(canonical_json(json.loads(self.originals[0]) | {"schema_version": 2}))
        for field in identity:
            if field in ("executable_sha256", "argv_sha256"):
                invalid = (None, "f" * 63, "F" * 64, "g" * 64)
            else:
                minimum = 2 if field == "pid" else 0 if field.endswith("_device") else 1
                upper = 2**31 if field == "pid" else 2**64
                for bound in (minimum, upper - 1):
                    replace(_PROVIDER, **{field: bound})
                invalid = (True, minimum - 1, upper, float(identity[field]))
            for value in invalid:
                with self.subTest(field=field, value=value), self.assertRaises(EvidenceError):
                    _decode(canonical_json(row | {"provider": identity | {field: value}}))

    def test_provider_root_and_pid_namespace_are_distinct_from_other_host_objects(self):
        row = json.loads(self.with_provider[0])
        disk = (controls._POLICY.filesystem_device, controls._POLICY.inode)
        for prefix in ("pid_namespace", "root"):
            for device, inode in (disk, (12, 34), *_SCOPE[2].values(), (9, 8) if prefix == "pid_namespace" else (4, 300)):
                with self.subTest(prefix=prefix, device=device, inode=inode), self.assertRaises(EvidenceError):
                    fields = {f"{prefix}_device": device, f"{prefix}_inode": inode}
                    _decode(canonical_json(row | {"provider": row["provider"] | fields}))

    def test_independent_inactive_xml_pins_bind_each_case_to_the_review(self):
        pins = tuple(sha256(controls._domain(device)).hexdigest() for device in (b"", controls._NIC, controls._SHARE))
        report = verify_device_refusals(self.receipts, reviewed_domains=pins)
        self.assertIs(report["reviewed_domains_verified"], True)
        self.assertIs(report["live_containment_verified"], False)
        code, out, err = _cli(self.receipts, "--reviewed-domains", *pins)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(json.loads(out), {"ok": True, **report})
        self._private(out)
        for index, device in enumerate((b"", controls._NIC, controls._SHARE)):
            # The same parsed device, with different XML bytes, is not the reviewed definition.
            other = sha256(controls._domain(device) + b"\n").hexdigest()
            different = (*pins[:index], other, *pins[index + 1:])
            with self.subTest(index=index):
                with self.assertRaisesRegex(EvidenceError, "reviewed inactive XML"):
                    verify_device_refusals(self.receipts, reviewed_domains=different)
                code, out, err = _cli(self.receipts, "--reviewed-domains", *different)
                self.assertEqual((code, out), (1, ""))
                self.assertIs(json.loads(err)["ok"], False)
                self._private(err)

    def test_malformed_or_repeated_review_is_rejected_before_receipts_are_opened(self):
        pins = ("1" * 64, "2" * 64, "3" * 64)
        with patch("chameleon.device_refusal_evidence.read_saved_report", side_effect=AssertionError):
            for invalid in (pins[:2], list(pins), (*pins, pins[0]), (*pins[:2], pins[0]), (*pins[:2], None)):
                with self.assertRaises(EvidenceError):
                    verify_device_refusals(self.receipts, reviewed_domains=invalid)
            for args in ((*pins[:2], controls._PATH), (*pins, "--reviewed-domains", *pins)):
                code, out, err = _cli(self.receipts, "--reviewed-domains", *args)
                self.assertEqual((code, out), (1, ""))
                self.assertIs(json.loads(err)["ok"], False)
                self._private(err)

    def test_requires_all_five_distinct_controls_in_order_and_independent_pins(self):
        a, b, c, d, e = self.receipts
        stale = (b[0], "0" * 64)
        for series in (
            (a, b, c, d), (a, b, c, d, e, e), (a, d, c, b, e), (a, b, a, d, e),
            (a, b, e, d, c), (a, stale, c, d, e), (a, (b[0], "x" * 64), c, d, e),
        ):
            with self.subTest(ids=[path.name for path, _ in series]):
                self._refuse(series)
        for series in ((a, b, c, d), (a, stale, c, d, e), (a, d, c, b, e)):
            code, out, err = _cli(series)
            self.assertEqual((code, out), (1, ""))
            self.assertIs(json.loads(err)["ok"], False)
            self._private(err)
        self._refuse((a, b, c, d, (self.root / "missing.json", e[1])))

    def test_rejects_other_boot_socket_or_overlapping_and_invalid_windows(self):
        prior = json.loads(self.originals[1])
        for key, value in (
            ("boot_id", "20000000-0000-4000-8000-000000000002"), ("socket_id", "12:35"),
            ("namespaces", {"mnt": [4, 101], "time": [4, 200]}),
            ("namespaces", {"mnt": [4, 100], "time": [4, 201]}),
            ("namespaces", {"mnt": [4, 100], "time": [True, 200]}),
            ("start_ns", prior["end_ns"] - 1), ("start_ns", prior["end_ns"]), ("start_ns", True), ("end_ns", 0),
        ):
            with self.subTest(field=key, value=value):
                self._refuse_resealed(2, {**json.loads(self.originals[2]), key: value})
        last = json.loads(self.originals[-1])
        self._refuse_resealed(4, {**last, "end_ns": last["start_ns"] + 60_000_000_001})

    def test_rejects_a_valid_but_different_storage_policy_between_checks(self):
        row = json.loads(self.originals[2])
        row["policy"]["max_file_bytes"] -= 4096
        self._refuse_resealed(2, row)

    def test_rejects_matching_disks_too_small_for_the_active_l1_table(self):
        # At 512 bytes per cluster, a 2 GiB disk needs at least 65,536 L1 entries.
        # The table alone takes 512 KiB, larger than the entire 64 KiB fixture.
        receipts = []
        readings = 0
        for index, raw in enumerate(self.originals):
            row = json.loads(raw)
            for disk in row["readings"]:
                self.assertEqual(disk["file_bytes"], 64 * 1024)
                disk["qcow2"].update(cluster_bytes=512, virtual_bytes=2**31)
                readings += 1
            receipts.append(self._write(f"undersized-{index}", canonical_json(row) + b"\n"))
        self.assertEqual((len(receipts), readings), (5, 13))
        self._refuse(tuple(receipts))

    def test_provider_socket_cannot_be_the_regular_disk_even_with_five_matching_receipts(self):
        receipts = []
        for index, raw in enumerate(self.originals):
            row = json.loads(raw)
            policy = row["policy"]
            row["socket_id"] = f"{policy['filesystem_device']}:{policy['inode']}"
            self.assertNotEqual(row["socket_id"], _SCOPE[1])
            receipts.append(self._write(f"collision-{index}", canonical_json(row) + b"\n"))
        self._refuse(tuple(receipts))

    def test_namespace_cannot_be_disk_or_socket_even_when_all_observations_agree(self):
        policy = controls._POLICY
        disk = [policy.filesystem_device, policy.inode]
        socket = [int(n) for n in _SCOPE[1].split(":")]
        for namespace in ("time", "mnt"):
            for identity in (disk, socket):
                with self.subTest(namespace=namespace, identity=identity):
                    receipts = []
                    for index, raw in enumerate(self.originals):
                        row = json.loads(raw)
                        row["namespaces"][namespace] = identity
                        receipts.append(self._write(index, canonical_json(row) + b"\n"))
                    self._refuse(tuple(receipts))

    def test_empty_share_cannot_equal_contain_or_descend_from_the_disk_or_socket(self):
        disk = PurePosixPath(controls._BINDING.disk_path)
        socket = PurePosixPath("/run/libvirt/libvirt-sock-ro")
        for path in (disk, disk.parent, disk / "empty", socket, socket.parent, socket / "empty"):
            row = json.loads(self.originals[3])
            previous = row["domain_sha256"]
            share = controls._SHARE.replace(controls._PATH.encode(), str(path).encode())
            xml = controls._domain(share)
            digest = sha256(xml).hexdigest()
            row["share_path"] = str(path)
            row["domain_sha256"] = digest
            del row["blobs"][previous]
            row["blobs"][digest] = b64encode(xml).decode("ascii")
            for query in row["queries"]:
                if query[2] == previous:
                    query[2] = digest
            reviewed = replace(controls._BINDING, domain_xml_sha256=digest)
            row["rejected"][1]["binding_sha256"] = reviewed.sha256
            with self.subTest(path=path):
                self._refuse_resealed(3, row)

    def test_single_receipt_rejects_reused_observation_or_controller_ids(self):
        for index in (1, 3):
            for first, second in ((0, 1), (0, 2), (1, 2)):
                row = json.loads(self.originals[index])
                ids = [row["observation_id"], *(trial["run_id"] for trial in row["rejected"])]
                _replace_identity(row, ids[second], ids[first])
                with self.subTest(case=row["case"], collision=(first, second)), self.assertRaises(EvidenceError):
                    _decode(canonical_json(row) + b"\n")

    def test_observation_and_controller_ids_are_distinct_across_the_entire_sequence(self):
        earlier = json.loads(self.originals[1])
        for previous in (earlier["observation_id"], earlier["rejected"][0]["run_id"]):
            for identity in ("observation", "controller"):
                row = json.loads(self.originals[3])
                old = row["observation_id"] if identity == "observation" else row["rejected"][1]["run_id"]
                _replace_identity(row, old, previous)
                with self.subTest(identity=identity, previous=previous):
                    self._refuse_resealed(3, row)

    def test_rejects_valid_disk_changes_within_one_check_or_across_the_series(self):
        for index, positions in ((2, (1,)), (3, (0, 1)), (4, (0, 1, 2))):
            for section, field, value in (
                (None, "allocated_bytes", 40960), ("qcow2", "snapshot_id", "2"), ("revision", "modified_ns", 99),
            ):
                with self.subTest(index=index, field=field):
                    row = json.loads(self.originals[index])
                    for position in positions:
                        reading = row["readings"][position]
                        (reading if section is None else reading[section])[field] = value
                    self._refuse_resealed(index, row)

    def test_each_rejection_requires_exact_controller_reason_phases_and_quarantine(self):
        for index in (1, 3):
            for trial in (0, 1):
                for field, value in (
                    ("reason", "Unrelated provider error"), ("outcome", "completed"), ("cleanup", "verified"),
                    ("retry_blocked", False), ("recovery_required", False), ("binding_sha256", "f" * 64),
                    ("retry_blocked", 1), ("recovery_required", 1),
                    ("phases", [["validate", None], ["finish", None]]),
                ):
                    with self.subTest(index=index, trial=trial, field=field):
                        row = json.loads(self.originals[index])
                        row["rejected"][trial][field] = value
                        self._refuse_resealed(index, row)

    def test_rejects_a_repinned_name_change_only_during_a_controller_refusal(self):
        renamed = controls.DOMAIN_INFO.replace(b"chameleon-analysis", b"chameleon-unexpected")
        self.assertNotEqual(renamed, controls.DOMAIN_INFO)
        digest = sha256(renamed).hexdigest()
        for index in (1, 3):
            for trial in (0, 1):
                row = json.loads(self.originals[index])
                run_id = row["rejected"][trial]["run_id"]
                query, = [entry for entry in row["queries"] if entry[:2] == [run_id, "dominfo"]]
                self.assertEqual(query[2], sha256(controls.DOMAIN_INFO).hexdigest())
                row["blobs"][digest] = b64encode(renamed).decode("ascii")
                query[2] = digest
                with self.subTest(case=row["case"], trial=trial):
                    self._refuse_resealed(index, row)

    def test_original_xml_pins_cannot_admit_conflicting_resource_rows(self):
        reviewed = tuple(sha256(controls._domain(device)).hexdigest() for device in (b"", controls._NIC, controls._SHARE))
        original_info = controls.DOMAIN_INFO
        # Only the first NIC refusal changes. All original XML and the other
        # provider observations retain their original bytes and digests.
        for old, new in (
            (b"Max memory:     3145728 KiB\n", b"Max memory:     65536 KiB\n"),
            (b"Used memory:    3145728 KiB\n", b"Used memory:    2097152 KiB\n"),
            (b"CPU(s):         2\n", b"CPU(s):         1\n"),
            (b"CPU(s):         2\n", b"CPU(s):         2\nCPU(s):         2\n"),
            (b"Used memory:    3145728 KiB\n", b"Used memory:    3145728 MiB\n"),
            (b"Max memory:     3145728 KiB\n", b""),
            (b"CPU(s):         2\n", b"CPU(s):         2\nOther: 1\vCPU(s): 4\n"),
        ):
            with self.subTest(new=new):
                row = json.loads(self.originals[1])
                run_id = row["rejected"][0]["run_id"]
                query, = [entry for entry in row["queries"] if entry[:2] == [run_id, "dominfo"]]
                self.assertEqual(query[2], sha256(original_info).hexdigest())
                changed_info = original_info.replace(old, new, 1)
                self.assertNotEqual(changed_info, original_info)
                digest = sha256(changed_info).hexdigest()
                row["blobs"][digest] = b64encode(changed_info).decode("ascii")
                query[2] = digest
                changed_receipt = self._write("conflicting-resources", canonical_json(row) + b"\n")
                receipts = (self.receipts[0], changed_receipt, *self.receipts[2:])
                code, out, err = _cli(receipts, "--reviewed-domains", *reviewed)
                self.assertEqual((code, out), (1, ""))
                self.assertIs(json.loads(err)["ok"], False)
                self._private(err)

    def test_rejects_reordered_missing_or_misattributed_provider_queries(self):
        for index in (0, 1, 3):
            row = json.loads(self.originals[index])
            queries = row["queries"]
            for changed in (
                queries[:-1], queries + [queries[-1]], [queries[1], queries[0], *queries[2:]],
                [["0" * 32, *queries[0][1:]], *queries[1:]],
            ):
                with self.subTest(index=index, count=len(changed)):
                    self._refuse_resealed(index, {**row, "queries": changed})

    def test_rejects_unused_missing_or_malformed_query_responses(self):
        original = json.loads(self.originals[0])
        for key in ("unused", "missing", "malformed"):
            row = json.loads(self.originals[0])
            digest = row["queries"][0][2]
            if key == "unused":
                row["blobs"][sha256(b"extra").hexdigest()] = b64encode(b"extra").decode("ascii")
            elif key == "missing":
                del row["blobs"][digest]
            else:
                row["blobs"][digest] = "!"
            with self.subTest(change=key):
                self._refuse_resealed(0, row)
        self._refuse_resealed(0, {**original, "unrecognized": True})

    def test_rechecks_original_xml_and_blob_integrity_after_repinning_the_receipt(self):
        for index, original, changed in (
            (1, controls._domain(controls._NIC), controls._domain(controls._NIC.replace(b"down", b"up"))),
            (3, controls._domain(controls._SHARE), controls._domain(controls._SHARE.replace(b"<readonly/>", b""))),
            (4, controls._SAVED, controls._SAVED + b"\n"),
            (2, controls.DOMAIN_INFO, controls.DOMAIN_INFO.replace(b"shut off", b"running")),
        ):
            old_digest, new_digest = (sha256(raw).hexdigest() for raw in (original, changed))
            for repin_blob in (False, True):
                with self.subTest(index=index, repin_blob=repin_blob):
                    row = json.loads(self.originals[index])
                    self.assertEqual(row["blobs"][old_digest], b64encode(original).decode("ascii"))
                    if repin_blob:
                        del row["blobs"][old_digest]
                        for query in row["queries"]:
                            if query[2] == old_digest:
                                query[2] = new_digest
                        if row["domain_sha256"] == old_digest:
                            row["domain_sha256"] = new_digest
                            reviewed = replace(controls._BINDING, domain_xml_sha256=new_digest)
                            row["rejected"][1]["binding_sha256"] = reviewed.sha256
                    row["blobs"][new_digest if repin_blob else old_digest] = b64encode(changed).decode("ascii")
                    self._refuse_resealed(index, row)
