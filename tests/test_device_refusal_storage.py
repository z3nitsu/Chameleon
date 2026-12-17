# SPDX-License-Identifier: GPL-3.0-or-later

from dataclasses import asdict, replace
from io import BytesIO
import unittest
from unittest.mock import patch

from chameleon.device_refusal_storage import read_device_storage
from chameleon.evidence_manifest import EvidenceError
from chameleon.storage import inspect_qcow2
from test_libvirt_control import BINDING, POLICY, STORAGE
from test_storage import image, snapshot


class DeviceRefusalStorageTests(unittest.TestCase):
    def refuse(self, row, binding=BINDING, policy=POLICY):
        with self.assertRaises(EvidenceError) as caught:
            read_device_storage(row, binding, policy)
        self.assertNotIn(BINDING.disk_path, str(caught.exception))
        self.assertNotIn("private-label", str(caught.exception))

    def test_private_receipt_round_trips_without_opening_the_disk(self):
        with patch("chameleon.storage._open_disk", side_effect=AssertionError("Unexpected disk read")):
            self.assertEqual(read_device_storage(asdict(STORAGE), BINDING, POLICY), STORAGE)
        self.refuse(STORAGE.to_dict())

    def test_reconstructs_inspected_metadata_and_preserves_allocation_and_revision(self):
        disk = image(snapshot("other"), snapshot(BINDING.snapshot_name, snapshot_id="disk-2"))
        metadata = inspect_qcow2(
            BytesIO(disk), file_size=len(disk), snapshot_name=BINDING.snapshot_name,
            max_virtual_bytes=POLICY.max_virtual_bytes,
        )
        for allocated in (0, len(disk) + 4096):
            receipt = replace(
                STORAGE, file_bytes=len(disk), allocated_bytes=allocated, qcow2=metadata,
                revision=replace(STORAGE.revision, mode=0o100644, group_gid=0),
                checked_at_utc="2026-12-08T15:00:00.123456+00:00",
            )
            self.assertEqual(read_device_storage(asdict(receipt), BINDING, POLICY), receipt)

    def test_closed_measurement_qcow2_and_revision_fields_and_exact_integer_types(self):
        for section in (None, "qcow2", "revision"):
            fields = asdict(STORAGE)
            group = fields if section is None else fields[section]
            for key, original in group.items():
                with self.subTest(section=section, key=key):
                    row = asdict(STORAGE)
                    target = row if section is None else row[section]
                    del target[key]
                    self.refuse(row)
                    if type(original) is int:
                        for replacement in (float(original), True, str(original), None):
                            target[key] = replacement
                            self.refuse(row)
            group["private-label"] = True
            self.refuse(fields)
        for value in (None, [], "private-label"):
            self.refuse(value)
            for key in ("revision", "qcow2"):
                self.refuse(asdict(STORAGE) | {key: value})

    def test_rejects_unrelated_policy_binding_or_file_identity(self):
        row = asdict(STORAGE)
        self.refuse(row, binding=object())
        self.refuse(row, policy=object())
        self.refuse(row, binding=replace(BINDING, snapshot_name="another"))
        self.refuse(row, policy=replace(POLICY, lab_binding_sha256="f" * 64))
        for change in (
            {"lab_binding_sha256": "0" * 64}, {"disk_path": "/private-label.qcow2"},
            {"filesystem_device": 10}, {"inode": 11}, {"owner_uid": 108},
            {"scope": "private-label"}, {"live_containment_verified": True}, {"live_containment_verified": 0},
        ):
            with self.subTest(change=change):
                self.refuse(row | change)

    def test_rejects_noncanonical_disk_times(self):
        for checked in (
            None, 1234, "2026-02-30T01:23:45+00:00", "2026-12-08T15:00:00Z",
            "2026-12-08T15:00:00", "2026-12-08T15:00:00+01:00", "2026-12-08T15:00:00.1+00:00",
        ):
            with self.subTest(checked=checked):
                self.refuse(asdict(STORAGE) | {"checked_at_utc": checked})

    def test_enforces_capacity_cluster_and_snapshot_bounds(self):
        row = asdict(STORAGE)
        for size in (0, 8191, POLICY.max_file_bytes + 1):
            self.refuse(row | {"file_bytes": size})
        for allocation in (-512, 513, 1 << 72):
            self.refuse(row | {"allocated_bytes": allocation})
        for field, invalid in (
            ("virtual_bytes", (0, 511, 4097, POLICY.max_virtual_bytes + 512)),
            ("cluster_bytes", (0, 256, 3072, 65536, 1 << 22)),
            ("snapshot_count", (0, 129)),
            ("snapshot_id", ("", "A" * 257, "\n", "\x7f", "\u00a1", None, 1)),
        ):
            for value in invalid:
                with self.subTest(field=field, value=value):
                    self.refuse(row | {"qcow2": row["qcow2"] | {field: value}})
        # Two minimum-size clusters leave insufficient space for this table.
        small = row["qcow2"] | {"cluster_bytes": 512, "snapshot_count": 128}
        self.refuse(row | {"file_bytes": 1024, "qcow2": small})

    def test_disjoint_metadata_must_fit_even_when_each_table_fits_alone(self):
        # With one short snapshot and tiny L1 tables, the header, refcount
        # table and two other tables precede the last eight-byte L1 entry.
        for count in (1, 2, 4):
            metadata = replace(STORAGE.qcow2, snapshot_count=count)
            minimum = (3 + count) * metadata.cluster_bytes + 8
            receipt = replace(STORAGE, qcow2=metadata, file_bytes=minimum)
            with self.subTest(count=count):
                self.assertEqual(read_device_storage(asdict(receipt), BINDING, POLICY), receipt)
                self.refuse(asdict(replace(receipt, file_bytes=minimum - 1)))

    def test_rejects_unsupported_linux_revisions(self):
        row = asdict(STORAGE)
        for field, invalid in (
            ("mode", (0o600, 0o040700, 0o120600, 0o100620, 0o100602, 0o300600)),
            ("group_gid", (-1, (1 << 32) - 1)), ("modified_ns", (-1, 1 << 63)), ("changed_ns", (-1, 1 << 63)),
        ):
            for value in invalid:
                with self.subTest(field=field, value=value):
                    self.refuse(row | {"revision": row["revision"] | {field: value}})
