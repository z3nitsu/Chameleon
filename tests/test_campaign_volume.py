# SPDX-License-Identifier: GPL-3.0-or-later
"""Persistent device and filesystem identity for offline reconstruction."""

from hashlib import sha256
import io
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

from chameleon import campaign_volume as volume


@unittest.skipUnless(sys.platform == "linux", "Linux filesystem metadata")
class CampaignVolumeTests(unittest.TestCase):
    def identify(self, *, dev=(8, 1), mount_id=32, mount="/disk", filesystem="ext4",
                 uuid="01" * 16, identity=("wwid", "naa.123", 1)):
        device = f"{dev[0]}:{dev[1]}"
        info = f"{mount_id} 1 {device} / {mount} rw shared:11 - {filesystem} /dev/disk rw\n"
        with (patch.object(os, "fstat", return_value=Mock(st_dev=os.makedev(*dev))),
              patch("builtins.open", return_value=io.BytesIO(info.encode())),
              patch("fcntl.ioctl", return_value=bytes.fromhex("10" + uuid)) as ioctl,
              patch.object(volume, "_device_identity", return_value=identity) as lookup):
            pin = volume.volume_sha256(10, mount_id, Path(mount))
            ioctl.assert_called_once_with(10, 0x80111500, bytes(17))
            lookup.assert_called_once_with(device)
            return pin

    def test_reboot_ignores_mount_point_slot_and_mount_number(self):
        expected = sha256(
            b'{"filesystem":"ext4","identifier":"naa.123","identifier_type":"wwid",'
            b'"kind":"campaign-volume","partition":1,"schema_version":1,'
            b'"uuid":"01010101010101010101010101010101"}'
        ).hexdigest()
        self.assertEqual(self.identify(), expected)
        self.assertEqual(self.identify(dev=(9, 3), mount_id=77, mount="/other"), expected)
        for change in (dict(filesystem="xfs"), dict(uuid="02" * 16), dict(identity=("wwid", "naa.234", 1)),
                       dict(identity=("virtio-serial", "naa.123", 1)), dict(identity=("wwid", "naa.123", 2))):
            with self.subTest(change=change):
                self.assertNotEqual(self.identify(**change), expected)

    def test_only_a_complete_nonzero_filesystem_uuid_is_accepted(self):
        for raw in (b"", bytes(17), b"\x10" + bytes(16), b"\x0f" + b"a" * 16,
                    b"\x10" + b"a" * 15, b"\x10" + b"a" * 17):
            with self.subTest(raw=raw), patch("fcntl.ioctl", return_value=raw):
                with self.assertRaises(ValueError):
                    volume._filesystem_uuid(10)

    def test_unavailable_metadata_reports_no_identifiers(self):
        for name in ("_filesystem", "_filesystem_uuid", "_device_identity"):
            with (self.subTest(name=name), patch.object(volume, "_filesystem", return_value="ext4"),
                  patch.object(volume, "_filesystem_uuid", return_value="01" * 16),
                  patch.object(volume, name, side_effect=OSError("private-disk")),
                  patch.object(os, "fstat", return_value=Mock(st_dev=os.makedev(8, 1)))):
                with self.assertRaises(volume.VolumeIdentityError) as caught:
                    volume.volume_sha256(10, 32, Path("/disk"))
                self.assertNotIn("private-disk", str(caught.exception))

    def test_unrelated_mounts_allowed_but_conflicting_or_partial_views_rejected(self):
        good = b"32 1 8:1 / /disk rw - ext4 /dev/vdb rw\n"
        other = b"33 1 8:2 / /elsewhere rw - ext4 /dev/vdc rw\n"
        with patch("builtins.open", return_value=io.BytesIO(good + other)):
            self.assertEqual(volume._filesystem(32, Path("/disk"), "8:1"), "ext4")
        for bad in (b"", good[:-1], good + good, other, good.replace(b" / ", b" /subdir "),
                    good.replace(b"ext4", b"overlay"), good + other.replace(b"8:2", b"8:1"),
                    good + other.replace(b"elsewhere", b"disk"), good + other.replace(b"33", b"32"),
                    good + b"a" * (2 * 1024 * 1024) + b"\n"):
            with self.subTest(mountinfo=bad[:100]), patch("builtins.open", return_value=io.BytesIO(bad)):
                with self.assertRaises(ValueError):
                    volume._filesystem(32, Path("/disk"), "8:1")

    def device(self, attrs, *, driver="virtio_blk", node=Path("/sys/devices/block/vdb")):
        def read(path, mode):
            self.assertEqual(mode, "rb")
            if path not in files:
                raise FileNotFoundError
            return io.BytesIO(files[path])

        disk = Path("/sys/devices/block/vdb")
        files = {disk / key: value for key, value in attrs.items()}
        with (patch.object(Path, "resolve", side_effect=[node, Path(driver) if driver else FileNotFoundError()]),
              patch.object(Path, "open", read)):
            return volume._device_identity("8:1")

    def test_whole_disk_and_partition_use_their_backing_disk(self):
        self.assertEqual(self.device({"dev": b"8:1\n", "serial": b"volume1"}), ("virtio-serial", "volume1", 0))
        partition = {"vdb2/dev": b"8:1\n", "vdb2/partition": b"2\n", "device/wwid": b"naa.1234567890abcdef\n"}
        self.assertEqual(self.device(partition, driver="sd", node=Path("/sys/devices/block/vdb/vdb2")),
                         ("wwid", "naa.1234567890abcdef", 2))
        for wwid in ("eui.1234567890abcdef", "uuid.01234567-89ab-cdef-0123-456789abcdef"):
            self.assertEqual(self.device({"dev": b"8:1", "wwid": wwid.encode()}, driver=None), ("wwid", wwid, 0))

    def test_never_substitute_device_number_or_placeholder_for_identity(self):
        for serial in (b"", b"\n", b"0", b"UNKNOWN", b"a\nb", b"disk\n", b"disk\x00", b"\xff", b"x" * 21, b"x" * 257):
            with self.subTest(serial=serial), self.assertRaises(ValueError):
                self.device({"dev": b"8:1", "serial": serial})
        for attrs in ({"dev": b"8:2", "serial": b"x"}, {"dev": b"8:1", "partition": b"0"},
                      {"dev": b"8:1", "partition": b"-1"}):
            with self.subTest(attrs=attrs), self.assertRaises(ValueError):
                self.device(attrs)
        with self.assertRaises(FileNotFoundError):
            self.device({"dev": b"8:1", "wwid": b"naa.123"})
        for bad in (b"eui.0000000000000000", b"naa.123", b"nvme.1234-5678-01", b"naa.abcd00000000zzzz"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.device({"dev": b"8:1", "wwid": bad}, driver="sd")
        with self.assertRaises(ValueError):
            self.device({}, node=Path("/tmp/block/vdb"))
