# SPDX-License-Identifier: GPL-3.0-or-later
"""Read a cross-boot identity from an opened Linux campaign destination."""

from hashlib import sha256
import os
from pathlib import Path
import re

from .config import ConfigurationError
from .evidence_manifest import canonical_json


class VolumeIdentityError(ConfigurationError):
    """The operator's selected storage cannot be identified or does not match."""


def _filesystem_uuid(fd: int) -> str:
    import fcntl

    # Linux FS_IOC_GETFSUUID, _IOR(0x15, 0, struct fsuuid2).
    raw = fcntl.ioctl(fd, 0x80111500, bytes(17))
    if len(raw) != 17 or raw[0] != 16 or not any(raw[1:]):
        raise ValueError
    return raw[1:].hex()


def _filesystem(mount_id: int, mount: Path, device: str) -> str:
    # Restrict identification to a single, unambiguous filesystem root.
    with open("/proc/self/mountinfo", "rb") as stream:
        raw = stream.read(2 * 1024 * 1024 + 1)
    if len(raw) > 2 * 1024 * 1024 or not raw.endswith(b"\n"):
        raise ValueError
    location = os.fsencode(mount.absolute())
    expected = str(mount_id).encode(), device.encode(), location
    found = None
    for line in raw.splitlines():
        fields = line.split()
        key = fields[0], fields[2], fields[4]
        if key[0] == expected[0] or key[1] == expected[1] or key[2] == expected[2]:
            if key != expected or found is not None or fields[3] != b"/":
                raise ValueError
            found = fields[fields.index(b"-", 6) + 1]
    if found not in (b"ext4", b"xfs"):
        raise ValueError
    return found.decode("ascii")


def _attribute(path: Path, *, raw: bool = False) -> str:
    with path.open("rb") as stream:
        value = stream.read(257)
    if not value or len(value) > 256:
        raise ValueError
    text = value.decode("ascii")
    return text if raw else text.removesuffix("\n")


def _device_identity(device: str) -> tuple[str, str, int]:
    node = (Path("/sys/dev/block") / device).resolve(strict=True)
    if not node.is_relative_to("/sys/devices") or _attribute(node / "dev") != device:
        raise ValueError
    try:
        number = _attribute(node / "partition")
    except FileNotFoundError:
        disk, partition = node, 0
    else:
        if not re.fullmatch("[1-9][0-9]*", number):
            raise ValueError
        disk, partition = node.parent, int(number)
    # A controller slot, device name or major/minor can be reused on reboot.
    # Use a device-provided identifier and never substitute a path for one.
    try:
        driver = (disk / "device/driver").resolve(strict=True).name
    except FileNotFoundError:
        driver = None
    if driver == "virtio_blk":
        # This attribute contains the raw virtio serial, without a line ending.
        serial = _attribute(disk / "serial", raw=True)
        if (not re.fullmatch(r"[!-~]{1,20}", serial) or serial.lower() in {"none", "unknown", "null"}
                or not serial.strip("0")):
            raise ValueError
        return "virtio-serial", serial, partition
    try:
        wwid = _attribute(disk / "wwid")
    except FileNotFoundError:
        wwid = _attribute(disk / "device/wwid")
    # Exclude synthesized names derived from controller/model strings.
    if not re.fullmatch(r"(?:naa|eui)\.(?:[0-9a-f]{16}|[0-9a-f]{32})|"
                        r"uuid\.[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", wwid):
        raise ValueError
    if not wwid.partition(".")[2].strip("0-"):
        raise ValueError
    return "wwid", wwid, partition


def volume_sha256(fd: int, mount_id: int, mount: Path) -> str:
    """Resolve transient kernel IDs only for lookup. Retain no raw identifiers."""
    try:
        dev = os.fstat(fd).st_dev
        device = f"{os.major(dev)}:{os.minor(dev)}"
        filesystem = _filesystem(mount_id, mount, device)
        uuid = _filesystem_uuid(fd)
        kind, identifier, partition = _device_identity(device)
    except (OSError, ValueError, IndexError, RuntimeError):
        raise VolumeIdentityError("Cannot verify the mounted filesystem UUID and persistent device identity") from None
    return sha256(canonical_json({
        "schema_version": 1, "kind": "campaign-volume", "filesystem": filesystem, "uuid": uuid,
        "identifier_type": kind, "identifier": identifier, "partition": partition,
    })).hexdigest()
