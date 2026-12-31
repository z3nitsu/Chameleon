# SPDX-License-Identifier: GPL-3.0-or-later
"""Validate the owner and protected access list of the reviewed Windows fixture."""

from hashlib import sha256
from struct import Struct

from .evidence_manifest import EvidenceError, _SHA256
from .windows_sid import read_sid


_DESCRIPTOR = Struct("<BBHIIII")
_ACL = Struct("<BBHHH")
_ALLOW = Struct("<BBHI")
_TRUSTED = {"S-1-5-18", "S-1-5-32-544"}
_FULL_CONTROL = 0x1F01FF
IMAGE_ACCESS = 0x1200A9  # Read and execute
DIRECTORY_ACCESS = 0x1200AB  # Also add files
_TEMPORARY_FILE_ACCESS = 0x13019F  # Read, write and delete, without execute


def _require(value: bool) -> None:
    if not value:
        raise EvidenceError("Unexpected Windows fixture owner or permissions")


def check_fixture_acl(raw: bytes, user_sid_sha256: str, *, directory: bool) -> None:
    """Accept only explicit grants to SYSTEM, Administrators and the planned user."""
    _require(type(user_sid_sha256) is str and _SHA256.fullmatch(user_sid_sha256) is not None)
    _require(type(directory) is bool and type(raw) is bytes and _DESCRIPTOR.size <= len(raw) <= 65536)
    revision, _, control, owner, group, sacl, dacl = _DESCRIPTOR.unpack_from(raw)
    # The query requests only owner and DACL. Require self-relative, present and protected.
    _require(revision == 1 and control & 0x9004 == 0x9004 and not group and not sacl)
    _require(owner >= _DESCRIPTOR.size and _DESCRIPTOR.size <= dacl <= len(raw) - _ACL.size and not dacl % 4)
    principal, owner_end = read_sid(raw, owner)
    _require(principal in _TRUSTED)
    version, _, size, count, _ = _ACL.unpack_from(raw, dacl)
    end = dacl + size
    _require(version in (2, 4) and count == (4 if directory else 3))
    _require(size >= _ACL.size and end <= len(raw) and (owner_end <= dacl or owner >= end))
    trusted = _TRUSTED.copy()
    grants = {(0, DIRECTORY_ACCESS), (9, _TEMPORARY_FILE_ACCESS)} if directory else {(0, IMAGE_ACCESS)}
    offset = dacl + _ACL.size
    for _ in range(count):
        _require(offset + _ALLOW.size <= end)
        kind, flags, length, mask = _ALLOW.unpack_from(raw, offset)
        _require(kind == 0 and offset + length <= end)
        sid, next_offset = read_sid(raw, offset + _ALLOW.size)
        _require(next_offset == offset + length)
        if sid in _TRUSTED:
            _require(sid in trusted and mask == _FULL_CONTROL and (flags == 0 or directory and flags == 3))
            trusted.remove(sid)
        else:
            _require(sid.startswith("S-1-5-21-") and len(sid.split("-")) == 8)
            _require(sha256(sid.encode("ascii")).hexdigest() == user_sid_sha256 and (flags, mask) in grants)
            grants.remove((flags, mask))
        offset = next_offset
    _require(offset == end and not trusted and not grants)
