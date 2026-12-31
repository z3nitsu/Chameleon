# SPDX-License-Identifier: GPL-3.0-or-later
"""Decode Windows security identifiers from bounded native buffers."""

import re
from struct import Struct

from .evidence_manifest import EvidenceError


_DWORD = Struct("<I")


def account_sid(value: str) -> bool:
    """Match the same canonical account SID in a token, access list and registry record."""
    return (
        type(value) is str and re.fullmatch(r"S-1-5-21(?:-(?:0|[1-9][0-9]{0,9})){4}", value) is not None
        and all(int(number) < 2**32 for number in value.split("-")[4:])
    )


def read_sid(raw: bytes, start: int) -> tuple[str, int]:
    """Return the SID string and the first byte after its subauthorities."""
    if not 0 <= start <= len(raw) - 8 or start % 4 or raw[start] != 1:
        raise EvidenceError("Invalid Windows security identifier")
    count = raw[start + 1]
    end = start + 8 + count * 4
    if not 1 <= count <= 15 or end > len(raw):
        raise EvidenceError("Invalid Windows security identifier")
    authority = int.from_bytes(raw[start + 2:start + 8], "big")
    prefix = str(authority) if authority < 2**32 else f"0x{authority:012x}"
    parts = (_DWORD.unpack_from(raw, offset)[0] for offset in range(start + 8, end, 4))
    return f"S-1-{prefix}-" + "-".join(map(str, parts)), end
