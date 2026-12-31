# SPDX-License-Identifier: GPL-3.0-or-later
"""Exact AppArmor label matching and a read-only diagnostic for the calling process."""

import json
import re
import sys


_MAX_LABEL = 256
_APPARMOR_NAME = re.compile(r"chameleon-[A-Za-z0-9._-]{1,83}")


def matches_enforcing_label(raw: bytes, profile: str) -> bool:
    """Accept one enrolled profile in enforce mode, with at most one trailing LF."""
    return raw.removesuffix(b"\n") == f"{profile} (enforce)".encode("ascii")


def _classify(raw: bytes | None, profile: str) -> str:
    if raw is None:
        return "unreadable"
    if len(raw) > _MAX_LABEL:
        return "oversized"
    if matches_enforcing_label(raw, profile):
        return "enforcing"
    label = raw.removesuffix(b"\n")
    if not label:
        return "empty"
    if b"\x00" in label:
        return "embedded_nul"
    if any(byte < 32 or byte > 126 for byte in label) or label != label.strip():
        return "malformed"
    if label == b"unconfined":
        return "unconfined"
    if b"//&" in label:
        return "stacked"
    expected = profile.encode("ascii")
    if label == expected:
        return "mode_missing"
    name, sep, mode = label.rpartition(b" (")
    if not sep or not name or not re.fullmatch(rb"[a-z]+\)", mode):
        return "malformed"
    return "different_mode" if name == expected else "different_profile"


def _read(path: str) -> bytes | None:
    try:
        with open(path, "rb") as stream:
            return stream.read(_MAX_LABEL + 1)
    except OSError:
        return None


def observe_labels(profile: str) -> tuple[str, str, bool]:
    """Return fixed categories and exact agreement, without exposing either kernel label."""
    thread = _read("/proc/thread-self/attr/apparmor/current")
    process = _read("/proc/self/attr/apparmor/current")
    same = thread is not None and len(thread) <= _MAX_LABEL and thread == process
    return _classify(thread, profile), _classify(process, profile), same


def _main(args: list[str]) -> int:
    if len(args) != 1 or not _APPARMOR_NAME.fullmatch(args[0]):
        print("Supply one enrolled Chameleon AppArmor profile", file=sys.stderr)
        return 2
    thread, process, same = observe_labels(args[0])
    ok = same and thread == process == "enforcing"
    print(json.dumps({
        "ok": ok, "thread": thread, "process": process,
        "same_bytes": same, "execution_allowed": False, "live_containment_verified": False,
    }, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
