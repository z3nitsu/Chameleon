# SPDX-License-Identifier: GPL-3.0-or-later
"""Read an existing disposable Linux tmpfs and print its version 1 quota test policy."""

from __future__ import annotations

import argparse
import os
import sys
from contextlib import ExitStack
from dataclasses import asdict

from chameleon.boot_artifacts import _check_chain, _directory_chain, _linux_flags
from chameleon.direct_log_storage import DirectLogStoragePolicy, observe_direct_log_storage_policy
from chameleon.evidence_manifest import canonical_json
from chameleon.virtualization import PreflightError
from tools.evidence_quota_volume import (
    MAX_QUALIFICATION_VOLUME_BYTES, QualificationVolumeError, _budget, _names, _private_directory,
)


def _observe_mount(directory: str, capacity_bytes: int, inode_capacity: int) -> DirectLogStoragePolicy:
    if sys.platform != "linux":
        raise QualificationVolumeError("Quota mount observation requires Linux")
    owner = os.geteuid()
    if owner == 0:
        raise QualificationVolumeError("Run quota preparation as the nonroot Linux operator")
    if not 0 < capacity_bytes <= MAX_QUALIFICATION_VOLUME_BYTES:
        raise QualificationVolumeError("Quota qualification requires a positive tmpfs size up to 16 MiB")

    budget = _budget()
    policy = observe_direct_log_storage_policy(
        directory, directory_owner_uid=owner, capacity_bytes=capacity_bytes, inode_capacity=inode_capacity, budget=budget,
    )
    flags, _ = _linux_flags()
    with ExitStack() as stack:
        chain = _directory_chain(directory, owner, flags, stack)
        mount = chain[-1]
        if _private_directory(mount.initial, owner) != policy.directory_identity:
            raise QualificationVolumeError("The quota mount changed during preparation")
        if _names(mount.fd, flags):
            raise QualificationVolumeError("Quota qualification requires an empty dedicated mount")
        _check_chain(chain)
        budget.check()
    return policy


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, allow_abbrev=False,
        epilog="Save stdout in a private file outside the mount and state directory. "
        "Run tools.qualify_evidence_quota in the same mount namespace with that file as --mount-policy.",
    )
    parser.add_argument("--directory", required=True, help="Canonical absolute path to an empty operator-owned 0700 tmpfs")
    parser.add_argument("--capacity-bytes", required=True, type=int, help="Expected exact byte capacity, at most 16 MiB")
    parser.add_argument("--inode-capacity", required=True, type=int, help="Expected exact positive inode capacity")
    args = parser.parse_args(argv)
    try:
        policy = _observe_mount(args.directory, args.capacity_bytes, args.inode_capacity)
    except (QualificationVolumeError, PreflightError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except TimeoutError:
        print("Quota mount observation timed out", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"Quota mount observation failed with {type(exc).__name__}", file=sys.stderr)
        return 1
    print(canonical_json({"schema_version": 1, "mount": asdict(policy)}).decode("ascii"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
