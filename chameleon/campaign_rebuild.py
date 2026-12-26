# SPDX-License-Identifier: GPL-3.0-or-later
"""Reconstruct a campaign in a new directory without opening any guest resources."""

from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass
import os
from pathlib import Path
import re
import stat
import sys

from . import boot_artifacts as boot
from .application_campaign import (
    _ERRORS, _digest, _distinct, _inventory, _read, _verify_report, assemble_standalone, records_digest,
)
from .application_deadline import DEFAULT_TIMEOUT, Deadline, Grant
from .application_recovery import lock_root
from .campaign_progress import _DIGEST, checked_plan, needs_attention, read_checkpoints, sessions_for_plan
from .campaign_volume import VolumeIdentityError, volume_sha256
from .config import MAX_CONFIG_BYTES, ConfigurationError
from .evidence_manifest import canonical_json
from .linux_file_publication import private_receipt_output
from .operator_files import private_path
from .shared_campaign_records import INDEX_LIMIT, PLAN_LIMIT, assemble_shared, group_preview


class _DestinationMountError(ConfigurationError):
    """The selected replacement mount is absent or does not contain the destination."""


def _mount_id(fd: int) -> int:
    try:
        with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as info:
            mount, = [line.split(":", 1)[1].strip() for line in info if line.startswith("mnt_id:")]
        if mount.isdecimal():
            return int(mount)
    except (OSError, ValueError):
        pass
    raise _DestinationMountError("Cannot verify the required mount for the destination")


def _require_mount(target: list[boot._Directory], mount: Path) -> int:
    # Compare the opened chain, without a second lookup through a possibly
    # uncovered mountpoint. A nested mount must not redirect the destination.
    parts = mount.absolute().parts
    depth = len(parts)
    if depth > 1 and tuple(entry.name for entry in target[:depth]) == parts:
        boundary = _mount_id(target[depth - 1].fd)
        if boundary != _mount_id(target[depth - 2].fd) and boundary == _mount_id(target[-1].fd):
            return boundary
    raise _DestinationMountError("Destination is not on the required mount. Check the replacement volume")


def _volume(target: list[boot._Directory], mount: Path) -> str:
    return volume_sha256(target[-1].fd, _require_mount(target, mount), mount)


def identify_volume(destination: Path, destination_mount: Path, *, timeout: int = DEFAULT_TIMEOUT) -> dict:
    """Read an operator-selected volume without granting publication rights."""
    if sys.platform != "linux" or not os.geteuid():
        raise ConfigurationError("Volume identification requires an unprivileged Linux operator")

    def inspect(_: Grant) -> dict:
        try:
            with ExitStack() as stack:
                target = lock_root(stack, private_path(destination, "destination"))[0]
                pin = _volume(target, destination_mount)
                boot._check_chain(target)
                return {"schema_version": 1, "ok": True, "execution_allowed": False,
                        "destination_volume_sha256": pin}
        except (_DestinationMountError, VolumeIdentityError):
            raise
        except (*_ERRORS, AttributeError) as exc:
            if isinstance(exc, BlockingIOError):
                raise ConfigurationError("Campaign directory is busy") from None
            raise ConfigurationError("Cannot identify the private destination volume") from None

    try:
        deadline = Deadline(timeout, timeout)
        return deadline.report(deadline.run(inspect))
    except OSError:
        raise ConfigurationError("Volume identification supervision failed") from None


def _metadata(root: Path, plan: dict, shared: bool) -> dict[str, bytes]:
    plans, repeat = plan["groups" if shared else "guests"], plan["repeat"]
    total = len(plans) * repeat
    checkpoints = read_checkpoints(root, shared, total)
    rows = sessions_for_plan(plans, repeat, shared, checkpoints)
    if len(rows) != total or any(needs_attention(row, shared) for row in rows):
        raise ConfigurationError("Require complete checkpoints and confirmed retirement")
    prefix = "session" if shared else "attempt"
    files = {"plan.json": canonical_json(plan)}
    files.update({f"{prefix}-{i:02}.json": raw for i, raw in enumerate(checkpoints, 1)})
    if shared:
        files.update({f"group-{i:02}.json": group_preview(group) for i, group in enumerate(plans, 1)})
    return files


@dataclass(frozen=True)
class _Inventory:
    entries: dict[str, tuple[int, ...]]
    staging_bytes: int | None

    def recheck(self, directory: int) -> None:
        # A directory's timestamps do not reflect in-place changes to its files.
        for name, state in self.entries.items():
            info = os.stat(name, dir_fd=directory, follow_symlinks=False)
            if boot._state(info, exact=True) != state:
                raise ConfigurationError("Campaign file changed during inspection")

    def digest(self, directory: os.stat_result, *, volume: str, campaign: str, records: str, plan: str) -> str:
        # boot._state starts with st_dev, which Linux can reassign on remount.
        # The pinned volume supplies the stable device identity across attempts.
        return _digest(canonical_json({
            "schema_version": 1, "kind": "campaign-rebuild-inventory",
            "destination_volume_sha256": volume, "campaign_sha256": campaign,
            "records_sha256": records, "plan_sha256": plan,
            "directory": boot._state(directory, exact=True)[1:],
            "entries": {name: state[1:] for name, state in self.entries.items()},
        }))

    def report_set_digest(self, expected: dict[str, tuple[int, str]], *, campaign: str, records: str, plan: str) -> str:
        # The two inventory passes validated the bytes against this publication
        # order. A file-level restore can change every inode and timestamp.
        reports = [[name, size, digest] for name, (size, digest) in expected.items() if name in self.entries]
        staging = None
        if self.staging_bytes is not None:
            name, = self.entries.keys() - expected.keys()
            staging = [name, self.staging_bytes]
        return _digest(canonical_json({
            "schema_version": 1, "kind": "campaign-rebuild-report-set",
            "campaign_sha256": campaign, "records_sha256": records, "plan_sha256": plan,
            "reports": reports, "staging": staging,
        }))


def _checked_inventory(root: Path, directory: int, required: dict[str, bytes],
                       optional: dict[str, tuple[int, str]]) -> _Inventory:
    """Check every surviving published byte. A private staging file is never opened or copied."""
    found = {}
    pending = None
    with os.scandir(directory) as entries:
        for entry in entries:
            name = entry.name
            info = entry.stat(follow_symlinks=False)
            if name in required:
                _verify_report(root / name, required[name])
            elif name in optional:
                limit, pin = optional[name]
                if _digest(_read(root / name, limit)) != pin:
                    raise ConfigurationError("Surviving campaign output differs from verified evidence")
            elif pending is None and re.fullmatch(r"\.receipt-[0-9a-f]{32}\.pending", name):
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1
                        or info.st_dev != os.fstat(directory).st_dev
                        or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > max(size for size, _ in optional.values())):
                    raise ConfigurationError("Unexpected staged file")
                pending = info.st_size
            else:
                raise ConfigurationError("Unexpected campaign output")
            found[name] = boot._state(info, exact=True)
    if not required.keys() <= found.keys():
        raise ConfigurationError("Missing required campaign record")
    return _Inventory(found, pending)


def _inspect_destination(destination: Path, fd: int, expected: dict[str, tuple[int, str]]) -> tuple[dict, _Inventory]:
    # The producer installs metadata first, then emits each comparison pair in
    # assembly order, and publishes the index last. An interruption leaves a prefix.
    order = list(expected)
    inventory = _checked_inventory(destination, fd, {}, expected)
    pending = inventory.staging_bytes
    published = inventory.entries.keys() & expected.keys()
    count = len(published)
    if published != set(order[:count]) or (pending is not None and (
            count == len(order) or pending > expected[order[count]][0])):
        raise ConfigurationError("Invalid interrupted publication inventory")
    return {
        "destination_state": "index-present" if count == len(order) else "partial" if inventory.entries else "empty",
        "published_files": count, "expected_files": len(order),
        "staging_bytes": pending,
    }, inventory


def _install(target: Path, data: bytes, parent: os.stat_result, check_parent: Callable[[int], None] | None) -> None:
    with private_receipt_output(target, expected_parent=parent, check_parent=check_parent) as publish:
        publish(data)


def _rebuild(grant: Grant | None, output: Path, evidence: Path, destination: Path, plan_pin: str,
             records_pin: str | None, campaign_pin: str | None, destination_mount: Path | None,
             volume_pin: str | None, deadline: Deadline) -> dict:
    with ExitStack() as stack:
        source, bundles, target = [lock_root(stack, path)[0] for path in (output, evidence, destination)]
        _distinct([source, bundles, target])

        def check_volume() -> None:
            if volume_pin is not None:
                if deadline.expired:
                    raise TimeoutError
                if destination_mount is None or _volume(target, destination_mount) != volume_pin:
                    raise VolumeIdentityError("The destination volume differs from the retained identity")
                # The supervisor can be descheduled while the kernel blocks this
                # lookup. A matching identity cannot extend the original grant.
                if deadline.expired:
                    raise TimeoutError

        def check_parent(fd: int) -> None:
            # Device and inode equality alone cannot distinguish a new bind mount.
            if _mount_id(fd) != _mount_id(target[-1].fd):
                raise _DestinationMountError("The publication mount differs from the leased mount")
            check_volume()

        def install(path: Path, content: bytes) -> None:
            _install(path, content, target[-1].initial, check_parent if volume_pin is not None else None)

        if destination_mount is not None and volume_pin is None:
            _require_mount(target, destination_mount)
        check_volume()
        if grant is not None:
            _inventory(target[-1].fd, set())
        plan = checked_plan(_read(output / "plan.json", PLAN_LIMIT), plan_pin)
        shared = "groups" in plan
        metadata = _metadata(output, plan, shared)
        assemble = assemble_shared if shared else assemble_standalone
        # Stream comparisons one pair at a time even for a large roster.
        artifacts = {}

        def remember(path: Path, raw: bytes) -> None:
            artifacts[path.name] = (len(raw), _digest(raw))

        # Verify precisely the bytes that will be copied, even if a writer
        # temporarily substitutes another valid checkpoint under the same name.
        index, files = assemble(output, evidence, bundles[-1].fd, plan, remember,
                                read_checkpoint=lambda path: metadata[path.name])
        rows = index["sessions" if shared else "runs"]
        records = records_digest(plan_pin, rows, shared=shared)
        raw = canonical_json(index)
        digest = _digest(raw)
        if (len(raw) > (INDEX_LIMIT if shared else MAX_CONFIG_BYTES)
                or (records_pin is not None and records != records_pin)
                or (campaign_pin is not None and digest != campaign_pin)
                or files != metadata.keys() | artifacts.keys()):
            raise ConfigurationError("Campaign differs from the retained digest")
        artifacts["campaign.json"] = (len(raw), digest)
        original = _checked_inventory(output, source[-1].fd, metadata, artifacts)
        if grant is None:
            if volume_pin is None:
                raise ConfigurationError("Inspection requires a pinned volume")
            expected = {name: (len(data), _digest(data)) for name, data in metadata.items()}
            expected.update(artifacts)
            snapshot, retained = _inspect_destination(destination, target[-1].fd, expected)
            if _checked_inventory(output, source[-1].fd, metadata, artifacts) != original:
                raise ConfigurationError("Source inventory changed during inspection")
            if _inspect_destination(destination, target[-1].fd, expected) != (snapshot, retained):
                raise ConfigurationError("Interrupted publication changed during inspection")
            check_volume()
            # The final device lookup can block after both content passes have finished.
            original.recheck(source[-1].fd)
            retained.recheck(target[-1].fd)
            for chain in (source, bundles, target):
                boot._check_chain(chain)
            return {
                "schema_version": 1, "ok": True, "execution_allowed": False, "campaign_verified": False,
                "leases_acquired": True, "worker_exit_confirmed": None, "publication_confirmed": False,
                "kind": "shared" if shared else "standalone", "plan_sha256": plan_pin,
                "records_sha256": records, "expected_campaign_sha256": digest,
                "inventory_sha256": retained.digest(target[-1].initial, volume=volume_pin, campaign=digest,
                                                    records=records, plan=plan_pin),
                "report_set_sha256": retained.report_set_digest(expected, campaign=digest, records=records, plan=plan_pin),
                "destination_volume_sha256": volume_pin, **snapshot,
            }
        for chain in (source, bundles, target):
            boot._check_chain(chain)

        check_volume()
        grant()
        boot._check_chain(target)
        for name, content in metadata.items():
            install(destination / name, content)

        def write(path: Path, content: bytes) -> None:
            if artifacts[path.name] != (len(content), _digest(content)):
                raise ConfigurationError("Report changed after validation")
            install(path, content)

        # Reopen destination records and independently check the installed reports
        # against the bundles before committing the final index.
        for emit in (write, _verify_report):
            rebuilt, names = assemble(destination, evidence, bundles[-1].fd, plan, emit)
            if names != files or canonical_json(rebuilt) != raw:
                raise ConfigurationError("Campaign changed during reconstruction")
            _inventory(target[-1].fd, files)
        if _checked_inventory(output, source[-1].fd, metadata, artifacts) != original:
            raise ConfigurationError("Source inventory changed during reconstruction")
        boot._check_chain(source)
        boot._check_chain(bundles)
        install(destination / "campaign.json", raw)
        _inventory(target[-1].fd, files | {"campaign.json"})
        boot._check_chain(target, exact_private=False)
        check_volume()
        return {
            "schema_version": 1, "ok": True, "execution_allowed": False,
            "kind": "shared" if shared else "standalone", "plan_sha256": plan_pin,
            "campaign_sha256": digest, "records_sha256": records,
            "comparison_count": len(index["comparisons"]), "session_count": len(rows),
            "source_staging_file": original.staging_bytes is not None,
            **({"destination_volume_sha256": volume_pin} if volume_pin is not None else {}),
        }


def rebuild_campaign(output: Path, evidence: Path, destination: Path, plan_sha256: str, *,
                     records_sha256: str | None = None, campaign_sha256: str | None = None,
                     destination_mount: Path | None = None, destination_volume_sha256: str | None = None,
                     timeout: int = DEFAULT_TIMEOUT) -> dict:
    """Check independent pins before granting a bounded worker permission to publish."""
    return _supervise(output, evidence, destination, plan_sha256, records_sha256, campaign_sha256,
                      destination_mount, destination_volume_sha256, timeout, publish=True)


def inspect_rebuild(output: Path, evidence: Path, destination: Path, plan_sha256: str, *,
                    destination_mount: Path, destination_volume_sha256: str,
                    records_sha256: str | None = None, campaign_sha256: str | None = None,
                    inventory_sha256: str | None = None, report_set_sha256: str | None = None,
                    timeout: int = DEFAULT_TIMEOUT) -> dict:
    """Check the returned volume and surviving files under all three leases without writing."""
    if inventory_sha256 is not None and (type(inventory_sha256) is not str or not _DIGEST.fullmatch(inventory_sha256)):
        raise ConfigurationError("Supply a valid retained inventory digest")
    if report_set_sha256 is not None and (type(report_set_sha256) is not str or not _DIGEST.fullmatch(report_set_sha256)):
        raise ConfigurationError("Supply a valid retained report set digest")
    result = _supervise(output, evidence, destination, plan_sha256, records_sha256, campaign_sha256,
                        destination_mount, destination_volume_sha256, timeout, publish=False)
    if inventory_sha256 is not None and result["inventory_sha256"] != inventory_sha256:
        raise ConfigurationError("Rebuild inventory differs from the retained inspection. Preserve the destination")
    if report_set_sha256 is not None and result["report_set_sha256"] != report_set_sha256:
        raise ConfigurationError("Rebuild report set differs from the retained inspection. Preserve the destination")
    return result


def _supervise(output: Path, evidence: Path, destination: Path, plan_sha256: str,
               records_sha256: str | None, campaign_sha256: str | None, destination_mount: Path | None,
               destination_volume_sha256: str | None, timeout: int, *, publish: bool) -> dict:
    if sys.platform != "linux" or not os.geteuid():
        raise ConfigurationError("Campaign reconstruction requires an unprivileged Linux operator")
    if (not publish or destination_volume_sha256 is not None) and (
            destination_mount is None or type(destination_volume_sha256) is not str
            or not _DIGEST.fullmatch(destination_volume_sha256)):
        raise ConfigurationError("Supply the destination mount and a valid volume digest together")
    if ((records_sha256 is None) == (campaign_sha256 is None)
            or any(type(pin) is not str or not _DIGEST.fullmatch(pin)
                   for pin in (plan_sha256, records_sha256 if records_sha256 is not None else campaign_sha256))):
        raise ConfigurationError("Supply the plan digest and exactly one export or campaign digest")

    def worker(grant: Grant) -> dict:
        writing = False

        def authorize() -> None:
            nonlocal writing
            grant()
            writing = True

        try:
            return _rebuild(authorize if publish else None, private_path(output, "reports"), private_path(evidence, "evidence"),
                            private_path(destination, "destination"), plan_sha256, records_sha256, campaign_sha256,
                            destination_mount, destination_volume_sha256, deadline)
        except (*_ERRORS, AttributeError) as exc:
            if writing:
                raise ConfigurationError("Publication unconfirmed. Preserve the destination and verify it before reuse") from None
            if isinstance(exc, (_DestinationMountError, VolumeIdentityError)):
                raise
            if isinstance(exc, BlockingIOError):
                raise ConfigurationError("Campaign directories are busy") from None
            if not publish:
                raise ConfigurationError("Cannot inspect rebuild. Check pins, evidence and retained files") from None
            raise ConfigurationError("Cannot rebuild campaign. Check pins, complete records and separate private directories") from None

    try:
        deadline = Deadline(timeout, timeout)
        return deadline.report(deadline.run(worker, writable=publish))
    except OSError:
        if not publish:
            raise ConfigurationError("Rebuild inspection supervision failed") from None
        raise ConfigurationError("Campaign supervision failed. Check the destination before retrying") from None
