# SPDX-License-Identifier: GPL-3.0-or-later
"""Bound restore, paused startup and stop for the dedicated Blackout lab."""

from __future__ import annotations

import math
import os
import selectors
import subprocess
import sys
from collections.abc import Callable
from functools import partial
from time import monotonic
from typing import TypeVar

from .controller import Budget
from .storage import Qcow2Metadata, StoragePolicy, StorageReceipt, inspect_storage
from .virtualization import (
    LabBinding,
    PausedPreflight,
    PausedPreflightReceipt,
    PreflightError,
    PreflightReceipt,
    StaticPreflight,
    _matches_current_snapshot,
)

_VIRSH = ("/usr/bin/virsh", "--connect", "qemu:///system", "--no-pkttyagent", "--quiet")
_READ_VIRSH = ("/usr/bin/virsh", "--connect", "qemu:///system", "--readonly", "--no-pkttyagent", "--quiet")
_MAX_COMMAND_BYTES = 8192
_POLL_SECONDS = 0.05
_REAP_SECONDS = 0.1

T = TypeVar("T")
CommandRunner = Callable[[tuple[str, ...], int, Budget], bytes]
StorageInspector = Callable[[LabBinding, StoragePolicy], StorageReceipt]


class LibvirtControlError(PreflightError):
    """The bound lab does not establish the required transition or postcondition."""


class BoundLibvirtControl:
    """Operate one disposable domain under the caller's durable controller lease.

    The caller must hold exclusive lab mutation authority, keep the enrolled
    deployment stable, and record mutation intent durably before calling. An
    interrupted virsh client cannot cancel an in-flight libvirt RPC. After an
    unverified mutation, this instance remains latched. Replacing it requires
    independent reconciliation of earlier requests while the lab stays quarantined.
    The paused result is structural evidence and grants no execution authority.
    """

    def __init__(
        self,
        binding: LabBinding,
        policy: StoragePolicy,
        *,
        runner: CommandRunner | None = None,
        storage_inspector: StorageInspector | None = None,
    ) -> None:
        if policy.lab_binding_sha256 != binding.sha256:
            raise LibvirtControlError("Storage policy belongs to a different lab binding")
        self._binding = binding
        self._policy = policy
        self._runner = _run_virsh if runner is None else runner
        self._inspect_storage = inspect_storage if storage_inspector is None else storage_inspector
        self._unverified_mutation: str | None = None
        self._restored: tuple[str, Qcow2Metadata] | None = None

    @property
    def requires_reconciliation(self) -> bool:
        return self._unverified_mutation is not None

    def inspect_idle(self, budget: Budget) -> StorageReceipt:
        """Read the enrolled off-domain definition, current snapshot and disk."""
        self._begin(budget)
        return self._offline_storage(budget)

    def restore_offline(self, budget: Budget, *, expected_qcow2: Qcow2Metadata | None = None) -> StorageReceipt:
        """Restore only the named internal snapshot of the verified off domain."""
        self._restored = None
        self._begin(budget)
        prior = self._offline_storage(budget)
        if expected_qcow2 is not None and prior.qcow2 != expected_qcow2:
            raise LibvirtControlError("The enrolled QCOW2 snapshot metadata changed before restore")

        def verify(current_budget: Budget) -> StorageReceipt:
            after = self._offline_storage(current_budget)
            if after.qcow2 != prior.qcow2:
                raise LibvirtControlError("The enrolled QCOW2 snapshot metadata changed during restore")
            return after

        restored = self._change(
            ("snapshot-revert", self._binding.domain_uuid, self._binding.snapshot_name), budget, verify,
        )
        self._restored = budget.run_id, restored.qcow2
        return restored

    def start_paused(self, budget: Budget) -> PausedPreflightReceipt:
        """Consume one verified same-run restore and start the reviewed domain paused."""
        restored, self._restored = self._restored, None
        self._begin(budget)
        if restored is None or restored[0] != budget.run_id:
            raise LibvirtControlError("Paused start requires a verified restore for this run on this adapter")
        if self._offline_storage(budget).qcow2 != restored[1]:
            raise LibvirtControlError("The enrolled QCOW2 metadata changed after the verified restore")
        return self._change(("start", "--domain", self._binding.domain_uuid, "--paused"), budget, self._paused)

    def stop_paused(self, budget: Budget) -> PreflightReceipt:
        """Accept verified idle state or stop one positively verified paused domain."""
        self._restored = None
        self._begin(budget)
        state = self._read(("domstate", "--domain", self._binding.domain_uuid), budget).strip()
        if state == b"shut off":
            return self._static(budget)
        if state != b"paused":
            raise LibvirtControlError("The bound domain is neither off nor in the supported paused state")
        # A changed current marker must not prevent stopping an otherwise
        # verified paused guest. The idle postcondition still requires it.
        preflight = PausedPreflight(partial(self._invoke, budget=budget))
        self._domain_check(preflight._inspect_paused, budget)
        return self._change(("destroy", self._binding.domain_uuid), budget, self._static)

    def _begin(self, budget: Budget) -> None:
        if self.requires_reconciliation:
            raise LibvirtControlError("A prior libvirt mutation requires independent reconciliation")
        if not math.isfinite(budget.deadline):
            raise LibvirtControlError("The libvirt operation requires a finite monotonic deadline")
        budget.check()

    def _static(self, budget: Budget) -> PreflightReceipt:
        preflight = StaticPreflight(partial(self._invoke, budget=budget))
        return self._domain_check(preflight.check, budget)

    def _paused(self, budget: Budget) -> PausedPreflightReceipt:
        preflight = PausedPreflight(partial(self._invoke, budget=budget))
        return self._domain_check(preflight.check, budget)

    def _domain_check(self, check: Callable[[LabBinding], T], budget: Budget) -> T:
        budget.check()
        try:
            receipt = check(self._binding)
        except PreflightError:
            # The preflight also wraps driver errors. Preserve an elapsed
            # controller deadline rather than relabeling it as a bad definition.
            budget.check()
            raise
        budget.check()
        return receipt

    def _offline_storage(self, budget: Budget) -> StorageReceipt:
        # snapshot-dumpxml selects by name and can still return the enrolled
        # bytes when the provider points at a different current snapshot.
        preflight = StaticPreflight(partial(self._invoke, budget=budget))
        self._check_current_snapshot(budget)
        self._domain_check(preflight._inspect_inactive, budget)
        try:
            receipt = self._inspect_storage(self._binding, self._policy)
        except PreflightError:
            budget.check()
            raise
        budget.check()
        if (
            receipt.lab_binding_sha256 != self._policy.lab_binding_sha256
            or receipt.disk_path != self._binding.disk_path
            or receipt.filesystem_device != self._policy.filesystem_device
            or receipt.inode != self._policy.inode
            or receipt.owner_uid != self._policy.owner_uid
        ):
            raise LibvirtControlError("Offline storage inspection did not confirm the enrolled disk identity")
        self._domain_check(preflight._inspect_inactive, budget)
        self._check_current_snapshot(budget)
        return receipt

    def _check_current_snapshot(self, budget: Budget) -> None:
        current = self._read(("snapshot-current", "--domain", self._binding.domain_uuid, "--name"), budget)
        if not _matches_current_snapshot(self._binding, current):
            raise LibvirtControlError("Libvirt did not report the bound snapshot as current")

    def _read(self, args: tuple[str, ...], budget: Budget) -> bytes:
        return self._invoke((*_READ_VIRSH, *args), _MAX_COMMAND_BYTES, budget)

    def _change(self, args: tuple[str, ...], budget: Budget, verify: Callable[[Budget], T]) -> T:
        budget.check()
        self._unverified_mutation = args[0]
        self._invoke((*_VIRSH, *args), _MAX_COMMAND_BYTES, budget)
        result = verify(budget)
        budget.check()
        self._unverified_mutation = None
        return result

    def _invoke(self, argv: tuple[str, ...], limit: int, budget: Budget) -> bytes:
        budget.check()
        try:
            output = self._runner(argv, limit, budget)
        except TimeoutError:
            raise
        except (OSError, subprocess.SubprocessError):
            budget.check()
            raise LibvirtControlError("Could not complete a bound local virsh command") from None
        budget.check()
        if not isinstance(output, bytes) or len(output) > limit:
            raise LibvirtControlError("A bound local virsh command returned invalid or oversized output")
        return output


def _poll_budget(budget: Budget) -> float:
    budget.check()
    return max(0, min(_POLL_SECONDS, budget.deadline - monotonic()))


def _run_virsh(argv: tuple[str, ...], limit: int, budget: Budget, *, pass_fds: tuple[int, ...] = ()) -> bytes:
    if sys.platform != "linux":
        raise LibvirtControlError("Bound libvirt control requires the Linux lab host")
    budget.check()
    inherited = {"pass_fds": pass_fds} if pass_fds else {}
    with selectors.DefaultSelector() as selector:
        process = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            cwd="/",
            env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"},
            **inherited,
        )
        assert process.stdout is not None
        try:
            output = bytearray()
            selector.register(process.stdout, selectors.EVENT_READ)
            while True:
                if not selector.select(_poll_budget(budget)):
                    continue
                chunk = os.read(process.stdout.fileno(), min(8192, limit + 1 - len(output)))
                if not chunk:
                    break
                output.extend(chunk)
                if len(output) > limit:
                    raise LibvirtControlError("A bound local virsh command exceeded its output limit")

            while process.poll() is None:
                try:
                    process.wait(timeout=_poll_budget(budget))
                except subprocess.TimeoutExpired:
                    continue
            budget.check()
            if process.returncode != 0:
                raise LibvirtControlError("A bound local virsh command did not succeed")
            return bytes(output)
        finally:
            try:
                if process.poll() is None:
                    process.kill()
                    try:
                        process.wait(timeout=_REAP_SECONDS)
                    except subprocess.TimeoutExpired:
                        # Even SIGKILL can wait on kernel I/O. Keep the caller's
                        # recovery path bounded without claiming the RPC stopped.
                        pass
            finally:
                process.stdout.close()
