# SPDX-License-Identifier: GPL-3.0-or-later
"""Script native guard observations against the real batch journal."""

from chameleon.qemu_batch_journal import BatchOperation
from chameleon.qemu_guard_identity import QemuGuardIdentity
from chameleon.qemu_native_launcher import NativeQemuExit


def record_guarded_start(journal, owner, generation, network):
    intent = journal.begin(owner, BatchOperation.START_PAUSED)
    journal.claim_start_dispatch(intent, native_guard_required=True, native_namespace=network)
    guard = QemuGuardIdentity(
        pid=generation.pid, boot_id=network.boot_id, start_ticks=generation.start_ticks,
        process_device=17, process_inode=generation.pid, pid_namespace_device=4, pid_namespace_inode=906,
        time_namespace_device=4, time_namespace_inode=907, proc_mount_device=17, proc_mount_inode=1,
        pidfd_device=28, pidfd_inode=generation.pid,
    )
    journal.record_native_guard(intent, identity=guard, argv_sha256=generation.argv_sha256)
    journal.acknowledge(intent, generation=generation)


def start_scripted_roster(journal, run_id, network, exits):
    owners = journal.reserve(run_id, network.boot_id, native_guard_required=True, native_namespace=network)
    by_member = {owner.member: owner for owner in owners}
    roster = tuple(NativeQemuExit(by_member[entry.owner.member], entry.generation) for entry in exits)
    for entry in roster:
        record_guarded_start(journal, entry.owner, entry.generation, network)
    for entry in roster:
        journal.acknowledge(journal.begin(entry.owner, BatchOperation.RESUME, native_namespace=network))
    return roster
