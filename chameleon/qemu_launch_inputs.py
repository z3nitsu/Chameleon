# SPDX-License-Identifier: GPL-3.0-or-later
"""Pin the enrolled boot inputs for host-side descriptor-based QEMU launch."""

from collections.abc import Iterator
from contextlib import contextmanager
from math import inf

from .boot_artifacts import BootArtifactError, BootArtifactsPolicy, BootArtifactsReceipt, _open_boot_artifacts
from .controller import Budget


@contextmanager
def open_qemu_boot_inputs(
    policy: BootArtifactsPolicy, budget: Budget,
) -> Iterator[tuple[int, int, BootArtifactsReceipt]]:
    """Hold the pinned kernel and initrd FDs through an enrolled QEMU launch.

    The launch caller excludes concurrent writers with authority over these
    inodes. Only the held descriptors should be used to consume the files.
    """
    if type(policy) is not BootArtifactsPolicy:
        raise BootArtifactError("QEMU boot input pinning requires an exact enrolled policy")
    if type(budget) is not Budget or type(budget.deadline) not in (int, float) or not -inf < budget.deadline < inf:
        raise BootArtifactError("QEMU boot input pinning requires a finite deadline")
    budget.check()
    with _open_boot_artifacts(policy, None, check_budget=budget.check) as pinned:
        yield pinned
