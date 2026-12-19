# SPDX-License-Identifier: GPL-3.0-or-later
"""Conservative admission estimates for concurrent diskless application guests."""

import os
from pathlib import Path
import re
import sys

from .application_guest import MEMORY_MIB
from .config import ConfigurationError

MAX_GUESTS = 16
# Leave half of available memory free after accounting for images and QEMU.
_MEMORY_PER_GUEST = (MEMORY_MIB + 128) * 1024**2
# Controller and service workers, QEMU, vCPU and auxiliary QEMU threads.
_TASKS_PER_GUEST = 12
_PROC = Path("/proc")
_CGROUP = Path("/sys/fs/cgroup")


def _membership() -> Path:
    paths = []
    for line in (_PROC / "self/cgroup").read_text().splitlines():
        hierarchy, controllers, path = line.split(":", 2)
        if hierarchy == "0" and controllers == "":
            if not path.startswith("/") or path.startswith("//") or ".." in Path(path).parts:
                raise ValueError
            paths.append(Path(path[1:]))
        elif {"cpu", "memory", "pids"}.intersection(controllers.split(",")):
            raise ConfigurationError("Shared guest capacity requires visible cgroup v2 resource controls")
    relative, = paths
    return relative


def _counter(path: Path) -> int | None:
    raw = path.read_text().strip()
    if raw == "max":
        return None
    if not re.fullmatch("[0-9]{1,20}", raw):
        raise ValueError
    return int(raw)


def _cpu_millicores(directory: Path) -> int | None:
    try:
        raw = (directory / "cpu.max").read_text()
    except FileNotFoundError:
        # The root and levels without CPU control may have no cpu.max.
        return None
    match = re.fullmatch(r"(max|[1-9][0-9]{0,19})[ \t]+([1-9][0-9]{0,19})\n?", raw)
    if not match:
        raise ValueError
    quota, period = match.groups()
    return None if quota == "max" else int(quota) * 1000 // int(period)


def _remaining(directory: Path, controller: str) -> int | None:
    current = directory / (controller + ".current")
    limits = [directory / (controller + ".max")]
    if controller == "memory":
        limits.append(directory / "memory.high")
    # A parent can enforce limits even when this controller is disabled at the leaf.
    try:
        usage = _counter(current)
    except FileNotFoundError:
        if any(p.exists() for p in limits):
            raise ValueError
        return None
    if usage is None:
        raise ValueError
    values = [_counter(p) for p in limits]
    finite = [value for value in values if value is not None]
    return max(0, min(finite) - usage) if finite else None


def shared_capacity() -> dict:
    """Read only visible constraints. No resource is reserved by an observation."""
    if sys.platform != "linux":
        raise ConfigurationError("Shared guest capacity requires Linux")
    try:
        meminfo = (_PROC / "meminfo").read_text()
        available, = re.findall(r"^MemAvailable:[ \t]+([0-9]+)[ \t]+kB$", meminfo, re.MULTILINE)
        host = int(available) * 1024
        relative = _membership()
        affinity = len(os.sched_getaffinity(0))
        if not affinity:
            raise ValueError
        memory, tasks, quotas = [], [], []
        for level in (relative, *relative.parents):
            directory = _CGROUP / level
            if not (directory / "cgroup.controllers").is_file():
                raise ValueError
            quota = _cpu_millicores(directory)
            if quota is not None:
                quotas.append(quota)
            for name, samples in (("memory", memory), ("pids", tasks)):
                remaining = _remaining(directory, name)
                if remaining is not None:
                    samples.append(remaining)
        if _membership() != relative:
            raise ValueError
    except (AttributeError, OSError, ValueError) as exc:
        raise ConfigurationError("Could not verify visible shared guest resource limits") from exc

    usable = min([host, *memory]) // 2
    quota = min(quotas, default=None)
    cpu_limit = affinity if quota is None else min(affinity, quota // 1000)
    maximum = min(MAX_GUESTS, cpu_limit, usable // _MEMORY_PER_GUEST)
    if tasks:
        maximum = min(maximum, min(tasks) // _TASKS_PER_GUEST)
    return {
        "ok": True, "execution_allowed": False, "version": 1,
        "host_available_bytes": host, "cgroup_remaining_bytes": min(memory, default=None),
        "cgroup_remaining_tasks": min(tasks, default=None),
        "cpu_affinity_count": affinity, "cpu_quota_millicores": quota,
        "cpu_guest_limit": cpu_limit,
        "memory_budget_bytes": usable, "bytes_per_guest": _MEMORY_PER_GUEST,
        "tasks_per_guest": _TASKS_PER_GUEST, "group_limit": MAX_GUESTS,
        "estimated_max_guests": maximum,
    }


def check_capacity(count: int) -> None:
    sample = shared_capacity()
    if count > sample["estimated_max_guests"]:
        raise ConfigurationError(
            f"Insufficient CPU, memory or task headroom for {count} concurrent guests "
            f"(estimated maximum {sample['estimated_max_guests']}). Check application capacity."
        )
