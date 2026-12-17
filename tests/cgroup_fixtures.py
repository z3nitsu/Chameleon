# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthetic kernel records for profiled native workload tests."""

from copy import deepcopy
from dataclasses import replace


def namespace_sample(sample, namespaces=None):
    """Add the observer's two distinct nsfs identities to a memory sample."""
    if namespaces is None:
        namespaces = {"pid": {"device": 4, "inode": 1}, "time": {"device": 4, "inode": 2}}
    return {**sample, "schema_version": 4, "observer_namespaces": deepcopy(namespaces)}


def with_observer_namespaces(workload, namespaces=None):
    return replace(workload, **{
        phase: namespace_sample(getattr(workload, phase), namespaces)
        for phase in ("before", "admitted", "retired")
    })


def memory_sample(sample, *, limit=1048576, events=(0, 0, 0, 0, 0)):
    """Add a stable leaf limit and ordered local event counts to a PID sample."""
    names = ("low", "high", "max", "oom", "oom_kill")
    maximum = "max\n" if limit is None else f"{limit}\n"
    raw = {
        **sample["raw"], "memory.max.before": maximum, "memory.max.after": maximum,
        "memory.events.local": "".join(f"{name} {count}\n" for name, count in zip(names, events, strict=True)),
    }
    return {**sample, "schema_version": 3, "raw": raw}


def with_memory_control(workload, *, limit=1048576, events=(0, 0, 0, 0, 0)):
    """Record the requested deltas between paused admission and retirement."""
    return replace(
        workload, before=memory_sample(workload.before, limit=limit),
        admitted=memory_sample(workload.admitted, limit=limit),
        retired=memory_sample(workload.retired, limit=limit, events=events),
    )
