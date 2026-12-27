# SPDX-License-Identifier: GPL-3.0-or-later
"""Project process generations and file activity from one verified, stored event stream."""

from collections import defaultdict
from dataclasses import dataclass, field

from .events import Collector, Event, FileActivity, ProcessExit, ProcessStart
from .evidence_manifest import MAX_EVENTS, SYSMON_COLLECTOR, _SHA256, experiment_id as check_experiment_id


MAX_PROCESS_PAGE = 64


@dataclass(slots=True)
class _Node:
    start: Event | None
    exit: Event | None
    parent_status: str
    lifetime_status: str
    parent_event_id: str | None = None
    children: list[int] = field(default_factory=list)

    def to_dict(self, depth: int) -> dict[str, object]:
        return {
            "start": self.start.to_dict() if self.start is not None else None,
            "exit": self.exit.to_dict() if self.exit is not None else None,
            "parent_event_id": self.parent_event_id, "parent_status": self.parent_status,
            "lifetime_status": self.lifetime_status, "depth": depth, "child_count": len(self.children),
        }


@dataclass(slots=True)
class _Source:
    sequence: int = 0
    active: dict[int, _Node] = field(default_factory=dict)

    def advance(self, event: Event) -> None:
        sequence = event.source_sequence
        if sequence <= self.sequence:
            raise ValueError("Process observations require increasing source sequences")
        # Each selected Sysmon record independently names the same verified process GUID.
        if self.sequence and sequence != self.sequence + 1 and event.collector != SYSMON_COLLECTOR:
            for node in self.active.values():
                if node.lifetime_status == "no-exit":
                    node.lifetime_status = "gap"
            self.active.clear()
        self.sequence = sequence

    def parent(self, start: ProcessStart) -> tuple[str, _Node | None]:
        if start.parent_pid == 0:
            return "reported-zero", None
        if start.parent_pid == start.pid:
            return "self", None
        return self.lookup(start.parent_pid)

    def lookup(self, pid: int | None) -> tuple[str, _Node | None]:
        if pid is None:
            return "unreported", None
        candidate = self.active.get(pid)
        if candidate is None:
            return "unresolved", None
        if candidate.lifetime_status == "ambiguous":
            return "ambiguous", None
        return "linked", candidate


@dataclass(slots=True)
class _FilePage:
    after: int
    end: int
    count: int = 0
    records: list[dict[str, object]] = field(default_factory=list)

    def observe(self, event: Event, source: _Source, pid: int | None) -> None:
        if self.after <= self.count < self.end:
            # Resolve at the operation. A subsequent PID conflict cannot
            # invalidate a link already observed in an unambiguous prefix.
            status, node = source.lookup(pid)
            self.records.append({
                "event": event.to_dict(), "attribution": status,
                "process_start": node.start.to_dict() if node and node.start else None,
            })
        self.count += 1


def _forest(
    events: tuple[Event, ...], experiment_id: str, *, files: _FilePage | None = None,
) -> tuple[list[_Node], list[int]]:
    sources: defaultdict[Collector, _Source] = defaultdict(_Source)
    identities: set[str] = set()
    nodes: list[_Node] = []
    roots: list[int] = []
    for event in events:
        if type(event) is not Event or event.experiment_id != experiment_id or event.event_id in identities:
            raise ValueError("Process observations require distinct events from the selected experiment")
        identities.add(event.event_id)
        source = sources[event.collector]
        source.advance(event)
        payload = event.payload
        if isinstance(payload, ProcessStart):
            status, parent = source.parent(payload)
            node = _Node(event, None, status, "no-exit")
            prior = source.active.get(payload.pid)
            if prior is not None:
                # Previously established edges remain valid. Subsequent references
                # cannot select either generation until an exit or sequence gap.
                prior.lifetime_status = node.lifetime_status = "ambiguous"
            source.active[payload.pid] = node
            if parent is not None:
                assert parent.start is not None
                node.parent_event_id = parent.start.event_id
                parent.children.append(len(nodes))
            else:
                roots.append(len(nodes))
            nodes.append(node)
        elif isinstance(payload, ProcessExit):
            prior = source.active.pop(payload.pid, None)
            if prior is None or prior.lifetime_status == "ambiguous":
                roots.append(len(nodes))
                nodes.append(_Node(None, event, "no-start", "no-start" if prior is None else "ambiguous"))
            else:
                prior.exit = event
                prior.lifetime_status = "exited"
        elif files is not None and isinstance(payload, FileActivity):
            files.observe(event, source, payload.pid)
    return nodes, roots


def _check_page(events: tuple[Event, ...], experiment_id: str, manifest_sha256: str, after: int, limit: int) -> None:
    check_experiment_id(experiment_id)
    if type(manifest_sha256) is not str or not _SHA256.fullmatch(manifest_sha256):
        raise ValueError("Process observations require a canonical manifest SHA-256")
    if type(events) is not tuple or len(events) > MAX_EVENTS:
        raise ValueError("Process observations require a bounded event tuple")
    if type(after) is not int or not 0 <= after <= MAX_EVENTS:
        raise ValueError("Process cursor exceeds the event bound")
    if type(limit) is not int or not 1 <= limit <= MAX_PROCESS_PAGE:
        raise ValueError("Process page size exceeds the page bound")


def file_activity_page(
    events: tuple[Event, ...], *, experiment_id: str, manifest_sha256: str,
    after: int = 0, limit: int = MAX_PROCESS_PAGE,
) -> dict[str, object]:
    """Page verified file observations in stored order, resolving PIDs across the entire stream.

    Paths retain their recorded spelling. A shared path does not establish
    file identity, and an empty page makes no assertion about coverage.
    """
    _check_page(events, experiment_id, manifest_sha256, after, limit)
    files = _FilePage(after, after + limit)
    _forest(events, experiment_id, files=files)
    return {
        "schema_version": 1, "scope": "file-activity", "experiment_id": experiment_id,
        "manifest_sha256": manifest_sha256, "matching_count": files.count, "start_index": after,
        "next_cursor": files.end if files.end < files.count else None, "records": files.records,
    }


def process_tree_page(
    events: tuple[Event, ...], *, experiment_id: str, manifest_sha256: str,
    after: int = 0, limit: int = MAX_PROCESS_PAGE,
) -> dict[str, object]:
    """Page a verified run in preorder, preserving stored order among siblings.

    The caller verifies the full event stream against the supplied manifest pin.
    Links describe observed starts within one continuous collector version.
    A missing start or exit establishes neither absence nor continued execution.
    """
    _check_page(events, experiment_id, manifest_sha256, after, limit)
    nodes, roots = _forest(events, experiment_id)
    end = after + limit
    page = []
    stack = [(index, 0) for index in reversed(roots)]
    position = 0
    while stack and position < end:
        index, depth = stack.pop()
        node = nodes[index]
        if position >= after:
            page.append(node.to_dict(depth))
        stack.extend((child, depth + 1) for child in reversed(node.children))
        position += 1
    return {
        "schema_version": 1, "scope": "process-tree", "experiment_id": experiment_id,
        "manifest_sha256": manifest_sha256, "matching_count": len(nodes), "start_index": after,
        "next_cursor": end if end < len(nodes) else None, "nodes": page,
    }
