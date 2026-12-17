# SPDX-License-Identifier: GPL-3.0-or-later
"""Read and check a dedicated Linux namespace's native nftables listing."""

from __future__ import annotations

import os
import selectors
import stat
import subprocess
import sys
from dataclasses import dataclass
from time import monotonic

from .host_link_identity import HostLinkIdentityError, PinnedNetworkNamespace, link_query_deadline
from .link_firewall import MAX_FIREWALL_JSON_BYTES, LinkFirewallError, LinkFirewallFacts, inspect_link_firewall
from .link_topology import LinkTopologyPolicy, NetworkNamespaceIdentity

_NFT = ("/usr/sbin/nft", "--json", "--handle", "list", "ruleset")
_COMMAND_TIMEOUT = 2.0
_REAP_TIMEOUT = 0.25
_READ_BYTES = 8192


class LinkFirewallObservationError(LinkFirewallError):
    """The native ruleset observation was unavailable or failed verification."""


@dataclass(frozen=True, slots=True)
class LinkFirewallObservation:
    """Firewall facts checked from one listing in the enrolled namespace."""

    namespace: NetworkNamespaceIdentity
    facts: LinkFirewallFacts


def _nft_identity() -> tuple[int, ...]:
    # Only the installed, root-controlled system executable is accepted.
    for directory in ("/", "/usr", "/usr/sbin"):
        info = os.stat(directory, follow_symlinks=False)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise LinkFirewallObservationError("The fixed nftables executable directory is outside the trusted profile")
    info = os.stat(_NFT[0], follow_symlinks=False)
    if (
        not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_size <= 0 or not info.st_mode & stat.S_IXUSR
        or info.st_mode & (0o022 | stat.S_ISUID | stat.S_ISGID)
    ):
        raise LinkFirewallObservationError("The fixed nftables executable is outside the trusted profile")
    return info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _remaining(deadline: float) -> float:
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise LinkFirewallObservationError("The nftables listing timed out")
    return remaining


def _read_ruleset(deadline: float) -> bytes:
    with selectors.DefaultSelector() as selector:
        _remaining(deadline)
        process = subprocess.Popen(
            _NFT, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            cwd="/", env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"}, close_fds=True, bufsize=0,
        )
        try:
            stdout, stderr = process.stdout, process.stderr
            if stdout is None or stderr is None:
                raise LinkFirewallObservationError("The nftables output pipes are unavailable")
            selector.register(stdout, selectors.EVENT_READ)
            selector.register(stderr, selectors.EVENT_READ)
            open_pipes = 2
            output = bytearray()
            while open_pipes:
                events = selector.select(_remaining(deadline))
                if not events:
                    raise LinkFirewallObservationError("The nftables listing timed out")
                for key, _ in events:
                    _remaining(deadline)
                    if key.fileobj is stderr:
                        if os.read(key.fd, 1):
                            raise LinkFirewallObservationError("The nftables listing reported diagnostics")
                        selector.unregister(stderr)
                        open_pipes -= 1
                        continue
                    chunk = os.read(key.fd, min(_READ_BYTES, MAX_FIREWALL_JSON_BYTES + 1 - len(output)))
                    if not chunk:
                        selector.unregister(stdout)
                        open_pipes -= 1
                        continue
                    output.extend(chunk)
                    if len(output) > MAX_FIREWALL_JSON_BYTES:
                        raise LinkFirewallObservationError("The nftables listing exceeded the byte limit")
            if process.wait(timeout=_remaining(deadline)) != 0:
                raise LinkFirewallObservationError("The nftables listing did not succeed")
            _remaining(deadline)
            return bytes(output)
        except subprocess.TimeoutExpired:
            raise LinkFirewallObservationError("The nftables listing timed out") from None
        finally:
            try:
                if process.poll() is None:
                    process.kill()
                    try:
                        process.wait(timeout=_REAP_TIMEOUT)
                    except subprocess.TimeoutExpired:
                        raise LinkFirewallObservationError("Could not reap the stopped nftables query") from None
            finally:
                for stream in (process.stdout, process.stderr):
                    if stream is not None:
                        stream.close()


def read_link_firewall_observation(
    policy: LinkTopologyPolicy, *, namespace: PinnedNetworkNamespace, operator_authorized: bool,
    deadline: float | None = None,
) -> LinkFirewallObservation:
    """Check a full native ruleset in the operator-enrolled dedicated namespace.

    Authorization covers the complete nftables listing and possible kernel
    module activation during Netfilter socket creation or the ruleset request.
    The child inherits the calling thread's namespace. The kernel checks
    CAP_NET_ADMIN in the network namespace's owning user namespace. Writer
    exclusion, collector readiness, and admission require independent checks.
    """
    if operator_authorized is not True:
        raise LinkFirewallObservationError("Explicit operator authorization is required for the full nftables listing")
    if type(policy) is not LinkTopologyPolicy or type(namespace) is not PinnedNetworkNamespace:
        raise LinkFirewallObservationError("A topology policy and pinned calling network namespace are required")
    if namespace.identity != policy.namespace:
        raise LinkFirewallObservationError("The pinned network namespace differs from firewall enrollment")
    if sys.platform != "linux":
        raise LinkFirewallObservationError("Native nftables observation requires Linux")

    try:
        executable = _nft_identity()
        namespace.recheck()
        raw = _read_ruleset(link_query_deadline(deadline, _COMMAND_TIMEOUT))
        namespace.recheck()
        if _nft_identity() != executable:
            raise LinkFirewallObservationError("The fixed nftables executable changed during the listing")
    except HostLinkIdentityError as exc:
        raise LinkFirewallObservationError(str(exc)) from None
    except OSError:
        raise LinkFirewallObservationError("The native nftables listing is unavailable") from None
    try:
        # The enrolled pair owns the whole namespace, including IP-family tables.
        facts = inspect_link_firewall(policy.link, ruleset_json=raw, exclusive=True)
    except LinkFirewallError as exc:
        raise LinkFirewallObservationError(str(exc)) from None
    return LinkFirewallObservation(namespace.identity, facts)
