# SPDX-License-Identifier: GPL-3.0-or-later

import stat
import unittest
from dataclasses import replace
from hashlib import sha256
from selectors import EVENT_READ, SelectorKey
from subprocess import DEVNULL, PIPE, TimeoutExpired
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, call, patch

from chameleon.host_link_identity import HostLinkIdentityError, PinnedNetworkNamespace
from chameleon.link_firewall import MAX_FIREWALL_JSON_BYTES, inspect_link_firewall
from chameleon.link_firewall_observation import (
    LinkFirewallObservationError,
    _nft_identity,
    read_link_firewall_observation,
)
from chameleon.link_topology import LinkTopologyPolicy, NetworkNamespaceIdentity
from test_link_firewall import POLICY as LINK, _encode, _saved_fixture


NAMESPACE = NetworkNamespaceIdentity(boot_id="33333333-3333-4333-8333-333333333333", device=4, inode=208)
POLICY = LinkTopologyPolicy(link=LINK, namespace=NAMESPACE, analysis_ifindex=11, simulator_ifindex=12)
LISTING = _encode(_saved_fixture())


class SyntheticCommand:
    """Model separate bounded subprocess pipes without invoking an executable."""

    def __init__(self, stdout: bytes = LISTING, stderr: bytes = b"", status: int = 0) -> None:
        self.data = {41: stdout, 42: stderr}
        self.registered = {}
        self.exited = False
        self.selector = MagicMock()
        self.selector.__enter__.return_value = self.selector
        self.selector.register.side_effect = self._register
        self.selector.unregister.side_effect = self._unregister
        self.selector.select.side_effect = lambda timeout: [(key, EVENT_READ) for key in self.registered.values()]
        self.process = Mock(stdout=Mock(), stderr=Mock())
        self.process.stdout.fileno.return_value = 41
        self.process.stderr.fileno.return_value = 42
        self.process.poll.side_effect = lambda: status if self.exited else None

        def wait(*, timeout):
            self.exited = True
            return status

        self.process.wait.side_effect = wait
        self.read = Mock(side_effect=self._read)

    def _register(self, stream, events):
        fd = stream.fileno()
        self.registered[fd] = SelectorKey(stream, fd, events, None)

    def _unregister(self, stream):
        del self.registered[stream.fileno()]

    def _read(self, fd: int, count: int) -> bytes:
        data = self.data[fd]
        chunk = data[:count]
        self.data[fd] = data[count:]
        return chunk


class LinkFirewallObservationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.namespace = PinnedNetworkNamespace(-1, -1, NAMESPACE)
        self.command = SyntheticCommand()
        self.popen = Mock(return_value=self.command.process)
        self.nft_identity = Mock(return_value=(1, 2, 3))
        self.recheck = Mock()
        for patcher in (
            patch("chameleon.link_firewall_observation.sys", SimpleNamespace(platform="linux")),
            patch("chameleon.link_firewall_observation._nft_identity", self.nft_identity),
            patch("chameleon.link_firewall_observation.selectors.DefaultSelector", return_value=self.command.selector),
            patch("chameleon.link_firewall_observation.subprocess.Popen", self.popen),
            patch("chameleon.link_firewall_observation.os.read", self.command.read),
            patch.object(PinnedNetworkNamespace, "recheck", self.recheck),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def _read(self, *, policy=POLICY, namespace=None, authorized=True, deadline=None):
        return read_link_firewall_observation(
            policy, namespace=self.namespace if namespace is None else namespace, operator_authorized=authorized,
            deadline=deadline,
        )

    def test_expired_stage_never_spawns_the_listing(self):
        with patch("chameleon.host_link_identity.monotonic", return_value=17.0):
            with self.assertRaisesRegex(LinkFirewallObservationError, "timed out"):
                self._read(deadline=17.0)
        self.popen.assert_not_called()

    def test_listing_uses_the_remaining_budget_and_keeps_a_separate_reap_timeout(self):
        with (
            patch("chameleon.host_link_identity.monotonic", return_value=17.0),
            patch("chameleon.link_firewall_observation.monotonic", side_effect=(17.125, 17.25, 17.5)),
            self.assertRaisesRegex(LinkFirewallObservationError, "timed out"),
        ):
            self._read(deadline=17.5)
        self.command.selector.select.assert_called_once_with(0.25)
        self.command.process.kill.assert_called_once()
        self.command.process.wait.assert_called_once_with(timeout=0.25)
        self._assert_closed()

    def _assert_closed(self):
        self.command.process.stdout.close.assert_called_once()
        self.command.process.stderr.close.assert_called_once()
        self.command.selector.__exit__.assert_called_once()

    def test_fixed_listing_checked_between_namespace_and_executable_brackets(self) -> None:
        calls = Mock()
        calls.attach_mock(self.recheck, "namespace")
        calls.attach_mock(self.nft_identity, "executable")
        calls.attach_mock(self.popen, "spawn")
        observation = self._read()
        self.assertEqual(observation.namespace, NAMESPACE)
        self.assertEqual(observation.facts, inspect_link_firewall(LINK, ruleset_json=LISTING))
        self.assertEqual(observation.facts.link_policy_sha256, LINK.sha256)
        self.assertEqual(observation.facts.ruleset_sha256, sha256(LISTING).hexdigest())
        self.assertFalse(observation.facts.live_containment_verified)
        self.assertEqual(calls.mock_calls, [
            call.executable(), call.namespace(),
            call.spawn(("/usr/sbin/nft", "--json", "--handle", "list", "ruleset"),
                       stdin=DEVNULL, stdout=PIPE, stderr=PIPE, cwd="/",
                       env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"}, close_fds=True, bufsize=0),
            call.namespace(), call.executable(),
        ])
        self.command.process.kill.assert_not_called()
        self._assert_closed()

    def _reject_unrelated_table(self, *objects: dict) -> None:
        raw = _encode([*_saved_fixture(), {"table": {"family": "inet", "name": "other", "handle": 1000}}, *objects])
        # The scoped parser accepts this listing for offline review.
        self.assertEqual(inspect_link_firewall(LINK, ruleset_json=raw).ruleset_sha256, sha256(raw).hexdigest())
        self.command.data[41] = raw
        with self.assertRaisesRegex(LinkFirewallObservationError, "unrelated nftables objects"):
            self._read()
        self.command.process.kill.assert_not_called()
        self._assert_closed()

    def test_dedicated_namespace_rejects_an_unrelated_empty_table(self) -> None:
        self._reject_unrelated_table()

    def test_dedicated_namespace_rejects_an_unrelated_ip_input_hook(self) -> None:
        self._reject_unrelated_table({"chain": {
            "family": "inet", "table": "other", "name": "outside", "handle": 1001,
            "type": "filter", "hook": "input", "prio": 0, "policy": "accept",
        }})

    def test_requires_explicit_authorization_and_enrollment_before_tool_checks(self) -> None:
        for value in (False, None, 1, "yes"):
            with self.subTest(value=value), self.assertRaisesRegex(LinkFirewallObservationError, "authorization"):
                self._read(authorized=value)
        with self.assertRaisesRegex(LinkFirewallObservationError, "topology policy"):
            self._read(policy=object())
        with self.assertRaisesRegex(LinkFirewallObservationError, "pinned"):
            self._read(namespace=object())
        with self.assertRaisesRegex(LinkFirewallObservationError, "differs"):
            self._read(policy=replace(POLICY, namespace=replace(NAMESPACE, inode=900)))
        with patch("chameleon.link_firewall_observation.sys", SimpleNamespace(platform="win32")):
            with self.assertRaisesRegex(LinkFirewallObservationError, "requires Linux"):
                self._read()
        self.nft_identity.assert_not_called()
        self.popen.assert_not_called()

    def test_namespace_drift_rejects_native_output(self) -> None:
        self.recheck.side_effect = [None, HostLinkIdentityError("The network namespace changed")]
        with self.assertRaisesRegex(LinkFirewallObservationError, "namespace changed"):
            self._read()
        self._assert_closed()

    def test_executable_drift_rejects_native_output(self) -> None:
        self.nft_identity.side_effect = [(1, 2, 3), (1, 20, 3)]
        with self.assertRaisesRegex(LinkFirewallObservationError, "executable changed"):
            self._read()
        self._assert_closed()

    def test_listing_at_the_exact_byte_limit_is_read_through_eof(self) -> None:
        raw = LISTING.ljust(MAX_FIREWALL_JSON_BYTES)
        self.command.data[41] = raw
        self.assertEqual(self._read().facts.ruleset_sha256, sha256(raw).hexdigest())
        self.assertEqual(self.command.read.call_args_list[-1], call(41, 1))
        self.command.process.kill.assert_not_called()
        self._assert_closed()

    def test_listing_overflow_kills_and_reaps_the_child(self) -> None:
        self.command.data[41] = b"x" * (MAX_FIREWALL_JSON_BYTES + 100)
        with self.assertRaisesRegex(LinkFirewallObservationError, "byte limit"):
            self._read()
        self.assertEqual(self.command.read.call_args_list[-1], call(41, 1))
        self.assertEqual(len(self.command.data[41]), 99)
        self.command.process.kill.assert_called_once()
        self.command.process.wait.assert_called_once_with(timeout=0.25)
        self._assert_closed()

    def test_stderr_is_a_refusal_and_only_one_byte_is_read(self) -> None:
        self.command.data[42] = b"private nftables diagnostics"
        with self.assertRaisesRegex(LinkFirewallObservationError, "reported diagnostics") as error:
            self._read()
        self.assertNotIn("private", str(error.exception))
        self.assertEqual(self.command.read.call_args_list[-1], call(42, 1))
        self.command.process.kill.assert_called_once()
        self.command.process.wait.assert_called_once_with(timeout=0.25)
        self._assert_closed()

    def test_idle_pipes_cause_a_bounded_stop(self) -> None:
        self.command.selector.select.side_effect = None
        self.command.selector.select.return_value = []
        with self.assertRaisesRegex(LinkFirewallObservationError, "timed out"):
            self._read()
        self.command.read.assert_not_called()
        self.command.process.kill.assert_called_once()
        self.command.process.wait.assert_called_once_with(timeout=0.25)
        self._assert_closed()

    def test_timed_out_exit_wait_with_unconfirmed_reap_is_reported(self) -> None:
        self.command.process.wait.side_effect = [TimeoutExpired("nft", 2.0), TimeoutExpired("nft", 0.25)]
        with self.assertRaisesRegex(LinkFirewallObservationError, "Could not reap"):
            self._read()
        self.command.process.kill.assert_called_once()
        self.assertEqual(self.command.process.wait.call_args_list[-1], call(timeout=0.25))
        self._assert_closed()

    def test_nonzero_exit_refuses_valid_stdout(self) -> None:
        self.command.process.wait.side_effect = None
        self.command.process.wait.return_value = 1
        self.command.process.poll.side_effect = None
        self.command.process.poll.return_value = 1
        with self.assertRaisesRegex(LinkFirewallObservationError, "did not succeed"):
            self._read()
        self.command.process.kill.assert_not_called()
        self._assert_closed()

    def test_malformed_or_incomplete_ruleset_uses_existing_validator(self) -> None:
        self.command.data[41] = LISTING[:-3]
        with self.assertRaisesRegex(LinkFirewallObservationError, "strict UTF-8 JSON"):
            self._read()
        self.command.process.kill.assert_not_called()
        self._assert_closed()


class TrustedNFTExecutableTests(unittest.TestCase):
    def test_fixed_paths_reject_symlinks_writable_paths_and_privileged_mode(self) -> None:
        directory = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)
        executable = SimpleNamespace(st_mode=stat.S_IFREG | 0o755, st_uid=0, st_size=100,
                                     st_dev=2, st_ino=3, st_mtime_ns=10, st_ctime_ns=11)
        with patch("chameleon.link_firewall_observation.os.stat", side_effect=[directory] * 3 + [executable]) as stat_path:
            self.assertEqual(_nft_identity(), (2, 3, executable.st_mode, 0, 100, 10, 11))
        self.assertEqual(stat_path.call_args_list,
                         [call(path, follow_symlinks=False) for path in ("/", "/usr", "/usr/sbin", "/usr/sbin/nft")])
        for prefix, mode, uid in (
            (True, stat.S_IFLNK | 0o777, 0), (True, stat.S_IFDIR | 0o775, 0),
            (False, stat.S_IFREG | 0o755, 1000), (False, stat.S_IFREG | 0o4755, 0),
            (False, stat.S_IFLNK | 0o777, 0), (False, stat.S_IFREG | 0o644, 0),
        ):
            unsafe = SimpleNamespace(st_mode=mode, st_uid=uid, st_size=100)
            metadata = [directory, directory, unsafe] if prefix else [directory, directory, directory, unsafe]
            with (
                self.subTest(mode=mode, uid=uid),
                patch("chameleon.link_firewall_observation.os.stat", side_effect=metadata),
                self.assertRaisesRegex(LinkFirewallObservationError, "trusted profile"),
            ):
                _nft_identity()
