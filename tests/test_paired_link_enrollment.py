# SPDX-License-Identifier: GPL-3.0-or-later

import io
import json
import sys
import unittest
from contextlib import nullcontext, redirect_stderr, redirect_stdout
from dataclasses import asdict, replace
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
from types import SimpleNamespace
from unittest.mock import Mock, patch

from chameleon import paired_link_enrollment
from chameleon.__main__ import main
from chameleon.controller import Budget
from chameleon.link_firewall import LinkFirewallError, render_link_firewall
from chameleon.link_hook_inventory import LinkHookInventoryError
from chameleon.link_qdisc_inventory import LinkQdiscInventoryError
from chameleon.link_qdisc_reader import LinkQdiscReaderError
from chameleon.link_topology import LinkTopologyError
from chameleon.link_upper_state import SysfsNetworkView
from chameleon.paired_image_set import decode_paired_image_link
from chameleon.paired_lab_config import load_paired_link
from test_link_bridge_state import TOPOLOGY


LINK = TOPOLOGY.link
VIEW = SysfsNetworkView(TOPOLOGY.namespace, mount_device=17, mount_inode=1, mount_id=42)
INDICES = {
    LINK.bridge.name: LINK.bridge.ifindex,
    LINK.analysis.tap_name: TOPOLOGY.analysis_ifindex,
    LINK.simulator.tap_name: TOPOLOGY.simulator_ifindex,
}


def invoke(*args: str) -> tuple[int, bytes, str]:
    stderr = io.StringIO()
    with io.BytesIO() as output, io.TextIOWrapper(output, encoding="utf-8", write_through=True) as stdout:
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = main(["paired", *args])
        return code, output.getvalue(), stderr.getvalue()


class PairedLinkEnrollmentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.pinned = SimpleNamespace(identity=TOPOLOGY.namespace, recheck=Mock())
        self.pin = self.enterContext(patch.object(
            paired_link_enrollment, "pin_network_namespace", return_value=nullcontext(self.pinned),
        ))
        self.ifindex = self.enterContext(patch.object(
            paired_link_enrollment.socket, "if_nametoindex", side_effect=INDICES.__getitem__,
        ))
        self.view = self.enterContext(patch.object(
            paired_link_enrollment, "observe_sysfs_network_view", return_value=VIEW,
        ))
        self.inspect = self.enterContext(patch.object(paired_link_enrollment, "inspect_host_link_topology"))

    def observe(self, *, deadline: float | None = None):
        budget = Budget("a" * 32, deadline if deadline is not None else monotonic() + 5)
        return paired_link_enrollment.observe_paired_link(LINK.bridge.name, LINK.analysis, LINK.simulator, budget)

    def test_retains_reviewed_roles_and_exact_observed_indices(self) -> None:
        self.assertEqual(self.observe(), (TOPOLOGY, VIEW))
        self.pin.assert_called_once_with()
        self.assertEqual(self.ifindex.call_count, len(INDICES))
        self.assertCountEqual((request.args[0] for request in self.ifindex.call_args_list), INDICES)
        self.view.assert_called_once_with(self.pinned)
        self.inspect.assert_called_once_with(TOPOLOGY, VIEW)
        self.pinned.recheck.assert_called()

    def test_topology_refusal_or_namespace_drift_prevents_output(self) -> None:
        self.inspect.side_effect = LinkTopologyError("The paired namespace inventory contains an unexpected link")
        with self.assertRaisesRegex(LinkTopologyError, "unexpected link"):
            self.observe()

        def observe_then_replace_namespace(*_args) -> None:
            self.pinned.recheck.side_effect = LinkTopologyError("The network namespace changed")

        self.inspect.side_effect = observe_then_replace_namespace
        with self.assertRaisesRegex(LinkTopologyError, "namespace changed"):
            self.observe()

    def test_expired_budget_refuses_before_namespace_observation(self) -> None:
        with self.assertRaises(TimeoutError):
            self.observe(deadline=0)
        self.pin.assert_not_called()
        self.ifindex.assert_not_called()
        self.view.assert_not_called()
        self.inspect.assert_not_called()

    def test_missing_reviewed_interface_stops_before_sysfs_observation(self) -> None:
        def lookup(name: str) -> int:
            if name == LINK.simulator.tap_name:
                raise OSError("native interface detail")
            return INDICES[name]

        self.ifindex.side_effect = lookup
        with self.assertRaisesRegex(LinkTopologyError, "reviewed bridge and TAP names"):
            self.observe()
        self.view.assert_not_called()
        self.inspect.assert_not_called()

    def test_prepare_requires_authorization_before_opening_recipe(self) -> None:
        code, output, error = invoke("prepare-link", "--recipe", "missing-link-recipe.json")
        self.assertEqual((code, output), (1, b""))
        problem = json.loads(error)
        self.assertIs(problem["ok"], False)
        self.assertIn("explicit operator authorization", problem["error"])
        self.pin.assert_not_called()

    def test_check_link_returns_structured_refusals_for_kernel_observation_errors(self) -> None:
        with patch("chameleon.paired_cli.load_paired_link", return_value=(TOPOLOGY, VIEW)), patch(
            "chameleon.paired_cli.inspect_connected_link_before_capture",
        ) as inspect_connected:
            for error_type in (LinkFirewallError, LinkHookInventoryError, LinkQdiscReaderError, LinkQdiscInventoryError):
                with self.subTest(error_type=error_type.__name__):
                    detail = "The reviewed link observation was refused"
                    inspect_connected.side_effect = error_type(detail)
                    code, output, error = invoke("check-link", "--enrollment", "link.json", "--operator-authorized")
                    self.assertEqual((code, output), (1, b""))
                    self.assertEqual(json.loads(error), {"ok": False, "error": detail})

    @unittest.skipUnless(sys.platform == "linux", "requires the protected Linux operator file reader")
    def test_protected_recipe_feeds_existing_check_firewall_and_image_formats(self) -> None:
        root = Path(self.enterContext(TemporaryDirectory(dir="/tmp"))).resolve(strict=True)
        recipe = root / "recipe.json"
        selected = {
            "schema_version": 1,
            "bridge_name": LINK.bridge.name,
            "analysis": asdict(LINK.analysis),
            "simulator": asdict(LINK.simulator),
        }
        recipe.write_text(json.dumps(selected), encoding="utf-8")
        recipe.chmod(0o600)
        original = recipe.read_bytes()

        recipe.chmod(0o622)
        code, output, error = invoke("prepare-link", "--recipe", str(recipe), "--operator-authorized")
        self.assertEqual((code, output), (1, b""))
        self.assertIn("protected regular file", json.loads(error)["error"])
        self.pin.assert_not_called()
        recipe.chmod(0o600)

        code, raw, error = invoke("prepare-link", "--recipe", str(recipe), "--operator-authorized")
        self.assertEqual((code, error), (0, ""))
        enrollment_record = json.loads(raw)
        self.assertEqual(enrollment_record, {
            "schema_version": 1,
            "topology": asdict(TOPOLOGY),
            "sysfs_view": {"mount_device": VIEW.mount_device, "mount_inode": VIEW.mount_inode,
                           "mount_id": VIEW.mount_id},
        })
        self.assertEqual(recipe.read_bytes(), original)
        self.pin.assert_called_once()

        enrollment = root / "link.json"
        enrollment.write_bytes(raw)
        enrollment.chmod(0o600)
        self.assertEqual(load_paired_link(enrollment), (TOPOLOGY, VIEW))
        code, rules, error = invoke("render-link", "--enrollment", str(enrollment), "--format", "nftables")
        self.assertEqual((code, error), (0, ""))
        self.assertEqual(json.loads(rules), json.loads(render_link_firewall(LINK)))
        code, image_policy, error = invoke("render-link", "--enrollment", str(enrollment), "--format", "image-policy")
        self.assertEqual((code, error), (0, ""))
        self.assertEqual(json.loads(image_policy), enrollment_record["topology"]["link"])
        self.assertEqual(decode_paired_image_link(image_policy), LINK)
        self.pin.assert_called_once()
        self.assertEqual(enrollment.read_bytes(), raw)

        selected["simulator"] = asdict(replace(LINK.simulator, tap_name=LINK.analysis.tap_name))
        recipe.write_text(json.dumps(selected), encoding="utf-8")
        code, output, error = invoke("prepare-link", "--recipe", str(recipe), "--operator-authorized")
        self.assertEqual((code, output), (1, b""))
        self.assertIs(json.loads(error)["ok"], False)
        self.pin.assert_called_once()


if __name__ == "__main__":
    unittest.main()
