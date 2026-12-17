# SPDX-License-Identifier: GPL-3.0-or-later
"""Capture a private five-case sequence with a real disk and scripted provider replies."""

from contextlib import redirect_stderr, redirect_stdout
from dataclasses import asdict
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from chameleon import device_refusal_capture as capture, device_refusal_provider as daemon
from chameleon.__main__ import main
from chameleon.direct_log_provider import MONOLITHIC_ARGV_SHA256
from chameleon.paired_baseline_template import render_paired_baseline
import test_device_refusal_controls as controls
from test_storage import QEMU_IMG


def _private(path, raw):
    path.write_bytes(raw)
    path.chmod(0o600)
    return str(path)


@unittest.skipUnless(QEMU_IMG, "requires Linux and installed qemu-img")
class DeviceRefusalCaptureTests(unittest.TestCase):
    def _run(self, *args):
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            code = main(list(args))
        self.assertEqual((code, err.getvalue()), (0, ""))
        return json.loads(out.getvalue())

    def _prepare(self, root, disk, *, template=False):
        name = controls.BINDING.snapshot_name
        subprocess.run([QEMU_IMG, "create", "-q", "-f", "qcow2", str(disk), "8M"], check=True, timeout=10)
        subprocess.run([QEMU_IMG, "snapshot", "-c", name, str(disk)], check=True, timeout=10)
        disk.chmod(0o600)
        baseline = controls.ANALYSIS_BLANK.replace(controls.BINDING.disk_path.encode(), str(disk).encode())
        if template:
            baseline = render_paired_baseline(
                controls.ANALYSIS, name="chameleon-analysis", disk_path=str(disk),
                machine="pc-q35-8.2", memory_mib=256, vcpus=1,
            )
        snapshot = controls.SNAPSHOT_XML.replace(controls.DOMAIN_XML, baseline)
        endpoint = _private(root / "endpoint.json", json.dumps(asdict(controls.ANALYSIS)).encode())
        fragment = self._run(
            "paired", "prepare-baseline", "--refusal-endpoint", endpoint, "--disk", str(disk),
            "--baseline-xml", _private(root / "domain.xml", baseline),
            "--snapshot-xml", _private(root / "snapshot.xml", snapshot), "--snapshot-name", name,
            "--owner-uid", str(os.geteuid()), "--max-file-bytes", str(32 << 20), "--max-virtual-bytes", str(16 << 20),
        )
        self.assertEqual(fragment["storage"]["inode"], disk.stat().st_ino)
        fields = _private(root / "baseline.json", json.dumps(fragment).encode())
        return baseline, snapshot, endpoint, fields

    def _render(self, fields, endpoint, case, *extra, success=True):
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            code = main([
                "paired", "render-device-refusal", "--baseline", fields, "--refusal-endpoint", endpoint,
                "--case", case, *extra,
            ])
        if success:
            self.assertEqual((code, err.getvalue()), (0, ""))
            return out.getvalue().encode()
        self.assertEqual((code, out.getvalue()), (1, ""))
        self.assertEqual(json.loads(err.getvalue()), {"ok": False, "error": "Could not verify device definition inputs"})

    @unittest.skipUnless(shutil.which("virt-xml-validate"), "requires local libvirt XML schemas")
    def test_templates_validate_against_installed_domain_schema(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        baseline, _, endpoint, fields = self._prepare(root, root / "blank.qcow2", template=True)
        share = root / "empty"
        share.mkdir(mode=0o700)
        for case in ("clean", "disabled-nic", "read-only-share"):
            with self.subTest(case=case):
                args = ("--share", str(share)) if case == "read-only-share" else ()
                raw = self._render(fields, endpoint, case, *args)
                if case == "clean":
                    self.assertEqual(raw, baseline)
                path = _private(root / f"{case}.xml", raw)
                result = subprocess.run(["virt-xml-validate", path, "domain"], capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_render_requires_protected_inputs_and_never_queries_the_provider(self):
        root = self._setup_control().parent
        fields, endpoint = self.options["baseline"], self.options["refusal_endpoint"]
        share = root / "empty"
        share.mkdir(mode=0o700)
        alias = root / "alias"
        alias.symlink_to(share)
        self._render(fields, endpoint, "read-only-share", "--share", str(share))
        self._render(fields, endpoint, "read-only-share", "--share", str(alias), success=False)
        share.chmod(0o755)
        self._render(fields, endpoint, "read-only-share", "--share", str(share), success=False)
        share.chmod(0o700)
        (share / "private").touch()
        self._render(fields, endpoint, "read-only-share", "--share", str(share), success=False)
        self._render(fields, endpoint, "disabled-nic", "--share", str(share), success=False)
        self._render(fields, endpoint, "read-only-share", success=False)
        self._render(fields, fields, "disabled-nic", success=False)
        with (root / "domain.xml").open("ab") as stream:
            stream.write(b" ")
        self._render(fields, endpoint, "clean", success=False)
        self.pin.assert_not_called()
        self.provider.assert_not_called()

    def _refuse(self, stage, **changes):
        options = self.options | changes
        args = ["paired", "check-device-refusal", "--operator-authorized"]
        for key, value in options.items():
            args.extend(("--" + key.replace("_", "-"), str(value)))
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            code = main(args)
        self.assertEqual((code, out.getvalue()), (1, ""))
        self.assertEqual(json.loads(err.getvalue()), {"ok": False, "error": f"Device check could not verify {stage}"})

    def _setup_control(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        output = root / "receipts"
        output.mkdir(mode=0o700)
        baseline, snapshot, endpoint, fields = self._prepare(root, root / "blank.qcow2")
        self.options = dict(
            baseline=fields, refusal_endpoint=endpoint, case="clean", domain_sha256=sha256(baseline).hexdigest(),
            receipt=output / "receipt.json", socket_id="12:34",
        )
        self.replies = {
            controls._LIST: controls._UUID + b"\n", controls.INFO[6:]: controls.DOMAIN_INFO,
            controls.CURRENT[6:]: controls.EXPECTED_CURRENT, controls.SNAPSHOT[6:]: snapshot,
            controls.INACTIVE[6:]: baseline,
        }
        self.pin = self.enterContext(patch.object(capture, "_pin_provider", return_value=Mock()))
        self.provider = self.enterContext(patch(
            "chameleon.libvirt_control._run_virsh", side_effect=lambda argv, limit, budget: self.replies[argv[6:]],
        ))
        return output

    def test_invalid_inputs_and_unsafe_destinations_block_provider_access(self):
        output = self._setup_control()
        malformed = _private(output.parent / "invalid.json", b'{"private-field":1}')
        for fields in (dict(baseline=malformed), dict(refusal_endpoint=malformed), dict(domain_sha256="f" * 64)):
            with self.subTest(fields=list(fields)):
                self._refuse("protected baseline and endpoint", **fields)
        self._refuse("private receipt destination", case="read-only-share", share=output, domain_sha256="e" * 64)
        self.assertEqual(list(output.iterdir()), [])
        path = self.options["receipt"]
        _private(path, b"prior observation")
        self._refuse("private receipt destination")
        self.assertEqual(list(output.iterdir()), [path])
        self.assertEqual(path.read_bytes(), b"prior observation")
        self.pin.assert_not_called()
        self.provider.assert_not_called()

    def test_listener_replacement_after_one_query_prevents_publication(self):
        output = self._setup_control()
        endpoint_probe = Mock(root=daemon.LogIdentity(101, 7), root_mount=88)
        original = (501, (), (0, 0o600))
        endpoint_probe.require_listener.side_effect = [original] * 3 + [(502, (), (0, 0o600))]
        args = ["paired", "check-device-refusal", "--operator-authorized",
                "--reviewed-provider", "411", "567", "a" * 64, MONOLITHIC_ARGV_SHA256]
        for key, value in self.options.items():
            args.extend(("--" + key.replace("_", "-"), str(value)))
        with (
            patch.object(daemon, "_pin_daemon_endpoint", return_value=endpoint_probe),
            patch.object(daemon, "_check_peer"),
            redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err,
        ):
            code = main(args)
        self.assertEqual((code, out.getvalue()), (1, ""))
        self.assertIn("powered-off domain", json.loads(err.getvalue())["error"])
        self.provider.assert_called_once()
        self.assertEqual(list(output.iterdir()), [])

    def test_provider_or_observer_changes_prevent_receipt_publication(self):
        output = self._setup_control()
        initial = "powered-off domain, device policy and storage"
        final = "final provider and observer identity"
        check = self.pin.return_value
        for after, calls, stage in ((1, 1, initial), (48, 24, final)):
            with self.subTest(successful_socket_checks=after):
                check.side_effect = [None] * after + [OSError("private socket details")]
                self.provider.reset_mock()
                self._refuse(stage)
                self.assertEqual(self.provider.call_count, calls)
        check.side_effect = None
        observer = capture._pin_observer
        for change in ("boot", "mnt", "time"):
            def pin(stack):
                boot, ns = observer(stack)
                if self.provider.call_count:
                    if change == "boot":
                        boot = "00000000-0000-4000-8000-000000000001"
                    else:
                        dev, ino = ns[change]
                        ns[change] = (dev, ino + 1)
                return boot, ns

            self.provider.reset_mock()
            with self.subTest(change=change), patch.object(capture, "_pin_observer", side_effect=pin):
                self._refuse(final)
                self.assertEqual(self.provider.call_count, 24)
        self.replies[controls.INFO[6:]] = controls.DOMAIN_INFO.replace(b"chameleon-analysis", b"private-domain")
        self.provider.reset_mock()
        self._refuse(initial)
        self.assertEqual(self.provider.call_count, 2)
        self.assertEqual(list(output.iterdir()), [])

    def test_capture_then_verify_after_retiring_the_original_inputs(self):
        self._capture_series(strict=False)

    def test_reviewed_provider_survives_offline_replay_of_all_five_controls(self):
        self._capture_series(strict=True)

    def _capture_series(self, *, strict):
        provider_args = []
        if strict:
            endpoint_probe = Mock(root=daemon.LogIdentity(101, 7), root_mount=88)
            endpoint_probe.require_listener.return_value = (501, (), (0, 0o600))
            probe = self.enterContext(patch.object(daemon, "_pin_daemon_endpoint", return_value=endpoint_probe))
            peer = self.enterContext(patch.object(daemon, "_check_peer"))
            provider_args = ["--reviewed-provider", "411", "567", "a" * 64, MONOLITHIC_ARGV_SHA256]
        output = Path(self.enterContext(TemporaryDirectory())).resolve()
        socket_id = "12:34"
        calls = []
        replies = {
            controls._LIST: controls._UUID + b"\n", controls.INFO[6:]: controls.DOMAIN_INFO,
            controls.CURRENT[6:]: controls.EXPECTED_CURRENT,
        }

        def pin_provider(stack, identity):
            self.assertEqual(identity, socket_id)
            return lambda: calls.append("socket")

        def query(argv, limit, budget):
            self.assertEqual(argv[:6], controls._PREFIX)
            budget.check()
            raw = replies[argv[6:]]
            self.assertLessEqual(len(raw), limit)
            calls.append((budget.run_id, argv[6], sha256(raw).hexdigest()))
            return raw

        pin = self.enterContext(patch("chameleon.device_refusal_capture._pin_provider", side_effect=pin_provider))
        provider = self.enterContext(patch("chameleon.libvirt_control._run_virsh", side_effect=query))
        receipts = {}
        args = ["evidence", "verify-device-refusals", *provider_args]
        with TemporaryDirectory() as private:
            root = Path(private).resolve()
            share, disk = root / "empty", root / "blank.qcow2"
            share.mkdir(mode=0o700)
            baseline, snapshot, endpoint, fields = self._prepare(root, disk)
            replies[controls.SNAPSHOT[6:]] = snapshot
            original = disk.read_bytes()
            shared = controls._SHARE.replace(controls._PATH.encode(), str(share).encode())
            series = (
                ("clean", b""), ("disabled-nic", controls._NIC), ("clean", b""),
                ("read-only-share", shared), ("clean", b""),
            )
            reviewed = [sha256(controls._domain(device, baseline)).hexdigest() for device in (b"", controls._NIC, shared)]
            args.extend(("--reviewed-domains", *reviewed))
            for index, (case, device) in enumerate(series):
                calls.clear()
                inactive = controls._domain(device, baseline)
                replies[controls.INACTIVE[6:]] = inactive
                path = output / f"receipt-{index}.json"
                summary = self._run(
                    "paired", "check-device-refusal", "--operator-authorized", "--refusal-endpoint", endpoint,
                    "--baseline", fields, "--socket-id", socket_id, "--case", case, *provider_args,
                    "--domain-sha256", sha256(inactive).hexdigest(), "--receipt", str(path),
                    *(("--share", str(share)) if case == "read-only-share" else ()),
                )
                info = path.lstat()
                self.assertTrue(stat.S_ISREG(info.st_mode))
                self.assertEqual((stat.S_IMODE(info.st_mode), info.st_uid, info.st_nlink), (0o600, os.geteuid(), 1))
                raw = path.read_bytes()
                digest = sha256(raw).hexdigest()
                self.assertIs(summary["ok"], True)
                self.assertIs(summary["live_containment_verified"], False)
                self.assertEqual(summary, {
                    "ok": True, "schema_version": 1, "scope": "powered-off-device-capture", "case": case,
                    "receipt_sha256": digest, "domain_sha256": sha256(inactive).hexdigest(),
                    **({"reviewed_provider_verified": True} if strict else {}),
                    "live_containment_verified": False,
                })
                row = json.loads(raw)
                self.assertEqual(row["boot_id"], Path("/proc/sys/kernel/random/boot_id").read_text().strip())
                for kind in ("time", "mnt"):
                    ns = Path("/proc/thread-self/ns", kind).stat()
                    self.assertEqual(row["namespaces"][kind], [ns.st_dev, ns.st_ino])
                self.assertEqual(row["socket_id"], socket_id)
                self.assertEqual(row["domain_sha256"], sha256(inactive).hexdigest())
                self.assertEqual(len(row["readings"]), 3 if case == "clean" else 2)
                state = disk.stat()
                for reading in row["readings"]:
                    self.assertEqual((reading["filesystem_device"], reading["inode"]), (state.st_dev, state.st_ino))
                    self.assertEqual(reading["file_bytes"], state.st_size)
                    self.assertEqual(reading["allocated_bytes"], state.st_blocks * 512)
                    self.assertEqual(reading["qcow2"]["snapshot_count"], 1)
                self.assertEqual(len(row["rejected"]), 0 if case == "clean" else 2)
                self.assertEqual(row["queries"], [list(item) for item in calls if item != "socket"])
                for position, item in enumerate(calls):
                    if item != "socket":
                        self.assertGreater(position, 0)
                        self.assertEqual((calls[position - 1], calls[position + 1]), ("socket", "socket"))
                receipts[path] = digest
                args.extend(("--receipt", str(path), digest))
            self.assertEqual(disk.read_bytes(), original)
            self.assertEqual(list(share.iterdir()), [])
        self.assertFalse(root.exists())
        self.assertEqual((pin.call_count, provider.call_count), (5, 112))
        report = self._run(*args)
        self.assertIs(report["ok"], True)
        self.assertIs(report["reviewed_domains_verified"], True)
        if strict:
            self.assertEqual((probe.call_count, peer.call_count), (5, 5))
            self.assertEqual(endpoint_probe.recheck.call_count, 2 * provider.call_count + 10)
            self.assertIs(report["reviewed_provider_verified"], True)
            self.assertEqual(report["provider"]["pid"], 411)
            self.assertEqual(report["provider"]["listener_inode"], 501)
            ns = Path("/proc/thread-self/ns/pid").stat()
            self.assertEqual(report["provider"]["pid_namespace_inode"], ns.st_ino)
            self.assertEqual(report["provider"]["pid_namespace_device"], ns.st_dev)
        self.assertIs(report["live_containment_verified"], False)
        self.assertEqual(report["refusal_count"], 4)
        self.assertEqual([item["receipt_sha256"] for item in report["observations"]], list(receipts.values()))
        self.assertEqual((pin.call_count, provider.call_count), (5, 112))
        self.assertEqual({path: sha256(path.read_bytes()).hexdigest() for path in output.iterdir()}, receipts)
