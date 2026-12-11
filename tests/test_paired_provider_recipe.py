# SPDX-License-Identifier: GPL-3.0-or-later

from copy import deepcopy
import unittest

from chameleon.config import ConfigurationError
from chameleon.network_smoke_direct_logs import _DIAGNOSTIC_CAPACITY, _MAX_LOG_INODES, _SERIAL_CAPACITY
from chameleon.paired_provider_recipe import DaemonRecipe, LogMountRecipe, PairedProviderRecipe, parse_paired_provider_recipe


def recipe(kind="modular") -> dict:
    pin = "argv_sha256" if kind == "modular" else "daemon_config_sha256"
    return {
        "schema_version": 1,
        "daemon": {"kind": kind, "pid": 4242, "executable_sha256": "a" * 64, pin: "b" * 64},
        "driver_config_sha256": "c" * 64,
        "qemu_sha256": "d" * 64,
        "analysis_serial": {"directory": "/srv/private/console", "directory_owner_uid": 1000,
                            "capacity_bytes": _SERIAL_CAPACITY, "inode_capacity": _MAX_LOG_INODES},
        "simulator_serial": {"directory": "/srv/private/console-simulator", "directory_owner_uid": 1000,
                             "capacity_bytes": _SERIAL_CAPACITY, "inode_capacity": _MAX_LOG_INODES},
        "diagnostics": {"capacity_bytes": _DIAGNOSTIC_CAPACITY, "inode_capacity": _MAX_LOG_INODES},
    }


class PairedProviderRecipeTests(unittest.TestCase):
    def test_each_kind_preserves_only_its_approved_daemon_pin_and_fixes_diagnostics_identity(self) -> None:
        for kind, argv, daemon_config in (("modular", "b" * 64, None), ("monolithic", None, "b" * 64)):
            with self.subTest(kind=kind):
                data = recipe(kind)
                original = deepcopy(data)
                observed = parse_paired_provider_recipe(data)
                self.assertEqual(observed, PairedProviderRecipe(
                    DaemonRecipe(kind, 4242, "a" * 64, argv, daemon_config), "c" * 64, "d" * 64,
                    LogMountRecipe(**data["analysis_serial"]), LogMountRecipe(**data["simulator_serial"]),
                    LogMountRecipe("/var/log/libvirt/qemu", 0, _DIAGNOSTIC_CAPACITY, _MAX_LOG_INODES),
                ))
                self.assertEqual(data, original)

    def test_refuses_open_fields_and_noncanonical_version_digest_and_daemon(self) -> None:
        for invalid in (
            None,
            recipe() | {"namespace": {}},
            recipe() | {"schema_version": True},
            recipe() | {"schema_version": 2},
            recipe() | {"driver_config_sha256": "C" * 64},
            recipe() | {"qemu_sha256": "d" * 63},
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ConfigurationError):
                parse_paired_provider_recipe(invalid)

        for kind, fields in (
            ("modular", {"kind": "system"}), ("modular", {"pid": True}), ("modular", {"pid": 1}),
            ("modular", {"pid": 2**31}), ("modular", {"start_ticks": 400}), ("modular", {"argv_sha256": None}),
            ("modular", {"daemon_config_sha256": "f" * 64}), ("monolithic", {"argv_sha256": "f" * 64}),
            ("monolithic", {"daemon_config_sha256": "f" * 65}), ("monolithic", {"executable_sha256": "G" * 64}),
        ):
            with self.subTest(kind=kind, fields=fields), self.assertRaises(ConfigurationError):
                data = recipe(kind)
                data["daemon"].update(fields)
                parse_paired_provider_recipe(data)

        for kind, absent in (("modular", "argv_sha256"), ("monolithic", "daemon_config_sha256")):
            with self.subTest(kind=kind), self.assertRaises(ConfigurationError):
                data = recipe(kind)
                del data["daemon"][absent]
                parse_paired_provider_recipe(data)

    def test_refuses_unreviewed_directory_uid_and_caps(self) -> None:
        for role, fields in (
            ("analysis_serial", {"directory": "console"}),
            ("analysis_serial", {"directory": "/tmp/../unsafe"}),
            ("analysis_serial", {"directory": "/tmp//unsafe"}),
            ("analysis_serial", {"directory_owner_uid": False}),
            ("simulator_serial", {"directory_owner_uid": 2**32 - 1}),
            ("simulator_serial", {"capacity_bytes": _SERIAL_CAPACITY + 1}),
            ("simulator_serial", {"inode_capacity": _MAX_LOG_INODES + 1}),
            ("diagnostics", {"directory": "/var/log/libvirt/qemu"}),
            ("diagnostics", {"directory_owner_uid": 0}),
            ("diagnostics", {"capacity_bytes": _DIAGNOSTIC_CAPACITY + 1}),
            ("diagnostics", {"capacity_bytes": 0}),
            ("diagnostics", {"inode_capacity": True}),
        ):
            with self.subTest(role=role, fields=fields), self.assertRaises(ConfigurationError):
                data = recipe()
                data[role].update(fields)
                parse_paired_provider_recipe(data)

    def test_refuses_equal_and_nested_log_paths_including_diagnostics(self) -> None:
        for role, directory in (
            ("simulator_serial", "/srv/private/console"),
            ("simulator_serial", "/srv/private/console/nested"),
            ("simulator_serial", "/srv/private"),
            ("analysis_serial", "/var/log/libvirt/qemu"),
            ("analysis_serial", "/var/log/libvirt"),
            ("simulator_serial", "/var/log/libvirt/qemu/private"),
        ):
            with self.subTest(role=role, directory=directory), self.assertRaisesRegex(ConfigurationError, "non-nested"):
                data = recipe()
                data[role]["directory"] = directory
                parse_paired_provider_recipe(data)

    def test_requires_a_single_controller_owner(self) -> None:
        data = recipe()
        data["simulator_serial"]["directory_owner_uid"] = 1001
        with self.assertRaisesRegex(ConfigurationError, "same controller owner UID"):
            parse_paired_provider_recipe(data)


if __name__ == "__main__":
    unittest.main()
