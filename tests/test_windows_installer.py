# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthetic paused QMP inventory for an offline Windows installer."""

from copy import deepcopy
from dataclasses import replace
import unittest

from chameleon.windows_installer import InstallerProfile


VM_UUID = "12345678-1234-4234-8234-123456789abc"
BLOCKS = (
    ("pflash0", "/machine/system.flash0", True, 7, 3653632),
    ("pflash1", "/machine/system.flash1", False, 8, 540672),
    ("osdisk", "system", False, 9, 68719476736),
    ("install", "dvd", True, 10, 9047330816),
)


def profile():
    return InstallerProfile(
        vm_uuid=VM_UUID, machine="pc-q35-10.2", vcpus=2, memory_mib=4096,
        disk_bytes=68719476736, code_bytes=3653632, vars_bytes=540672, media_bytes=9047330816,
        code_fd=7, vars_fd=8, disk_fd=9, media_fd=10, monitor_fd=4, tpm_fd=6,
    )


def inventory():
    """Fresh, independent replies, including both views of every inserted raw node."""
    blocks, nodes = [], []
    for device, qdev, ro, fd, size in BLOCKS:
        filename = f"/proc/self/fd/{fd}"
        raw_name, file_name = f"#block{123 + len(nodes)}", f"#block{124 + len(nodes)}"
        for driver, name in (("raw", raw_name), ("file", file_name)):
            nodes.append({
                "node-name": name, "drv": driver, "file": filename, "active": True,
                "image": {"filename": filename, "virtual-size": size, "format": driver, "dirty-flag": False},
                "backing_file_depth": 0, "encrypted": False, "ro": ro,
                "children": [{"child": "file", "node-name": file_name}] if driver == "raw" else [],
            })
        block = {
            "device": device, "qdev": qdev, "locked": False, "type": "unknown",
            "removable": device == "install", "inserted": deepcopy(nodes[-2]),
        }
        if device == "install":
            block["tray_open"] = False
        if device in ("osdisk", "install"):
            block["io-status"] = "ok"
        blocks.append(block)
    return {
        "query-uuid": {"UUID": VM_UUID},
        "query-kvm": {"enabled": True, "present": True},
        "query-memory-size-summary": {"base-memory": 4294967296, "plugged-memory": 0},
        "query-cpus-fast": [
            {"cpu-index": i, "props": {"core-id": i, "socket-id": 0, "thread-id": 0},
             "qom-type": "host-x86_64-cpu", "target": "x86_64", "thread-id": i + 100}
            for i in range(2)
        ],
        "query-rx-filter": [],
        "query-tpm": [{"id": "soft", "model": "tpm-crb",
                       "options": {"data": {"chardev": "vtpm"}, "type": "emulator"}}],
        "query-chardev": [
            {"filename": "unix:", "frontend-open": False, "label": "vtpm"},
            {"filename": "unix:", "frontend-open": True, "label": "control"},
        ],
        "query-pci": [{"bus": 0, "devices": [
            {"bus": 0, "slot": slot, "function": function, "class_info": {"class": kind},
             "id": {"vendor": vendor, "device": device}, "qdev_id": name}
            for slot, function, kind, vendor, device, name in (
                (0, 0, 1536, 0x8086, 0x29C0, ""), (2, 0, 768, 0x1234, 0x1111, "video"),
                (31, 0, 1537, 0x8086, 0x2918, ""), (31, 2, 262, 0x8086, 0x2922, ""),
                (31, 3, 3077, 0x8086, 0x2930, ""),
            )
        ]}],
        "query-block": blocks,
        "query-named-block-nodes": nodes,
    }


class WindowsInstallerTests(unittest.TestCase):
    def reject(self, replies):
        installer = profile()
        with self.assertRaises(ValueError):
            installer.check_inventory(replies)

    def reject_changes(self, path, *changes):
        for key, value in changes:
            with self.subTest(path=path, key=key, value=value):
                replies = inventory()
                target = replies
                for part in path:
                    target = target[part]
                target[key] = value
                self.reject(replies)

    def test_exact_inventory_and_all_required_replies(self):
        self.assertIsNone(profile().check_inventory(inventory()))
        self.reject(inventory() | {"unexpected": []})
        for command in inventory():
            with self.subTest(command=command):
                replies = inventory()
                del replies[command]
                self.reject(replies)
                replies[command] = None
                self.reject(replies)

    def test_device_order_does_not_change_the_binding(self):
        replies = inventory()
        for query in ("query-chardev", "query-cpus-fast", "query-block", "query-named-block-nodes"):
            replies[query].reverse()
        replies["query-pci"][0]["devices"].reverse()
        self.assertIsNone(profile().check_inventory(replies))

    def test_profile_rejects_invalid_machine_sizes_and_descriptor_aliases(self):
        valid = profile()
        for field, value in (
            ("vm_uuid", VM_UUID.upper()), ("vm_uuid", "00000000-0000-0000-0000-000000000000"),
            ("machine", "q35"), ("machine", "pc-i440fx-10.2"), ("machine", "pc-q35-10.2,usb=on"),
            ("vcpus", True), ("memory_mib", 0), ("disk_bytes", 513), ("media_bytes", 0),
            ("media_bytes", 512), ("media_bytes", 16 * 1024**3 + 2048),
            ("vars_bytes", True), ("vars_bytes", 513), ("code_bytes", -1), ("code_bytes", 513),
            ("code_bytes", 16 * 1024**2 + 512), ("code_fd", valid.vars_fd),
            ("disk_fd", valid.media_fd), ("tpm_fd", valid.monitor_fd), ("monitor_fd", valid.code_fd),
            ("media_fd", True), ("tpm_fd", -1), ("vars_fd", 2), ("monitor_fd", 2**31),
        ):
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                replace(valid, **{field: value})

    def test_vm_identity_acceleration_memory_and_cpu_topology(self):
        self.reject_changes(("query-uuid",), ("UUID", VM_UUID.replace("1234", "9876")))
        self.reject_changes(("query-kvm",), ("enabled", False), ("present", False), ("enabled", 1))
        self.reject_changes(("query-memory-size-summary",), ("base-memory", 4096), ("plugged-memory", 1))
        self.reject_changes(("query-cpus-fast", 1), ("cpu-index", 0), ("cpu-index", True),
                            ("thread-id", 100), ("target", "aarch64"), ("qom-type", "qemu64-x86_64-cpu"))
        self.reject_changes(("query-cpus-fast", 1, "props"), ("core-id", 0), ("socket-id", 1), ("thread-id", 1))

    def test_no_network_foreign_devices_or_extra_channels(self):
        replies = inventory()
        replies["query-rx-filter"].append({"name": "net0"})
        self.reject(replies)
        devices = ("query-pci", 0, "devices")
        self.reject_changes((*devices, 1), ("pci_bridge", {}), ("qdev_id", "other"), ("slot", 3))
        self.reject_changes((*devices, 1, "id"), ("vendor", 0x8086), ("device", 0x100E))
        self.reject_changes((*devices, 1, "class_info"), ("class", 0x200))
        replies = inventory()
        pci = replies["query-pci"][0]["devices"]
        pci.append(dict(pci[1], slot=3, class_info={"class": 0x200}, qdev_id="net0"))
        self.reject(replies)
        replies = inventory()
        replies["query-chardev"].append({"label": "extra", "frontend-open": True, "filename": "unix:"})
        self.reject(replies)
        for query in ("query-chardev", "query-tpm", "query-pci", "query-cpus-fast", "query-block",
                      "query-named-block-nodes"):
            with self.subTest(query=query):
                replies = inventory()
                item = replies[query].pop()
                self.reject(replies)
                replies[query].extend((item, deepcopy(item)))
                self.reject(replies)

    def test_tpm_and_control_channels_cannot_be_redirected(self):
        self.reject_changes(("query-tpm", 0), ("id", "other"), ("model", "tpm-tis"))
        self.reject_changes(("query-tpm", 0, "options"), ("type", "passthrough"))
        self.reject_changes(("query-tpm", 0, "options", "data"), ("chardev", "control"))
        self.reject_changes(("query-chardev", 0), ("filename", "tcp:localhost:1234"), ("frontend-open", 0))
        self.reject_changes(("query-chardev", 1), ("label", "vtpm"), ("frontend-open", False))

    def test_storage_roles_are_bound_to_verified_descriptors(self):
        self.reject_changes(("query-block", 3), ("tray_open", True), ("removable", 1), ("io-status", "failed"))
        self.reject_changes(("query-block", 2), ("qdev", "dvd"), ("device", "install"), ("io-status", "nospace"))
        for index, (device, _, ro, _, size) in enumerate(BLOCKS):
            with self.subTest(device=device):
                for key, value in (("ro", not ro), ("ro", int(ro)), ("backing_file_depth", 1),
                                   ("encrypted", True), ("active", False)):
                    with self.subTest(key=key, value=value):
                        replies = inventory()
                        for node in self.block_views(replies, index):
                            node[key] = value
                        self.reject(replies)
                replies = inventory()
                for node in self.block_views(replies, index):
                    node["image"]["virtual-size"] = size + 512
                self.reject(replies)
        for pair in ((0, 1), (2, 3)):
            with self.subTest(swapped=pair):
                replies = inventory()
                for index, other in (pair, pair[::-1]):
                    fd = BLOCKS[other][3]
                    for node in self.block_views(replies, index):
                        node["file"] = node["image"]["filename"] = f"/proc/self/fd/{fd}"
                self.reject(replies)

    @staticmethod
    def block_views(replies, index):
        raw, file = replies["query-named-block-nodes"][2 * index:2 * index + 2]
        return replies["query-block"][index]["inserted"], raw, file

    def test_named_nodes_must_match_inserted_media_and_have_no_backing_chain(self):
        nodes = "query-named-block-nodes"
        self.reject_changes((nodes, 4), ("node-name", "#block123"), ("drv", "qcow2"), ("children", []))
        self.reject_changes((nodes, 5), ("backing_file", "other.raw"), ("backing_file_depth", 1),
                            ("file", "/proc/self/fd/10"), ("children", [{"child": "file", "node-name": "#block127"}]))
        self.reject_changes((nodes, 5, "image"), ("backing-filename", "other.raw"), ("dirty-flag", True))
        self.reject_changes(("query-block", 2, "inserted"), ("file", "/proc/self/fd/10"), ("ro", 0))
        replies = inventory()
        inserted, raw, _ = self.block_views(replies, 2)
        for node in (inserted, raw):
            node["children"][0]["node-name"] = replies[nodes][7]["node-name"]
        self.reject(replies)
