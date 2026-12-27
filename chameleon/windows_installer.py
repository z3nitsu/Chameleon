# SPDX-License-Identifier: GPL-3.0-or-later
"""Disconnected Windows Setup and restored-disk profiles with closed QMP inventories."""

from dataclasses import dataclass
from pathlib import Path
import re

from .windows_deployment import _Machine, read_deployment
from .windows_inputs import INPUT_LIMITS


INSTALLER_QUERIES = (
    "query-uuid", "query-kvm", "query-memory-size-summary", "query-cpus-fast", "query-rx-filter",
    "query-tpm", "query-chardev", "query-pci", "query-block", "query-named-block-nodes",
)
_PCI = {
    (0, 0, 0x0600, 0x8086, 0x29C0, ""),
    (2, 0, 0x0300, 0x1234, 0x1111, "video"),
    (31, 0, 0x0601, 0x8086, 0x2918, ""),
    (31, 2, 0x0106, 0x8086, 0x2922, ""),
    (31, 3, 0x0C05, 0x8086, 0x2930, ""),
}


def _require(condition: bool) -> None:
    if not condition:
        raise ValueError("Unexpected Windows machine inventory")


def _number(value: object, expected: int) -> bool:
    return type(value) is int and value == expected


def _index(rows: object, key: str, count: int) -> dict[str, dict]:
    _require(type(rows) is list and len(rows) == count)
    result = {}
    for row in rows:
        _require(type(row) is dict)
        name = row.get(key)
        _require(type(name) is str and 1 <= len(name) <= 128 and name.isascii() and name.isprintable())
        _require(name not in result)
        result[name] = row
    return result


def _check_pci(buses: object) -> None:
    _require(type(buses) is list and len(buses) == 1 and type(buses[0]) is dict)
    _require(_number(buses[0]["bus"], 0))
    remaining = _PCI.copy()
    devices = buses[0]["devices"]
    _require(type(devices) is list and len(devices) == len(remaining))
    for device in devices:
        _require(type(device) is dict and "pci_bridge" not in device and _number(device["bus"], 0))
        key = (device["slot"], device["function"], device["class_info"]["class"],
               device["id"]["vendor"], device["id"]["device"], device["qdev_id"])
        _require(all(type(n) is int for n in key[:-1]) and type(key[-1]) is str and key in remaining)
        remaining.remove(key)


def _check_node(node: dict, driver: str, fd: int, size: int, readonly: bool) -> None:
    path = f"/proc/self/fd/{fd}"
    _require(node["drv"] == driver and node["file"] == path and node["ro"] is readonly)
    _require(node["active"] is True and node["encrypted"] is False and _number(node["backing_file_depth"], 0))
    image = node["image"]
    _require(type(image) is dict and image["format"] == driver and image["filename"] == path)
    _require(_number(image["virtual-size"], size) and image["dirty-flag"] is False)
    _require(not any("backing" in key and key != "backing_file_depth" for key in node))
    _require(not any("backing" in key for key in image) and "snapshots" not in image)
    if "format-specific" in image:
        _require(driver == "file" and image["format-specific"] == {"type": "file", "data": {}})


@dataclass(frozen=True, slots=True)
class SetupDisc:
    """An independently reviewed, private, read-only Setup answer image."""

    fd: int
    size: int
    sha256: str

    def __post_init__(self) -> None:
        _require(type(self.fd) is int and 3 <= self.fd < 2**31)
        _require(type(self.size) is int and 0 < self.size <= 1024**2 and self.size % 2048 == 0)
        _require(type(self.sha256) is str and re.fullmatch(r"[0-9a-f]{64}", self.sha256) is not None)


class _WindowsProfile:
    """Common device policy for two distinct, immutable Windows profiles."""

    __slots__ = ()
    vm_uuid: str
    machine: str
    vcpus: int
    memory_mib: int
    disk_bytes: int
    code_bytes: int
    vars_bytes: int
    code_fd: int
    vars_fd: int
    disk_fd: int
    monitor_fd: int
    tpm_fd: int

    def _optical(self) -> tuple[tuple[str, str, int, int], ...]:
        return ()

    def __post_init__(self) -> None:
        _Machine(self.vm_uuid, self.machine, self.vcpus, self.memory_mib, self.disk_bytes)
        for size, role in ((self.code_bytes, "uefi_code"), (self.vars_bytes, "uefi_vars")):
            _require(type(size) is int and 0 < size <= INPUT_LIMITS[role] and size % 512 == 0)
        fds = [self.code_fd, self.vars_fd, self.disk_fd, self.monitor_fd, self.tpm_fd]
        for _, _, fd, size in self._optical():
            _require(type(size) is int and 0 < size <= INPUT_LIMITS["media"] and size % 2048 == 0)
            fds.append(fd)
        _require(all(type(fd) is int and 3 <= fd < 2**31 for fd in fds) and len(set(fds)) == len(fds))

    def qemu_arguments(self) -> tuple[str, ...]:
        """Return closed arguments. The caller separately pins and guards the executable."""
        drives = []
        for bus, (name, device, fd, _) in enumerate(self._optical(), start=1):
            first = ",bootindex=1" if bus == 1 else ""
            drives.extend((
                "-drive", f"if=none,id={name},media=cdrom,format=raw,readonly=on,file=/proc/self/fd/{fd}",
                "-device", f"ide-cd,id={device},bus=ide.{bus},drive={name}{first}",
            ))
        label = "chameleon-setup" if drives else "chameleon-restored"
        boot = 2 if drives else 1
        return (
            "-S", "-nodefaults", "-no-user-config", "-name", label, "-uuid", self.vm_uuid,
            "-machine", f"{self.machine},accel=kvm,smm=on,usb=off", "-cpu", "host",
            "-smp", f"{self.vcpus},sockets=1,cores={self.vcpus},threads=1", "-m", str(self.memory_mib),
            "-global", "driver=cfi.pflash01,property=secure,value=on",
            "-display", "none", "-vga", "none", "-device", "VGA,id=video,addr=02.0",
            "-serial", "none", "-parallel", "none", "-monitor", "none", "-no-reboot",
            "-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
            "-chardev", f"socket,id=control,fd={self.monitor_fd},server=off", "-mon", "chardev=control,mode=control",
            "-chardev", f"socket,id=vtpm,fd={self.tpm_fd},server=off",
            "-tpmdev", "emulator,id=soft,chardev=vtpm", "-device", "tpm-crb,tpmdev=soft",
            "-drive", f"if=pflash,unit=0,format=raw,readonly=on,file=/proc/self/fd/{self.code_fd}",
            "-drive", f"if=pflash,unit=1,format=raw,file=/proc/self/fd/{self.vars_fd}",
            "-drive", f"if=none,id=osdisk,format=raw,file=/proc/self/fd/{self.disk_fd}",
            "-device", f"ide-hd,id=system,bus=ide.0,drive=osdisk,bootindex={boot}",
            *drives, "-nic", "none",
        )

    def _check_storage(self, replies: dict) -> None:
        expected = [
            ("pflash0", "/machine/system.flash0", self.code_fd, self.code_bytes, True),
            ("pflash1", "/machine/system.flash1", self.vars_fd, self.vars_bytes, False),
            ("osdisk", "system", self.disk_fd, self.disk_bytes, False),
        ]
        expected.extend((*disc, True) for disc in self._optical())
        blocks = _index(replies["query-block"], "device", len(expected))
        nodes = _index(replies["query-named-block-nodes"], "node-name", 2 * len(expected))
        for name, device, fd, size, readonly in expected:
            block = blocks[name]
            optical = name in ("install", "answer")
            _require(block["qdev"] == device and block["locked"] is False and block["removable"] is optical)
            if optical:
                _require(block["tray_open"] is False)
            if optical or name == "osdisk":
                _require(block["io-status"] == "ok")
            inserted = block["inserted"]
            raw = nodes.pop(inserted["node-name"])
            for view in (inserted, raw):
                _check_node(view, "raw", fd, size, readonly)
            children = raw["children"]
            _require(type(children) is list and len(children) == 1 and inserted["children"] == children)
            child = children[0]
            _require(type(child) is dict and child.keys() == {"child", "node-name"} and child["child"] == "file")
            file = nodes.pop(child["node-name"])
            _check_node(file, "file", fd, size, readonly)
            _require(file["children"] == [])

    def _check_cpus(self, cpus: object) -> None:
        _require(type(cpus) is list and len(cpus) == self.vcpus)
        indexes, threads = set(), set()
        for cpu in cpus:
            index, thread, props = cpu["cpu-index"], cpu["thread-id"], cpu["props"]
            _require(type(index) is int and 0 <= index < self.vcpus and index not in indexes)
            _require(type(thread) is int and thread > 0 and thread not in threads)
            _require(cpu["target"] == "x86_64" and cpu["qom-type"] == "host-x86_64-cpu")
            _require(_number(props["core-id"], index) and _number(props["socket-id"], 0) and _number(props["thread-id"], 0))
            indexes.add(index)
            threads.add(thread)

    def check_inventory(self, replies: dict) -> None:
        """Check live observations. File identity and process isolation require separate host checks."""
        try:
            _require(type(replies) is dict and replies.keys() == set(INSTALLER_QUERIES))
            _require(replies["query-uuid"] == {"UUID": self.vm_uuid})
            kvm = replies["query-kvm"]
            _require(kvm.keys() == {"enabled", "present"} and kvm["enabled"] is True and kvm["present"] is True)
            memory = replies["query-memory-size-summary"]
            _require(_number(memory["base-memory"], self.memory_mib * 1024**2) and _number(memory["plugged-memory"], 0))
            self._check_cpus(replies["query-cpus-fast"])
            _require(replies["query-rx-filter"] == [])
            _require(replies["query-tpm"] == [{
                "id": "soft", "model": "tpm-crb", "options": {"type": "emulator", "data": {"chardev": "vtpm"}},
            }])
            channels = _index(replies["query-chardev"], "label", 2)
            for label in ("control", "vtpm"):
                channel = channels[label]
                _require(channel.keys() == {"label", "filename", "frontend-open"} and channel["filename"] == "unix:")
                _require(channel["frontend-open"] is (label == "control"))
            _check_pci(replies["query-pci"])
            self._check_storage(replies)
        except (AttributeError, KeyError, TypeError, ValueError):
            raise ValueError("Unexpected Windows machine inventory") from None


@dataclass(frozen=True, slots=True)
class InstallerProfile(_WindowsProfile):
    """Caller-owned, independently checked inputs for one paused Setup process."""

    vm_uuid: str
    machine: str
    vcpus: int
    memory_mib: int
    disk_bytes: int
    code_bytes: int
    vars_bytes: int
    media_bytes: int
    code_fd: int
    vars_fd: int
    disk_fd: int
    media_fd: int
    monitor_fd: int
    tpm_fd: int
    answer: SetupDisc | None = None

    @classmethod
    def from_deployment(
        cls, path: Path, deployment_sha256: str, *, code_fd: int, vars_fd: int, disk_fd: int, media_fd: int,
        monitor_fd: int, tpm_fd: int,
    ) -> "InstallerProfile":
        """Bind a reviewed post-install plan to temporary installer descriptors."""
        plan = read_deployment(path, deployment_sha256)["deployment"]
        return cls._from_plan(
            plan, code_fd=code_fd, vars_fd=vars_fd, disk_fd=disk_fd, media_fd=media_fd,
            monitor_fd=monitor_fd, tpm_fd=tpm_fd,
        )

    @classmethod
    def _from_plan(
        cls, plan: dict, *, code_fd: int, vars_fd: int, disk_fd: int, media_fd: int, monitor_fd: int, tpm_fd: int,
    ) -> "InstallerProfile":
        files = plan["inputs"]
        return cls(
            plan["vm_uuid"], plan["machine"], plan["vcpus"], plan["memory_mib"], plan["disk_bytes"],
            files["uefi_code"]["bytes"], files["uefi_vars"]["bytes"], files["media"]["bytes"],
            code_fd, vars_fd, disk_fd, media_fd, monitor_fd, tpm_fd,
        )

    def _optical(self) -> tuple[tuple[str, str, int, int], ...]:
        drives = (("install", "dvd", self.media_fd, self.media_bytes),)
        if self.answer is None:
            return drives
        _require(type(self.answer) is SetupDisc)
        return (*drives, ("answer", "answerdvd", self.answer.fd, self.answer.size))


@dataclass(frozen=True, slots=True)
class RestoredProfile(_WindowsProfile):
    """Caller-owned, independently checked inputs for a disk-only, paused restore."""

    vm_uuid: str
    machine: str
    vcpus: int
    memory_mib: int
    disk_bytes: int
    code_bytes: int
    vars_bytes: int
    code_fd: int
    vars_fd: int
    disk_fd: int
    monitor_fd: int
    tpm_fd: int

    @classmethod
    def from_deployment(
        cls, path: Path, deployment_sha256: str, *, code_fd: int, vars_fd: int, disk_fd: int,
        monitor_fd: int, tpm_fd: int,
    ) -> "RestoredProfile":
        """Select the post-install hardware. The controller separately verifies the snapshot."""
        plan = read_deployment(path, deployment_sha256)["deployment"]
        return cls._from_plan(plan, code_fd=code_fd, vars_fd=vars_fd, disk_fd=disk_fd,
                              monitor_fd=monitor_fd, tpm_fd=tpm_fd)

    @classmethod
    def _from_plan(
        cls, plan: dict, *, code_fd: int, vars_fd: int, disk_fd: int, monitor_fd: int, tpm_fd: int,
    ) -> "RestoredProfile":
        files = plan["inputs"]
        return cls(
            plan["vm_uuid"], plan["machine"], plan["vcpus"], plan["memory_mib"], plan["disk_bytes"],
            files["uefi_code"]["bytes"], files["uefi_vars"]["bytes"], code_fd, vars_fd, disk_fd, monitor_fd, tpm_fd,
        )
