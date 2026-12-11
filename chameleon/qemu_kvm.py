# SPDX-License-Identifier: GPL-3.0-or-later
"""Observe the already-registered native Linux KVM system API."""

from contextlib import ExitStack
from errno import errorcode
from math import inf
import os
import stat
from threading import get_native_id
from time import monotonic
from uuid import uuid4

from .boot_artifacts import BootArtifactError, _check_chain, _directory_chain, _entry_stat, _linux_flags, _state
from .controller import Budget
from .host_link_identity import PinnedNetworkNamespace, _descend, _identity, _open_directory, pin_network_namespace
from .link_topology import LinkTopologyError
from .link_upper_state import _mount_id, _require_sysfs
from .qemu_executable import _native_abi
from .virtualization import PreflightError


_KVM_MAJOR = 10
_KVM_MINOR = 232
_KVM_SYSFS_DEV = b"10:232\n"
_KVM_GET_API_VERSION = 0xAE00  # Linux UAPI _IO(KVMIO, 0x00).
_KVM_API_VERSION = 12


class QemuKvmError(PreflightError):
    """The enrolled caller could not verify the existing KVM system device."""


def check_kvm_api() -> tuple[int, dict[str, object]]:
    """Report system API access from the current account without preparing a lab."""
    scope = {"scope": "kvm-system-api", "vm_creation_verified": False}
    try:
        if not _native_abi():
            raise QemuKvmError("KVM API inspection requires native x86-64 Linux")
        budget = Budget(uuid4().hex, monotonic() + 10)
        with pin_network_namespace() as namespace:
            require_kvm_api(namespace, uid=os.geteuid(), budget=budget)
        budget.check()
    except TimeoutError:
        return 1, {**scope, "ok": False, "error": "The KVM API inspection deadline elapsed"}
    except (QemuKvmError, LinkTopologyError, OSError) as exc:
        message = "Could not inspect the existing KVM device or Linux scope" if isinstance(exc, OSError) else str(exc)
        cause = exc if isinstance(exc, OSError) else exc.__cause__
        if isinstance(cause, OSError) and cause.errno in errorcode:
            message += f" ({errorcode[cause.errno]})"
        return 1, {**scope, "ok": False, "error": message}
    return 0, {**scope, "ok": True, "api_version": _KVM_API_VERSION}


def _registered_kvm(stack: ExitStack, namespace: PinnedNetworkNamespace) -> tuple[int, tuple[tuple[int, int], ...]]:
    fdinfo = _descend(stack, namespace._proc_fd, str(os.getpid()), "task", str(get_native_id()), "fdinfo")
    root = _open_directory(stack, "/sys")
    _require_sysfs(root)
    root_info = os.fstat(root)
    mount_id = _mount_id(fdinfo, root, root_info.st_ino)
    entries = [(None, "/sys", root)]
    directory = root
    for part in ("devices", "virtual", "misc", "kvm"):
        opened = _open_directory(stack, part, parent=directory)
        entries.append((directory, part, opened))
        directory = opened

    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    attribute = os.open("dev", flags, dir_fd=directory)
    stack.callback(os.close, attribute)
    if not stat.S_ISREG(os.fstat(attribute).st_mode):
        raise QemuKvmError("The KVM registration must be a regular sysfs attribute")
    entries.append((directory, "dev", attribute))

    identities = []
    for parent, name, descriptor in entries:
        info = os.fstat(descriptor)
        identity = _identity(info)
        if (
            info.st_dev != root_info.st_dev or _mount_id(fdinfo, descriptor, info.st_ino) != mount_id
            or info.st_uid != 0 or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
            or identity != _identity(_entry_stat(name, parent))
        ):
            raise QemuKvmError("The KVM registration changed or crossed the pinned sysfs mount")
        identities.append(identity)

    if os.read(attribute, len(_KVM_SYSFS_DEV) + 1) != _KVM_SYSFS_DEV or os.read(attribute, 1):
        raise QemuKvmError("The kernel has not exposed the exact KVM misc device registration")
    if _identity(_entry_stat("dev", directory)) != identities[-1]:
        raise QemuKvmError("The KVM registration changed while being read")
    return mount_id, tuple(identities)


def _device_state(info: os.stat_result) -> tuple[int, ...]:
    return (*_state(info, exact=True), info.st_rdev)


def require_kvm_api(namespace: PinnedNetworkNamespace, *, uid: int, budget: Budget) -> None:
    """Check access and API version without creating a VM or loading a module.

    Require native x86-64 Linux and a visible, genuine sysfs registration for
    the system-wide KVM misc device. Open the fixed device with the enrolled
    account's normal read/write access and issue only the read-only version
    ioctl. The operator excludes concurrent driver, mount, and device changes
    during the observation. Sysfs observations do not hold a module reference.
    This check does not establish that VM creation will succeed.
    """
    if (
        not _native_abi() or type(namespace) is not PinnedNetworkNamespace
        or type(uid) is not int or not 1 <= uid < 2**32 - 1 or os.getresuid() != (uid,) * 3
    ):
        raise QemuKvmError("KVM API inspection requires native Linux and the enrolled unprivileged caller")
    if type(budget) is not Budget or type(budget.deadline) not in (int, float) or not -inf < budget.deadline < inf:
        raise QemuKvmError("KVM API inspection requires a finite deadline")

    import fcntl

    try:
        budget.check()
        namespace.recheck()
        with ExitStack() as resources:
            registered = _registered_kvm(resources, namespace)
            directory_flags, file_flags = _linux_flags()
            device_chain = _directory_chain("/dev", 0, directory_flags, resources)
            directory = device_chain[-1]
            if any(entry.initial.st_mode & (stat.S_IWGRP | stat.S_IWOTH) for entry in device_chain):
                raise QemuKvmError("The KVM device ancestors must deny group and other write access")
            node = _entry_stat("kvm", directory.fd)
            if (
                not stat.S_ISCHR(node.st_mode) or node.st_uid != 0 or node.st_nlink != 1
                or node.st_dev != directory.initial.st_dev or node.st_mode & (stat.S_IWOTH | stat.S_ISUID | stat.S_ISGID)
                or node.st_rdev != os.makedev(_KVM_MAJOR, _KVM_MINOR)
            ):
                raise QemuKvmError("The fixed KVM path differs from the protected system device")
            expected = _device_state(node)
            _check_chain(device_chain)
            namespace.recheck()
            budget.check()

            device = os.open("kvm", file_flags | os.O_RDWR, dir_fd=directory.fd)
            resources.callback(os.close, device)
            if not _same_device(device, directory.fd, expected):
                raise QemuKvmError("The fixed KVM device changed while opening")
            budget.check()
            if fcntl.ioctl(device, _KVM_GET_API_VERSION) != _KVM_API_VERSION:
                raise QemuKvmError("The fixed KVM device did not report the supported system API version")

            if _registered_kvm(resources, namespace) != registered or not _same_device(device, directory.fd, expected):
                raise QemuKvmError("The KVM registration or device changed during API inspection")
            _check_chain(device_chain)
            namespace.recheck()
            budget.check()
    except TimeoutError:
        raise
    except (BootArtifactError, LinkTopologyError, OSError) as exc:
        raise QemuKvmError("Could not verify and query the already-registered KVM system device") from exc


def _same_device(descriptor: int, parent: int, expected: tuple[int, ...]) -> bool:
    return _device_state(os.fstat(descriptor)) == expected and _device_state(_entry_stat("kvm", parent)) == expected
