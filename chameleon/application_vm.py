# SPDX-License-Identifier: GPL-3.0-or-later
"""Provision and retire one directly owned, initially paused zero-NIC guest."""

from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import asdict
from hashlib import sha256
import os
import signal
import socket
from uuid import UUID

from .application_channel import ServiceChannel
from .application_guest import MEMORY_MIB, SERIAL_LIMIT, GuestImage, input_plan_pin, plan_settings
from .config import decode_json_object
from .connected_qemu_runtime import _thread_ids
from .controller import Budget, ContainmentRejected, RecoveryRequired
from .host_link_identity import _open_directory, _read_entry, _require_procfs, pin_network_namespace
from .qemu_direct_launch import _SANDBOX
from .qemu_exec_guard import spawn_guarded_qemu
from .qemu_executable import PinnedQemuExecutable, _recheck_qemu_executable, open_qemu_launch_executable
from .qemu_executable_version import require_qemu_executable_profile
from .qemu_guard_identity import (
    _WAIT_SAME_THREAD, _require_guest_namespace, _require_no_launch_capabilities, read_qemu_guard_identity,
    require_current_qemu_guard_identity,
)
from .qemu_kvm import require_kvm_api
from .qemu_monitor import open_qmp_monitor
from .qemu_native_firmware import open_native_qemu_firmware, require_native_linux_boot_image
from .qemu_native_launcher import _check_serial, _reap_owned_child, _retire_owned_child, _wait_child_clean_exit
from .qemu_runtime import _MAX_ARGV, _MAX_STATUS, QemuProcessPolicy, _check_status
from .qemu_stream_launch import NATIVE_QEMU_BIOS, _native_qemu_machine
from .virtualization import _QEMU_EMULATOR


def _sealed(stack: ExitStack, name: str, data: bytes) -> int:
    import fcntl

    fd = os.memfd_create(name, os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    stack.callback(os.close, fd)
    os.fchmod(fd, 0o400)
    seals = fcntl.F_SEAL_SEAL | fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK
    if os.write(fd, data) != len(data):
        raise ContainmentRejected("Incomplete guest boot snapshot")
    fcntl.fcntl(fd, fcntl.F_ADD_SEALS, seals)
    if fcntl.fcntl(fd, fcntl.F_GET_SEALS) & seals != seals or os.pread(fd, len(data) + 1, 0) != data:
        raise ContainmentRejected("Invalid guest boot snapshot")
    os.lseek(fd, 0, os.SEEK_SET)
    return fd


def _argv(image: GuestImage, run_id: str, kernel: int, initrd: int, serial: int, monitor: int,
          service_fd: int | None = None) -> tuple[str, ...]:
    machine = _native_qemu_machine(image.version)
    if (service_fd is None) != (image.service is None):
        raise ContainmentRejected("Guest plan and service descriptor disagree")
    plan = decode_json_object(image.manifest)
    pin = input_plan_pin(plan)
    if pin is not None and plan.get("initramfs_sha256") != sha256(image.initramfs).hexdigest():
        raise ContainmentRejected("Guest input image differs from the approved plan")
    boot = plan_settings(image.world, image.service, image.scheduler, inputs_sha256=pin,
                         inputs_version=plan.get("inputs_version", 1), timeout_seconds=plan.get("timeout_seconds", 3))
    arguments = boot["kernel_arguments"].replace("{run_id}", UUID(hex=run_id).hex)
    channel = (
        "-chardev", f"socket,id=sharedsvc,fd={service_fd},server=off",
        "-device", "isa-serial,id=serial1,index=1,chardev=sharedsvc",
    ) if service_fd is not None else ()
    return (
        _QEMU_EMULATOR, "-S", "-nodefaults", "-no-user-config", "-no-reboot", "-display", "none",
        "-name", f"guest=chameleon-{UUID(hex=run_id).hex}", "-uuid", str(UUID(hex=run_id)),
        "-machine", f"{machine},usb=off,vmport=off,dump-guest-core=off,acpi=on",
        "-accel", "kvm", "-cpu", "host", "-m", f"{MEMORY_MIB}M", "-smp", "1",
        "-sandbox", _SANDBOX, "-L", image.firmware.directory, "-bios", NATIVE_QEMU_BIOS,
        "-kernel", f"/proc/self/fd/{kernel}", "-initrd", f"/proc/self/fd/{initrd}",
        "-append", arguments,
        "-add-fd", f"set=0,fd={serial},opaque=serial0-source",
        "-chardev", "file,id=charserial0,path=/dev/fdset/0,append=on",
        "-device", "isa-serial,id=serial0,chardev=charserial0",
        "-chardev", f"socket,id=charmonitor,fd={monitor},server=off",
        "-mon", "chardev=charmonitor,id=monitor,mode=control", *channel, "-nic", "none",
    )


def _verify_paused_process(
    process: int, pid: int, expected_argv: bytes, executable: PinnedQemuExecutable,
    monitor_inode: int, serial: int, budget: Budget, service_inode: int | None = None,
) -> None:
    """Check the actual process after QMP connects, while the vCPU is stopped."""
    _recheck_qemu_executable(process, executable.facts, budget)
    if _read_entry(process, "cmdline", _MAX_ARGV) != expected_argv:
        raise ContainmentRejected("Unexpected paused command line")
    with ExitStack() as stack:
        tasks = _open_directory(stack, "task", parent=process)
        tids = _thread_ids(tasks, pid)
        policy = QemuProcessPolicy(os.geteuid())
        for tid in tids:
            budget.check()
            task = _open_directory(stack, str(tid), parent=tasks)
            status = _read_entry(task, "status", _MAX_STATUS)
            _check_status(status, tid, policy, tgid=pid, thread_count=len(tids), require_no_permitted_caps=True)
            _require_no_launch_capabilities(status)
        descriptors = _open_directory(stack, "fd", parent=process)
        info = _open_directory(stack, "fdinfo", parent=process)
        sockets = set()
        serial_seen = False
        with os.scandir(descriptors) as entries:
            for index, item in enumerate(entries):
                if index >= 256:
                    raise ContainmentRejected("Unexpected descriptor count")
                target = os.readlink(item.name, dir_fd=descriptors)
                if target.startswith("socket:"):
                    sockets.add(target)
                if os.path.samestat(os.stat(item.name, dir_fd=descriptors), os.fstat(serial)):
                    fields = _read_entry(info, item.name, 4096).splitlines()
                    flags = [int(row.split()[1], 8) for row in fields if row.startswith(b"flags:")]
                    if len(flags) != 1 or flags[0] & os.O_ACCMODE != os.O_WRONLY or not flags[0] & os.O_APPEND:
                        raise ContainmentRejected("Unexpected console access")
                    serial_seen = True
        expected = {f"socket:[{monitor_inode}]"}
        if service_inode is not None:
            expected.add(f"socket:[{service_inode}]")
        if sockets != expected or not serial_seen or tids != _thread_ids(tasks, pid):
            raise ContainmentRejected("Unexpected paused socket, console or thread inventory")


def provision(
    image: GuestImage, serial: int, budget: Budget, record: Callable[[str, dict[str, object]], None],
    channel: ServiceChannel | None = None,
) -> None:
    """Use fresh volatile boot memory and a single, never retried resume."""
    uid = os.geteuid()
    if uid == 0 or signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
        raise ContainmentRejected("Require an unprivileged owner with waitable children")
    with ExitStack() as stack:
        proc = _open_directory(stack, "/proc")
        _require_procfs(proc)
        caller = _open_directory(stack, str(os.getpid()), parent=proc)
        _require_no_launch_capabilities(_read_entry(caller, "status", _MAX_STATUS))
        namespace = stack.enter_context(pin_network_namespace())
        require_current_qemu_guard_identity(namespace, budget)
        require_kvm_api(namespace, uid=uid, budget=budget)
        executable = stack.enter_context(open_qemu_launch_executable(image.qemu_sha256, budget))
        require_qemu_executable_profile(executable, expected_version=image.version, source_uid=uid, budget=budget)
        firmware = stack.enter_context(open_native_qemu_firmware(image.firmware, budget))
        kernel = _sealed(stack, "kernel", image.kernel)
        require_native_linux_boot_image(kernel, budget)
        initrd = _sealed(stack, "initrd", image.initramfs)
        console = _check_serial(serial, uid)
        control, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        stack.enter_context(control)
        stack.enter_context(peer)
        monitor_inode = os.fstat(peer.fileno()).st_ino
        if channel is not None and channel.port.policy != image.port:
            raise ContainmentRejected("Service identity differs from the approved guest plan")
        endpoint = channel.attach(stack) if channel else None
        service_fd = endpoint.fileno() if endpoint else None
        service_inode = os.fstat(service_fd).st_ino if service_fd is not None else None
        argv = _argv(image, budget.run_id, kernel, initrd, serial, peer.fileno(), service_fd)
        expected = "\0".join((*argv, "")).encode("ascii")
        with ExitStack() as pipe:
            reader, writer = os.pipe2(os.O_CLOEXEC)
            pipe.callback(os.close, reader)
            pipe.callback(os.close, writer)
            child = spawn_guarded_qemu(
                argv, executable_fd=executable.fd, inherited=(kernel, initrd, serial, peer.fileno()),
                release_fd=reader, firmware_fd=firmware.directory_fd, source_uid=uid, budget=budget,
                serial_limit_bytes=SERIAL_LIMIT, blackout=True, service_fd=service_fd,
                claim_dispatch=lambda: record("dispatch", {"argv_sha256": sha256(expected).hexdigest()}),
            )
            try:
                pidfd = os.pidfd_open(child.pid, 0)
            except OSError:
                pipe.close()
                _reap_owned_child(child)
                record("retired", {"reaped": True})
                raise
            stack.callback(os.close, pidfd)
            resumed = False

            def retire() -> None:
                facts = {"reaped": True}
                try:
                    _retire_owned_child(child, pidfd)
                finally:
                    if channel:
                        facts["services"] = channel.finish(resumed=resumed)
                record("retired", facts)

            stack.callback(retire)
            peer.close()
            if endpoint:
                endpoint.close()
            if os.waitid(os.P_PIDFD, pidfd, os.WEXITED | os.WNOHANG | os.WNOWAIT | _WAIT_SAME_THREAD) is not None:
                raise RecoveryRequired("Unexpected guard exit")
            identity = read_qemu_guard_identity(child.pid, pidfd, budget)
            process = _open_directory(stack, str(child.pid), parent=proc)
            # The guard cannot exec before the complete recovery identity is durable.
            record("owner", asdict(identity))
            executable.recheck()
            firmware.recheck()
            budget.check()
            if os.write(writer, b"\x01") != 1:
                raise RecoveryRequired("Unable to authorize the owned child")
        with open_qmp_monitor(control, expected_version=image.version, budget=budget, operator_authorized=True) as qmp:
            def check_paused() -> None:
                qmp.require_diskless_q35(budget)
                _verify_paused_process(process, child.pid, expected, executable, monitor_inode, serial, budget, service_inode)
                if _check_serial(serial, uid) != console:
                    raise ContainmentRejected("Serial collector changed before resume")
                namespace.recheck()
                _require_guest_namespace(process, namespace)
                executable.recheck()
                firmware.recheck()

            check_paused()
            record("admitted", {"qmp": "prelaunch", "block_devices": 0, "nics": 0, "monitor_sockets": 1,
                                "socket_creation": "denied", "loopback_connect": "denied-ipv4-ipv6",
                                **(channel.identity if channel else {})})
            if channel:
                channel.start(budget)
            # Admission journaling and service startup can both delay first start.
            check_paused()
            budget.check()
            qmp.resume_paused(budget, before_continue=channel.release if channel else None)
            record("resumed", {"acknowledged": True})
            resumed = True
            _wait_child_clean_exit(child, pidfd, identity.pid, budget)
    if channel and not channel.complete:
        raise ContainmentRejected("Service collection did not finish cleanly")
