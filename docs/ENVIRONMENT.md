# Supported environments

## Development and offline research

Use Python 3.12 or later with SQLite support to validate worlds, verify and compare sealed evidence, prepare replay inputs, and serve the local research workspace. These workflows need no hypervisor or lab enrollment. Building the browser assets requires Node.js and npm. The Linux broker demonstrations and host diagnostics use Linux kernel interfaces. Development verification includes installed workflows on Ubuntu and Windows. [Installation](INSTALL.md) · [Development verification](STATUS.md#development-verification)

## Live Linux deployments

The live deployment target is an Intel or AMD x86-64 Linux host with hardware virtualization enabled, working KVM access for the operator account, and the dependencies required by the selected provider. Each operator enrolls their own dedicated resources and reviewed guest images. Size the deployment for its enrolled roster and measured workloads. [Live installation](INSTALL.md#live-linux-operations) · [Resource budgets](ROADMAP.md#resource-budgets)

Ubuntu 26.04 LTS is the reference distribution for release qualification. On another distribution or under nested virtualization, check the intended provider on that deployment before running guests. A test result applies to the recorded kernel, QEMU, applicable libvirt version, and containment profile. [Ubuntu virtualization stack](https://documentation.ubuntu.com/release-notes/26.04/summary-for-lts-users/#virtualization-stack) · [Release gates](ROADMAP.md#release-gates)

- Blackout and paired connected-world experiments use enrolled local libvirt providers, dedicated domains, and pinned snapshots. The project has recorded live Blackout results. Full paired qualification remains pending. [Libvirt operations](INSTALL.md#blackout) · [Project status](STATUS.md#secure-execution-foundation)
- Diskless native UDP, DNS, and isolation studies launch QEMU directly. The native provider defaults to QEMU 11.0.0 with `pc-q35-11.0` and supports explicit enrollment for QEMU 10.2.1 with `pc-q35-10.2`. It requires the enrolled unprivileged account, loopback-only namespace, and enforcing AppArmor profile. Live qualification remains pending for both versions. [Native host preparation](NATIVE_CONFINEMENT.md) · [Native launcher](../chameleon/qemu_native_launcher.py)

Each live deployment must pass the checks for its own provider, containment, and cleanup. Record the guest-visible CPU profile when comparing results across hosts. The native provider exposes the host's CPU features to the guest. [Live installation](INSTALL.md#live-linux-operations) · [Release gates](ROADMAP.md#release-gates)

The provider checks also depend on package layout. The native provider expects `/usr/bin/qemu-system-x86_64`. The libvirt provider expects `/usr/bin/virsh` and QEMU process records under `/run/libvirt/qemu`. Its direct-file paired profile also verifies the standard `virtqemud` executable and sockets and pins the relevant libvirt configuration and log mount. Check these paths when evaluating a different distribution. [Native executable checks](../chameleon/qemu_executable.py) · [Libvirt runtime checks](../chameleon/qemu_runtime.py) · [Direct-file provider](../chameleon/direct_log_provider.py)

Ubuntu 26.04's stock amd64 libvirt daemon package supplies monolithic `libvirtd`. A paired direct-file deployment needs a separately provisioned modular `virtqemud` with matching QEMU driver, libraries, helpers and AppArmor support. The enrolled daemon must create its own local listener for peer verification. Operators can qualify the prepared host link before they provision the paired provider. [Ubuntu daemon package files](https://packages.ubuntu.com/resolute-updates/amd64/libvirt-daemon/filelist) · [Libvirt startup modes](https://libvirt.org/manpages/virtqemud.html#daemon-startup-modes) · [Host link check](INSTALL.md#check-the-isolated-host-link)
