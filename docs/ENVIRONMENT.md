# Supported environments

## Development and offline research

Use Python 3.12 or later with SQLite support to validate worlds, verify and compare sealed evidence, prepare replay inputs, and serve the local research workspace. These workflows need no hypervisor or lab enrollment. Building the browser assets requires Node.js and npm. The Linux broker demonstrations and host diagnostics use Linux kernel interfaces. Development verification includes installed workflows on Ubuntu and Windows. [Installation](INSTALL.md) · [Development verification](STATUS.md#development-verification)

## Live Linux deployments

Ubuntu 26.04 LTS on x86-64 is the release qualification reference. The live adapters need an x86-64 Linux host with KVM hardware virtualization, the reviewed provider and guest images, and permission to operate the dedicated deployment. Size the deployment for its enrolled roster and measured workloads. Record the actual kernel, QEMU, and applicable libvirt versions. [Ubuntu virtualization stack](https://documentation.ubuntu.com/release-notes/26.04/summary-for-lts-users/#virtualization-stack) · [Resource budgets](ROADMAP.md#resource-budgets)

- Blackout and paired connected-world experiments use enrolled local libvirt providers, dedicated domains, and pinned snapshots. The project has recorded live Blackout results. Full paired qualification remains pending. [Libvirt operations](INSTALL.md#blackout) · [Project status](STATUS.md#secure-execution-foundation)
- Diskless native UDP, DNS, and isolation studies launch QEMU directly. The native provider defaults to QEMU 11.0.0 with `pc-q35-11.0` and supports explicit enrollment for QEMU 10.2.1 with `pc-q35-10.2`. It requires the enrolled unprivileged account, loopback-only namespace, and enforcing AppArmor profile. Live qualification remains pending for both versions. [Native host preparation](NATIVE_CONFINEMENT.md) · [Native launcher](../chameleon/qemu_native_launcher.py)

Each live deployment must pass the checks for its own provider, containment, and cleanup. Record the guest-visible CPU profile when comparing results across hosts. The native provider exposes the host's CPU features to the guest. [Live installation](INSTALL.md#live-linux-operations) · [Release gates](ROADMAP.md#release-gates)
