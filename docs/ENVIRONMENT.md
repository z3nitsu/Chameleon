# Supported environments

## Development and offline research

Use Python 3.12 or later with SQLite support for the CLI, evidence tools, API, and portable tests. Building the browser workspace requires Node.js and npm. Some tests exercise Linux kernel interfaces and skip on other systems. [Installation](INSTALL.md) · [Dependencies](DEPENDENCIES.md)

## Deployment target

The first Linux target is Ubuntu 26.04 LTS on x86-64 with hardware virtualization. Keep storage, guest resources, and any provider privileges scoped to the dedicated deployment. Canonical documents base and hardware enablement virtualization stacks for this release. Record the exact kernel, QEMU, and libvirt versions during qualification. [Ubuntu virtualization stack](https://documentation.ubuntu.com/release-notes/26.04/summary-for-lts-users/#virtualization-stack) · [Resource budgets](ROADMAP.md#resource-budgets)

The managed libvirt profiles require access to their enrolled local provider. The diskless native Ethernet batch defaults to QEMU 11.0.0 with `pc-q35-11.0` and also supports explicit enrollment for QEMU 10.2.1 with `pc-q35-10.2`. Live qualification remains pending for both profiles. [Threat model](THREAT_MODEL.md) · [Native launcher](../chameleon/qemu_native_launcher.py)
