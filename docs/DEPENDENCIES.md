# Dependency inventory

| Component | Role | Licensing and status |
| --- | --- | --- |
| CPython 3.12+ and standard library | Portable control plane and test tooling | Python Software Foundation License and applicable bundled notices. No third-party Python runtime package is required for the foundation. [Python license](https://docs.python.org/3/license.html) |
| KVM and QEMU | Candidate Ubuntu deployment accelerator and emulator | Linux kernel GPL-2.0-only with applicable exceptions and file notices. QEMU overall GPL-2.0, with per-file terms. External tools are not redistributed. [Kernel licensing](https://docs.kernel.org/process/license-rules.html) · [QEMU license](https://www.qemu.org/docs/master/about/license.html) |
| libvirt and `virsh` | Candidate local VM management and inspection | LGPL-2.1-or-later for the libvirt library, with per-component terms. Use the distribution's installed client. [libvirt source license](https://gitlab.com/libvirt/libvirt/-/blob/master/COPYING) |

Network simulation, capture, API, and UI dependencies remain candidates until their milestones. Record adopted versions, source, license, and distribution obligations before shipping a dependency or a VM image.
