# Dependency inventory

| Component | Role | Licensing and status |
| --- | --- | --- |
| CPython 3.12+ and standard library | Portable control plane and test tooling | Python Software Foundation License and applicable bundled notices. No third-party Python runtime package is required for the foundation. [Python license](https://docs.python.org/3/license.html) |
| SQLite via the standard-library `sqlite3` module | Local controller journal and lease | SQLite's deliverable is in the public domain. [SQLite copyright](https://sqlite.org/copyright.html) |
| KVM and QEMU | Candidate Ubuntu deployment accelerator and emulator | Linux kernel GPL-2.0-only with applicable exceptions and file notices. QEMU overall GPL-2.0, with per-file terms. External tools are not redistributed. [Kernel licensing](https://docs.kernel.org/process/license-rules.html) · [QEMU license](https://www.qemu.org/docs/master/about/license.html) |
| libvirt and `virsh` | Local read-only VM inspection and candidate VM management | Mostly LGPL-2.1-or-later with per-component terms. Use the distribution's installed client. [libvirt project licensing](https://libvirt.org/governance.html#licensing) |
| CoreDNS | Target of offline DNS configuration export | Apache-2.0. External simulator dependency, with the deployed build and version pending qualification. [CoreDNS license](https://github.com/coredns/coredns/blob/master/LICENSE) |
| NGINX | Target of fixed HTTP response export | BSD-2-Clause. External simulator dependency, with the deployed build and version pending qualification. [NGINX license](https://nginx.org/LICENSE) |
| Linux netem and iproute2 | Target of offline link shaping plan | Kernel and external user-space components use GPL terms with source-level notices. Record the installed kernel and `tc` versions during qualification. [iproute2 license](https://github.com/iproute2/iproute2/blob/main/COPYING) |

Capture, API, and UI dependencies remain candidates. Record adopted versions, source, license, and distribution obligations before shipping a dependency or VM image.
