# Dependency inventory

| Component | Role | Licensing and status |
| --- | --- | --- |
| CPython 3.12+ and standard library | Portable control plane and test tooling | Python Software Foundation License and applicable bundled notices. No third-party Python runtime package is required for the foundation. [Python license](https://docs.python.org/3/license.html) |
| SQLite via the standard-library `sqlite3` module | Local controller journal and lease | SQLite's deliverable is in the public domain. [SQLite copyright](https://sqlite.org/copyright.html) |
| KVM and QEMU | Candidate Ubuntu deployment accelerator and emulator | Linux kernel GPL-2.0-only with applicable exceptions and file notices. QEMU overall GPL-2.0, with per-file terms. External tools are not redistributed. [Kernel licensing](https://docs.kernel.org/process/license-rules.html) · [QEMU license](https://www.qemu.org/docs/master/about/license.html) |
| libvirt and `virsh` | Local read-only VM inspection and candidate VM management | Mostly LGPL-2.1-or-later with per-component terms. Use the distribution's installed client. [libvirt project licensing](https://libvirt.org/governance.html#licensing) |
| Static BusyBox | Guest init and pinned image construction | GPL-2.0-only for the complete executable. The test uses an operator-supplied binary and keeps it private with the image. [BusyBox license](https://busybox.net/license.html) |
| Ubuntu CPython 3.14 and strace 6.19 | Reviewed Blackout guest runtime and process and file tracing | Python Software Foundation License and bundled notices for Python. LGPL-2.1-or-later for strace itself with separate terms for bundled headers. Package dependencies retain their distribution notices. [Python license](https://docs.python.org/3.14/license.html) · [strace license](https://raw.githubusercontent.com/strace/strace/v6.19/COPYING) |
| CoreDNS | Target of offline DNS configuration export | Apache-2.0. External simulator dependency, with the deployed build and version pending qualification. [CoreDNS license](https://github.com/coredns/coredns/blob/master/LICENSE) |
| NGINX | Target of fixed HTTP response export | BSD-2-Clause. External simulator dependency, with the deployed build and version pending qualification. [NGINX license](https://nginx.org/LICENSE) |
| Linux netem and iproute2 | Target of offline link shaping plan | Kernel and external user-space components use GPL terms with source-level notices. Record the installed kernel and `tc` versions during qualification. [iproute2 license](https://github.com/iproute2/iproute2/blob/main/COPYING) |
| React and React DOM 19.3.1 | Local browser workspace | MIT. Bundled locally with applicable notices retained. [React license](https://github.com/facebook/react/blob/v19.3.1/LICENSE) |
| Node.js 22+, TypeScript 7.0.2, and esbuild 0.28.2 | Browser workspace build tooling | Toolchain and transitive dependency versions are recorded in `web/package-lock.json`. TypeScript is Apache-2.0. esbuild and the React type definitions are MIT. [TypeScript license](https://github.com/microsoft/TypeScript/blob/main/LICENSE.txt) · [esbuild license](https://github.com/evanw/esbuild/blob/master/LICENSE.md) |
| Playwright Core 1.65.2 | Browser integration tests against an installed Chromium executable | Apache-2.0. Test dependency only. [Playwright license](https://github.com/microsoft/playwright/blob/main/LICENSE) |

Capture, API, and UI dependencies remain candidates. Record adopted versions, source, license, and distribution obligations before shipping a dependency or VM image.
