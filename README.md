# Chameleon

Chameleon is a differential software behaviour research project. Its goal is to run reviewed test programs in controlled, offline virtual worlds and compare what was observed across repeatable experiments. Reports will link observations to raw evidence and identify where telemetry was incomplete.

The first target is a single Ubuntu 26.04 LTS host with KVM/QEMU and libvirt. The initial containment design uses a dedicated analysis VM with no virtual network interface. The Linux guest fixtures, evidence, comparison, and research interface are tracked in the [roadmap](docs/ROADMAP.md).

## Project status

This repository is in development. See [status and verification](docs/STATUS.md) for the checks performed in this workspace and the work still required on the Ubuntu host.

- [Vision](docs/VISION.md), [prior art](docs/PRIOR_ART.md), and [architecture](docs/ARCHITECTURE.md)
- [Threat model](docs/THREAT_MODEL.md), [security policy](SECURITY.md), and [engineering decisions](docs/adr/)
- [Experiment qualification](docs/experiments/) and [contributing](CONTRIBUTING.md)

First-party code is licensed under GPL-3.0-or-later. See the [license](LICENSE) and [dependency inventory](docs/DEPENDENCIES.md).
