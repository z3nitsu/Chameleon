# Chameleon

Chameleon is a differential software behaviour research project. Its goal is to run reviewed test programs in controlled, offline virtual worlds and compare what was observed across repeatable experiments. Reports will link observations to raw evidence and identify where telemetry was incomplete.

The first target is a single Ubuntu 26.04 LTS host with KVM/QEMU and libvirt. The initial containment design uses a dedicated analysis VM with no virtual network interface. Guest execution, evidence collection, comparison, and the research interface are tracked in the [roadmap](docs/ROADMAP.md).

## Foundation CLI

Use Python 3.12 or newer from the repository root.

```sh
python -m chameleon world validate examples/blackout.v1.json
python -m unittest discover -s tests -v
```

World validation prints the effective Blackout configuration and its SHA-256. The default execution timeout is 60 seconds. This foundation accepts version 1 Blackout JSON, with an optional timeout from 1 to 300 seconds.

On an authorized Linux host with a dedicated lab binding, `python -m chameleon preflight <binding.json>` checks the inactive VM and snapshot with read-only libvirt access. Configure it using the [binding template](examples/lab-binding.example.json) and the [preflight contract](docs/experiments/blackout-preflight.md). A passing result covers static inspection only. Fixture execution requires live qualification.

## Project status

This repository is in development. See [status and verification](docs/STATUS.md) for the checks performed in this workspace and the work still required on the Ubuntu host.

- [Vision](docs/VISION.md), [prior art](docs/PRIOR_ART.md), and [architecture](docs/ARCHITECTURE.md)
- [Threat model](docs/THREAT_MODEL.md), [security policy](SECURITY.md), and [engineering decisions](docs/adr/)
- [Experiment qualification](docs/experiments/) and [contributing](CONTRIBUTING.md)

First-party code is licensed under GPL-3.0-or-later. See the [license](LICENSE) and [dependency inventory](docs/DEPENDENCIES.md).
