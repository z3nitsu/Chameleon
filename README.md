# Chameleon

Chameleon runs reviewed test programs in controlled, offline virtual worlds and compares their behaviour across experiments. Reports link observations to raw evidence and identify where telemetry was incomplete.

**[Why did HTTP succeed when DNS timed out?](docs/CASE_STUDY.md)** Follow a five-world KVM study from application receipts to packet records and server logs. Compare two sets of Slow Internet runs while keeping seven control runs fixed.

Start on your own computer with the offline tools. Live v0.1 experiments target Intel and AMD x86-64 Linux systems with KVM/QEMU. Each operator enrolls and qualifies their own dedicated environment. Ubuntu 26.04 LTS is the reference distribution for release testing. [Installation](docs/INSTALL.md) · [Host requirements and test coverage](docs/ENVIRONMENT.md) · [Release gates](docs/ROADMAP.md#release-gates)

## Start without a VM

Use Python 3.12 or newer with SQLite support. Run these commands from the reviewed source checkout, or install a local wheel for the CLI and optional browser workspace. [Wheel installation](docs/INSTALL.md#install-and-verify)

Try a [guided comparison](docs/COMPARISON.md#try-a-comparison-without-a-vm) in a new directory. It creates three synthetic Ghost Internet baselines and two synthetic Broken Internet candidates. No application, VM or network service runs during generation.

```sh
python -m chameleon demo comparison comparison-demo
python -m chameleon verify-report comparison-demo/comparison.json comparison-demo/evidence
```

With the [workspace assets](docs/RESEARCH.md#browser-workspace) installed or built, run `python -m chameleon research serve comparison-demo/evidence --workspace`. In **Compare**, choose `comparison-demo/comparison.json` under **Saved report** and select **Open saved report**. Follow the HTTP 503 response to its raw record. The missing file deletion trace shows when a difference must remain indeterminate.

To validate or compile a world from the checkout, use the example documents.

```sh
python -m chameleon world validate examples/blackout.v1.json
python -m chameleon world compile examples/broken-internet.v1.json
```

World validation prints the effective configuration and its SHA-256. Compilation prints deterministic provider files and shaping parameters for the dedicated simulator. See the [world schema and presets](docs/WORLDS.md).

On Linux, run the local broker demos over private Unix sockets. The enterprise demo exercises shared DNS and HTTP services, independent workstation profiles, and a directed cross-segment rule across concurrent copies of the same network. [Enterprise demo](docs/WORLDS.md#local-enterprise-network-demonstration) · [UDP demo](docs/WORLDS.md#local-broker-demonstration)

For a sealed local evidence bundle, `python -m chameleon evidence verify <root> <experiment_id>` verifies integrity and prints the manifest. Use `python -m chameleon evidence inspect <root> <experiment_id> <event_id>` to inspect an event and read its original bytes in base64. See the [bundle and coverage format](docs/EVIDENCE.md).

Use `python -m chameleon compare <root> --baseline <id> ... --candidate <id> ...` to compare verified evidence cohorts. The same CLI can export a shareable world document and verify source inputs for replay. See the [comparison and replay commands](docs/COMPARISON.md).

Local clients can list runs, filter verified events, inspect exact evidence bytes, compare cohorts, and prepare replay inputs through the Python research API or the authenticated IPv4-loopback service started with `python -m chameleon research serve <root>`. [Research API](docs/RESEARCH.md)

The browser workspace adds an experiment inventory, evidence timelines, side-by-side comparison and editors for world profiles and multi-VM topologies. Use [World study](docs/RESEARCH.md#world-study) to compare all five worlds and follow each result back to application receipts, packet captures and simulator records. Build it from `web/`, then start the same service with `--workspace` and open the local workspace URL it reports. [Build and launch the workspace](docs/RESEARCH.md#browser-workspace)

## Live experiments

On Linux x86-64, use `python -m chameleon network check-kvm` from the existing unprivileged KVM account to check access to the kernel's KVM system API before preparing a lab. Choose the provider for the experiment and qualify your own deployment before running a guest. [Live Linux operations](docs/INSTALL.md#live-linux-operations)

On an authorized Linux host with a dedicated lab binding, `python -m chameleon preflight <binding.json>` checks the inactive VM and snapshot with read-only libvirt access. A passing result covers static inspection only. Fixture execution requires live qualification. [Binding template](examples/lab-binding.example.json) · [Linux operations](docs/INSTALL.md#live-linux-operations)

On a separately qualified Linux lab, `python -m chameleon blackout run` runs the fixed Blackout smoke fixture after paused host admission, restores the blank snapshot, and publishes a verified evidence bundle. `blackout recover` reconciles pending controller state. [Blackout operation and recovery](docs/INSTALL.md#blackout)

For a dedicated connected lab, use `python -m chameleon paired assemble-lab --recipe /path/to/private-recipe.json` to validate and combine the prepared enrollment inputs. Save the output privately and use it with `paired preflight --lab`, which checks the provider, both idle VM baselines, the boot files, and the host link. Once the deployment is qualified, use `paired run`, `paired recover`, and `paired replay` for the reviewed network fixture. [Assemble the paired enrollment](docs/INSTALL.md#assemble-the-paired-enrollment) · [Paired operations](docs/INSTALL.md#paired-connected-worlds)

## Project status

Version 0.1.0 supports reviewed harmless fixtures on qualified Linux deployments. See [supported environments](docs/ENVIRONMENT.md) and [release gates](docs/ROADMAP.md#release-gates) for coverage and limitations. If you downloaded a source archive, [prepare the source directory](docs/INSTALL.md#prepare-a-source-archive) before building or verifying a wheel.

- [Vision](docs/VISION.md), [prior art](docs/PRIOR_ART.md), and [architecture](docs/ARCHITECTURE.md)
- [Threat model](docs/THREAT_MODEL.md), [security policy](SECURITY.md), and [release gates](docs/ROADMAP.md#release-gates)
- [Contributing](CONTRIBUTING.md)

First-party code is licensed under GPL-3.0-or-later. See the [license](LICENSE) and [dependency inventory](docs/DEPENDENCIES.md).
