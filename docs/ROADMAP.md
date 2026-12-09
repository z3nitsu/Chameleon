# Roadmap and v0.1 acceptance

The [status record](STATUS.md) tracks completed work and verified results. Every release gate below starts pending until a test record supplies evidence for it.

## Development sequence

| Milestone | Exit evidence |
| --- | --- |
| 0. Research and architecture | Documented development environment, prior art, module contracts, threat model, decision records, and acceptance criteria |
| 1. Secure execution foundation | Journaled experiment states, dedicated VM identity, positive and negative containment preflight tests, interruption recovery, and a clean snapshot cycle on the target host |
| 2. Virtual worlds | Validation of versioned configurations, fixture observations for four preset worlds, and a bounded custom world |
| 3. Evidence collection | Attributable raw and normalized evidence for each required category, explicit availability status, and recorded handling of incomplete collection |
| 4. Differential analysis | Comparisons backed by repeated baseline runs, reproducible event matching, and traceability to raw evidence |
| 5. Research interface | Local API and research workspace for comparing experiments, inspecting evidence, and coordinating replay through the controller |
| 6. Release qualification | Recorded acceptance runs, security review, resource measurements, installation documentation, dependency licenses, and approved release artifacts |

Native qualification starts with one analysis VM and a dedicated simulator for connected worlds. Blackout disconnects all guest networking. The multi-network architecture extends this to concurrent participants, independent environment instances, and explicit inter-machine permissions. Preflight blocks execution when containment expectations cannot be verified. [Network environments](WORLDS.md#network-environments)

## Resource budgets

Plan for a single analysis guest with 2 vCPUs and 3 GiB RAM and, when required, a simulator with 1 vCPU and 512 MiB RAM. Start with at most 6 GiB of attributable peak host memory across the guests and Chameleon processes and 100 GiB of dedicated project storage for images and retained experiments. Treat these as qualification targets and measure peak memory, CPU usage, run duration, and artifact growth on the intended host. Record the measurement method and any revised budget in the results.

Use a default 60-second execution window and apply the same window to a selected baseline and its comparisons. Use separate deadlines for VM startup, evidence finalization, and cleanup. Test the storage quota with bounded output and confirm that exhausted capacity produces an explicit failure and leaves prior evidence readable.

## Release gates

| Gate | Required test result | Status |
| --- | --- | --- |
| World configuration | All four presets and a supported custom combination validate and produce stable effective configuration hashes. Invalid versions, unknown controls, external access, contradictory settings, and out-of-range shaping values are rejected before execution. | [Static validation passed](../tests/test_worlds.py) for all five configurations. Native world behavior is covered by the separate network and repeatability gates. |
| Containment and snapshot | Check identity, approved device configuration, clean snapshot, and world topology before launch. A harmless fixture runs after checks pass. A mismatched snapshot, a disallowed NIC, a shared device, and unavailable verification each block fixture launch. | Automated tests cover pinned definitions and lifecycle refusals. Connected guests and the full native negative controls still need qualification. [Admission and negative controls](THREAT_MODEL.md#admission-and-negative-controls) |
| Network scope | For Blackout, verify that the guest has no network interface attached. For connected worlds, verify the intended simulator exchanges and inspect independent host-side observations for denied paths to the host, unapproved peers, LAN, and internet. Record checks before launch and after cleanup. | Automated checks cover zero-NIC observations and ruleset validation. The connected deployment still needs live qualification. [Network scope](THREAT_MODEL.md#admission-and-negative-controls) |
| Multi-network isolation and attribution | Admit concurrent machines on separate segments. Verify a shared local service gives two machines their enrolled responses, an explicit connection succeeds, and unapproved peers and independent environments remain inaccessible even with identical address plans. Resolve traffic at the trusted adapter port and reject stale observations. Verify cleanup under concurrent load. | Broker tests cover cross-segment UDP, per-machine DNS replies, overlapping address isolation, and independent retirement. Native provider, multi-VM delivery, and containment remain pending. [Network fixture qualification](WORLDS.md#udp-peer-qualification-fixture) |
| Repeatable observations | Run one unchanged fixture under at least three repeated baseline experiments and under each other preset. Record expected DNS and HTTP results where those channels are available and validate bounded timeouts for slow or disconnected cases. | Pending |
| Evidence | Retain raw and normalized process, filesystem, network, exit-status, resource, and lifecycle evidence for positive controls. A complete quiet run records observed absence within collection scope. An interrupted collector records partial or unavailable coverage and supports no absence claim. Each report records provenance and known limitations. | Pending |
| Comparison | Verify shared and differing process, filesystem and network activity, outcome, timing, and resource observations in both CLI and research workspace. Ignore documented nondeterminism for matching while retaining raw values. Report opaque or unavailable evidence without inferring a difference or assigning causation. | Automated CLI and browser tests cover stored evidence comparisons. Native cross-world repeatability remains pending. [Development verification](STATUS.md#development-verification) |
| Raw inspection | Follow the evidence references for at least one process, filesystem, and network comparison entry to the correct artifacts in both interfaces. Detect missing or changed artifacts and reject disallowed artifact paths. | Automated tests cover byte locators and invalid artifacts. Native network evidence remains pending. [Development verification](STATUS.md#development-verification) |
| Replay | Recreate the effective world, fixture identity, approved VM and snapshot, and collector settings from an eligible recorded experiment. Verify a distinct replay experiment ID and link to the source run. Preserve original evidence and report missing inputs explicitly. | Replay preparation and managed lifecycle tests cover provenance and mismatch refusal. Connected-world qualification remains pending. [Replay](COMPARISON.md) |
| Recovery | Test cancellation, timeout, controller restart during execution, collector failure, and cleanup failure. Retain terminal outcomes and available evidence. Verify reset to the clean state or quarantine that blocks another run until recovery checks pass. | Automated tests cover cancellation and lost acknowledgements. Native fault qualification remains pending. [Blackout process-death qualification tool](../tools/qualify_blackout_recovery.py) |
| Resource use | Run the qualification suite on the intended hardware. Capture resource and storage measurements, demonstrate one active experiment at a time, and validate bounded output and quota failure handling. | Collection and storage fault paths have automated coverage. Repeated active workloads and native storage qualification remain pending. [Host resource observations](COLLECTION.md#host-qemu-resource-observations) · [Evidence storage qualification tool](../tools/qualify_evidence_quota.py) |

Attach test logs and sanitized artifact references to each acceptance record. Record the tested commit, dependency versions, target host configuration, fixture and world hashes, and any deviations. A release candidate requires all gates to pass on the intended host.
