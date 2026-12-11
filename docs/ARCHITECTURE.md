# Architecture

This specification describes the v0.1 architecture. Automated coverage and remaining release gates are tracked in the project status. [Project status](STATUS.md)

Chameleon runs reviewed Linux fixtures under controlled network conditions and records the evidence needed to compare executions. The libvirt provider manages dedicated KVM guests with enrolled snapshots, and the native provider launches reviewed diskless QEMU guests on private streams. Offline research tools operate on sealed evidence independently of either execution provider. Live deployments qualify their own provider, topology, and cleanup. [Supported environments](ENVIRONMENT.md)

## Module contracts

The controller owns orchestration. Modules exchange typed records through Python interfaces and versioned schemas. Hypervisor handles, XML, packet decoders, and database connections stay inside their respective adapters. Every side-effecting operation reports a result or an explicit failure and has a bounded deadline. Cleanup operations are idempotent, including after a caller loses the result of a request.

| Module | Contract | Responsibility |
| --- | --- | --- |
| Controller | Accept a `RunSpec`, assign a `RunId`, emit lifecycle records, support cancellation and recovery. | Hold the lab lease, authorize the transition to execution, and persist run, cleanup, and evidence outcomes. |
| Virtualization adapter | Inspect an owned `LabBinding`, restore the selected baseline, inspect post-restore state, start, observe, stop, and verify reset. | Check UUID, storage, snapshot, resources, and effective device identity. Map provider-specific errors into typed results. |
| World engine | Validate a versioned configuration, resolve it to a `WorldPlan`, report capability and verification results, and release applied resources. | Retain the resolved declarative configuration and digest. Reject configurations the selected backend cannot enforce. |
| Evidence collectors | Declare a collector identity, version, and observed event classes. Prepare, begin, stop, and finalize evidence with coverage and loss counters. | Preserve bounded raw artifacts and produce observations that reference the source. |
| Evidence store | Reserve a run, append lifecycle and observation records, register checksummed artifacts, and publish a manifest. | Own storage names, bounds, access rules, atomic publication, and incomplete-run detection. |
| Comparison engine | Read manifests and normalized observations under a versioned normalization policy and emit a `ComparisonReport`. | Compare recorded, compatible executions. Link results to source observations and explain uncertainty. |
| Interface | Submit validated requests, query state, cancel runs, compare runs, inspect evidence, and create replay requests. | Keep CLI, API, and future research UI clients of the same controller and read-side contracts. |

`RunSpec` includes a fixture ID and expected SHA-256, a resolved world, a bounded timeout, and a provisioned lab binding. `LabBinding` identifies the dedicated local hypervisor connection, allowed domain UUID, snapshot identity, approved baseline and storage, device policy, and a resource budget. The operator provisions this binding separately. Experiment requests cannot select arbitrary host paths, commands, or hypervisor objects. A capability mismatch or missing containment evidence rejects the run.

## Lifecycle and recovery

Each exclusive lease is scoped to a provisioned lab. One run is admitted at a time, including across controller processes. The controller persists the run identity and intended side effects before operations whose result may be lost on interruption.

1. **Validate.** Validate the fixture, world, host capability, selected target, approved snapshot, and resource limits. Acquire the lab lease and reject a pending recovery or an unverified idle state.
2. **Restore.** Restore the approved powered-off baseline. Re-read the inactive device, storage, and baseline state. Require a match with policy before startup and reject saved-state resumes.
3. **Apply world.** Realize the declared supported topology and settings, then verify the resulting configuration. Blackout requires zero guest NICs.
4. **Prepare collection.** Open bounded, run-scoped destinations and record each collector's intended coverage. For live collectors, confirm readiness before allowing the fixture to run.
5. **Start and observe.** Check actual startup state while guest execution remains blocked. A candidate path is libvirt paused start followed by inspection and resume. Execute the reviewed fixture only after the checks pass. Use a host monotonic deadline and record UTC timestamps for correlation.
6. **Stop and finalize.** Stop execution at fixture exit, the host deadline, cancellation, or a collection failure that invalidates the run. Bound shutdown and verify the dedicated guest is off before finalizing its outputs. Record missing frames and artifact limits explicitly.
7. **Restore and verify.** Reset the owned lab to the approved idle baseline and verify cleanup. Retain a durable quarantine state when a reset fails or its outcome is uncertain. Recover through reconciliation of the same owned lab before accepting another run.
8. **Publish.** Publish a manifest and report, including failure, rejection, timeout, cancellation, or interrupted status when applicable. If publication fails, startup recovery identifies the incomplete run from the reservation and journal.

Run lifecycle, fixture outcome, evidence coverage, and cleanup status are independent. A captured nonzero fixture exit is an execution observation. A failed required collector or unverified cleanup prevents a successful run result. A run can preserve useful partial evidence even when its experiment failed.

If capacity prevents the controller from recording intermediate evidence status after stop, reset and idle verification still require their normal journal writes. The terminal transaction can then save the evidence status together with cleanup and outcome. If that transaction fails, the run remains pending for reconciliation.

The concrete libvirt path must verify snapshot identity, full restore metadata, inactive end state, and storage ownership before any restore. Snapshot reversion replaces guest state, so runtime binding and operator authorization are specific to the dedicated disposable domain. [libvirt snapshot commands](https://www.libvirt.org/manpages/virsh.html#snapshot-revert)

The Blackout preflight can inspect an operator-enrolled offline QCOW2 disk and separately compare an already-paused domain with its pinned inactive definition. Both return structural receipts. The Blackout controller binds live paused admission, a same-run resume receipt, and verified reset to one durable deployment. [Blackout preflight and operation](INSTALL.md#blackout)

The read-only paused smoke admission check takes the controller's run ID and a prepared enrollment. It brackets QEMU runtime inspection with matching paused libvirt state, the original current snapshot, and both XML definitions. The boot artifacts and virtlogd profile must still match preparation. The console must be the same enrolled private, empty file with no rollover backups. The caller holds the lab lease and owns the transition from these observations to execution.

The CLI pins one state root per VM. The Blackout backend commits an intent before each libvirt mutation and separately records a successful reply. An unacknowledged call reserves the lab for independent reconciliation. The controller persists terminal outcome and cleanup before publishing the verified bundle, and keeps publication pending until it can confirm the published record. The status command reads the existing controller journal and observes the Linux writer lease independently of guest admission. [Managed run status](RESEARCH.md#managed-run-status)

`NetworkSmokeSession` adds an operator-started Blackout run for the reviewed network fixture. It shares the physical-domain registry with Blackout smoke and uses the same controller and mutation journal filenames. A competing deployment or incomplete state pair is refused. A qualified observer must independently attribute the bounded console to the paused QEMU generation and enrolled logger. Before resuming, the control adapter requires the same observation again. Recovery uses the original world and can publish committed evidence after verifying cleanup. The local console authorization lasts for the lifetime of the controller process. [Session](../chameleon/network_smoke_session.py) · [Control adapter](../chameleon/network_smoke_control.py)

The zero-NIC direct-file profile enrolls one dedicated root `virtqemud` or `libvirtd` generation with an explicit UNIX endpoint and exactly one visible QEMU domain. It verifies the provider's root and mount view, driver configuration provenance and both tmpfs caps before provider mutations. The monolithic enrollment also pins its daemon configuration and all three local listeners. The session keeps its journals and VM disk outside the log mounts. Admission matches the serial append descriptors and the separate standard diagnostic descriptors to the capped files. The controller binds the run and replay to this deployment. [Provider policy](../chameleon/network_smoke_direct_logs.py) · [Kernel tmpfs limits](https://docs.kernel.org/filesystems/tmpfs.html)

### Managed paired connected worlds

The Python `PairedNetworkSmokeSession` takes an explicitly authorized, typed `PairedNetworkSmokeLab` and a private state root. It binds the fixed network fixture and one enrolled Ghost Internet, Broken Internet, Slow Internet, or Custom world to the two domains, their disks and snapshots, and both guest images. Both physical-domain registry entries must identify the same deployment and state root. One controller lease covers the pair. Separate role journals record provider intents and acknowledgements, and a paired journal binds startup observations to the same run. [Operator session](../chameleon/paired_network_smoke_session.py) · [Paired enrollment](../chameleon/paired_state.py)

After both restores are acknowledged, the controller records the host boot, provider and link observations before either VM starts paused. Admission checks the paused QEMU generations, live TAP attachments, serial and diagnostics writers, and host link continuity. The simulator resumes first. The paired journal retains the first verified simulator startup prefix and its link and service record offsets while analysis remains paused. Analysis resumes only after the controller revalidates that durable record and repeats the live checks. [Paired backend](../chameleon/paired_network_smoke_backend.py) · [Startup observations](../chameleon/paired_startup.py)

Cleanup stops and resets both owned domains and verifies their idle baselines and the enrolled provider and host link policy. Recovery can finish cleanup or publication without resuming either guest. When publication needs the already committed simulator startup prefix, it revalidates the journal record and restores those bytes to the evidence spool before sealing. The startup index records the matching before-start host observations and the admitted role identity digests. An existing legacy index stays byte-identical during retry. An unacknowledged provider call quarantines the pair for operator reconciliation. This checkpoint has portable coverage. Native validation on a separately provisioned dedicated KVM/libvirt environment remains pending. [Paired journal](../chameleon/paired_run_journal.py) · [Verification status](STATUS.md)

## Worlds and fixtures

Network environments compose world profiles with independent segments, shared offline service frontends and directed machine-to-machine policy. The topology validator and attachment attribution use logical IDs and adapter-provided identities. The Linux paired runner is the existing deployment specialization. The managed QEMU batch checks the full adapter scope before launch and records a separate ownership and retirement state for each guest. [Network environment schema](WORLDS.md#network-environments) · [Managed QEMU batch](../chameleon/qemu_managed_batch.py)

The private Ethernet broker consumes framed streams from an admitted port set. Native admission binds each stream to its verified QEMU attachment, while the local demonstration owns both ends of each anonymous socketpair. Both use the same port policy, service workers and capture limits. The local packet uses a distinct evidence scope and records only this demonstration's broker and peer-stream observations. [Local broker demonstration](WORLDS.md#local-broker-demonstration)

A versioned schema validates supported keys, types, sizes, timeout ranges, and combinations. Start with strict JSON input and reject duplicate keys. Add YAML after choosing a safe parser that enforces the same duplicate-key and input limits. Hash the canonical resolved document, including defaults and schema version, and preserve the submitted document when supplied. The resolved plan must always prohibit external connectivity and require baseline restoration.

| World | Planned behavior |
| --- | --- |
| Blackout | Zero guest NICs. The guest can still report socket calls and their outcomes through qualified in-guest collection. |
| Ghost Internet | A dedicated simulator returns deterministic DNS records and harmless local HTTP content. |
| Broken Internet | A dedicated simulator returns declared DNS failures and HTTP errors. A fixture can use distinct configured lookups and a known simulator address to exercise both conditions without requiring a successful lookup first. |
| Slow Internet | A qualified simulator applies a bounded latency, loss, and timeout profile. Record the observed impairment and seed where supported. Treat stochastic conditions as distributions across repeated runs. |
| Custom World | A strict composition of supported options that preserves the same containment policy. |

The simulator is a second, separately owned guest confined to the experiment's private layer-2 segment. It serves responses locally. Validate the selected topology on the deployment host before enabling any network world. Evaluate INetSim against the required deterministic DNS and HTTP response matrix with the same containment checks. See [prior art](PRIOR_ART.md).

The current world layer validates all five v1 profiles and compiles fixed CoreDNS and NGINX settings and a structured Linux netem plan. Applying that plan depends on separate provider and containment qualification. [World schema and export](WORLDS.md)

The reviewed Blackout image binds the fixture source digest to the pinned initramfs. A fixed guest supervisor runs strace and the fixture with fixed arguments and unprivileged guest credentials. Fixture installation, image construction, and refresh are separate operator workflows. The serial path exports bounded output with an enrolled log inode and the independently checked host log rotation policy. Fixture completion and observer coverage retain separate provenance. [Collection](COLLECTION.md) · [libvirt character device backends](https://www.libvirt.org/formatdomain.html#host-interface)

Set an execution timeout, host-controlled disk and capture caps, and a limit of one active experiment per deployment. Size an experiment for its full enrolled guest roster and verify headroom under representative host load. The roadmap gives starting budgets for one analysis guest and an optional simulator. [Resource budgets](ROADMAP.md#resource-budgets)

## Evidence and provenance

The local v1 bundle writer seals a validated manifest and a normalized event log alongside checksummed raw artifacts. The CLI verifies sealed bundles and looks up an event's raw byte range. A deployable collector stack and reconciliation of unsealed bundles remain pending. [Evidence format and limits](EVIDENCE.md)

The ingestion boundary attaches original fixture stdout, eligible DNS events from a supplied PCAP, server-side HTTP observations from the simulator access log, and supported Blackout smoke observations from independently attributed console, trace and wait streams. It retains typed decoding issues and leaves coverage and execution outcome to the owning controller and collector. [Capture ingestion](COLLECTION.md)

The zero-NIC network-smoke evidence store records the effective world, fixture, lab and collector policy before startup. It keeps bounded console bytes in a private spool so the controller can release the VM before sealing the bundle. Publication checks the durable cleanup outcome and verifies existing bundles against the staged bytes. The managed stores share a one-candidate publication path keyed by run ID, so interrupted writes can be retried without accumulating additional copies. An interrupted collection can preserve positive process observations with partial coverage. [Network smoke store](../chameleon/network_smoke_store.py) · [Managed publication](../chameleon/managed_evidence.py)

Independent evidence storage pins a separate filesystem in the operator enrollment and claims its private directory for the exact deployment and state directory. Existing claims require read-only checks, so an evidence volume with no free space can still be opened for journaled cleanup. The publisher keeps its spool and atomic rename on the enrolled volume. [Evidence storage](EVIDENCE.md#independent-evidence-storage)

The paired checkpoint adds sealed deployment provenance, the original startup prefix and its byte-range index to the fixture console, trace and wait evidence. Startup records describe guest-local link configuration and service readiness. Fixture network receipts remain self-reports. The optional packet collector retains PCAP and socket metadata for UDP DNS and selected TCP setup at the analysis TAP. The optional HTTP collector retains the stopped simulator console and peer-scoped NGINX access rows with exact locators in both artifacts. Each collector declares partial coverage over its positive observations. [Paired evidence](../chameleon/paired_network_smoke_evidence.py) · [HTTP evidence index](../chameleon/paired_http_evidence.py) · [Network smoke store](../chameleon/network_smoke_store.py)

Use bounded JSON Lines for normalized records and raw streams where appropriate, and preserve original binary captures separately. A manifest indexes artifact IDs, content hashes, and sizes. Metadata can move into SQLite when query requirements justify it. The manifest and artifact checksums remain the portable representation, and an index can be rebuilt from them. Publish finalized metadata atomically and preserve partial, explicitly marked data after interruption.

Each record includes schema version, experiment ID, event ID, event type, source and collector version, source sequence, observation timestamp and clock basis, and a raw artifact reference with a byte range or record locator where possible. The event payload is specific to the observation type. Guest-provided timestamps, identity, and measured values retain their attributed source and confidence limits. UTC supports alignment across providers. Monotonic elapsed time within the same clock domain supports duration calculations.

The initial schema covers lifecycle events, process start and exit with parent relationships, file create/modify/delete, DNS query and response, HTTP request and response, connection attempts and outcomes, fixture exit status, and resource measurements. Provider coverage defines what can be claimed. Process IDs and operating-system user IDs require source context. A filesystem before/after snapshot cannot represent short-lived files, a packet capture cannot see a failed socket call that emitted no packet, and encrypted traffic does not provide plain HTTP content without a qualified observer.

The manifest preserves experiment ID, fixture SHA-256, submitted and resolved world configurations and digest, VM and snapshot identity, baseline image digest, collector versions, intended and actual observation windows, raw artifacts and hashes, per-source collection status, execution and cleanup outcomes, known limitations, and errors. Collection status is evaluated for each event class and time window. An empty, complete observation window supports observed absence within that scope. Missing, interrupted, or limited sources yield unavailable or partial coverage.

## Comparison and replay

The CLI compares verified evidence cohorts, exports immutable replay inputs, and admits eligible Blackout replays through the same enrolled controller. A replay uses a fresh run ID, preserves the source evidence, and records its own cleanup outcome. The paired operator session checks the sealed source's pair enrollment, world, collector policy and simulator startup bytes before scheduling replay. Native paired replay and network collector qualification remain pending. [Comparison and replay contracts](COMPARISON.md)

Compare normalized records only after checking fixture hash, baseline and collector compatibility, schema, and coverage. Record meaningful differences in world configuration while surfacing other configuration drift. Normalize process identity with observed image and parent lineage, retaining ambiguous matches. Normalize temporary names through explicit fixture rules. Retain original values, counts, and raw references. Version the normalization policy and report any ignored fields. Group comparable activity across runs and retain the per-run evidence for shared events, unique observations, process trees, file and network activity, outcomes, timing, and resource usage.

Repeated baseline runs establish observed variability. Show baseline denominators, use comparable collection windows, and report sample size. A single contrast supports a descriptive observation. The report separates what was observed, where it was observed, and the strength of the comparison. Timing summaries describe measured distributions and clock limitations.

Replay submits a new experiment from the saved resolved configuration, fixture digest, baseline identity, limits, and supported seeds. It links the new run to its source and uses the same validation and containment gates as any other run. Missing fixture versions or backend capabilities produce a rejection. A successful replay reproduces the declared conditions within documented tolerances.

## Interfaces and sequencing

The CLI exposes Blackout execution, recovery, and replay. The paired Ghost checkpoint uses the authorized Python operator session. The React and TypeScript workspace uses the local Python research API for bounded inventory, event filtering, raw inspection, comparison, replay preparation, and world validation. The loopback service serves three fixed built assets on the same origin as the API. Both interfaces use the same evidence and comparison models. Browser credentials stay in page memory. [Local research API and workspace](RESEARCH.md)
