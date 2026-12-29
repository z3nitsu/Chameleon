# Local research API

`chameleon.research_api.ResearchAPI` is the Python read interface for a private evidence root, for example the `evidence` directory under an operator's enrolled controller state. The operator can supply a second local `Path` as `candidate_root` for fixture profiles, platform observations, world studies and saved comparisons. A caller supplies experiment and event IDs to look up records. All operations work offline.

| Operation | Result and limits |
| --- | --- |
| `list_runs(after_run_id=None, limit=20, source="primary")` | Lists direct run directories in ascending experiment ID order. It validates sealed manifests and initial metadata, including collector IDs and versions. Unavailable runs have an empty `collectors` list. It scans at most 512 directory entries and returns up to 20 rows. |
| `events(run_id, event_type=None, collector_id=None, after=0, limit=32, source="primary", manifest_sha256=None, text=None)` | Returns up to 64 verified events in stored order, matching coverage records, collector versions, execution and cleanup outcomes, and an offset in the filtered stream for the next page. Use the same filters and manifest digest for subsequent pages. Interpret timestamps using each event's clock basis and domain. |
| `event_window(run_id, anchor_event_id, limit=64, manifest_sha256=None)` | Returns a bounded window centered around a verified event, in stored order, on its exact collector and clock. The zero-based `start_index` and `matching_count` describe the window within that retained source. |
| `file_activity(run_id, manifest_sha256=..., source="primary", after=0, limit=64)` | Pages file observations in stored order with the original [process start](#file-activity) when attributable. |
| `process_tree(run_id, manifest_sha256=..., source="primary", after=0, limit=64)` | Reconstructs process links across the verified run before returning up to 64 nodes. Each node includes the original start, exit or both. [Process relationships](#process-relationships) |
| `inspect(run_id, event_id, manifest_sha256=None)` | Verifies the bundle and returns the raw artifact ID, byte offset, length, and Base64 encoding of the original span. The event determines the locator. |
| `compare(baseline, candidate)` | Verifies and compares up to eight distinct run IDs per cohort, within the comparison engine's combined evidence limits. Comparison findings retain their raw evidence references. |
| `fixture_profiles(baseline, candidate)` | Reads the baseline from the primary root and the candidate from the enrolled candidate root, or from the primary root when serving one. Returns the bounded descriptive report for the pinned `network-smoke` fixture. |
| `platform_observations(baseline, candidate)` | Describes supervised Linux application runs in the primary root and Windows Sysmon selections in the candidate root. Counts observed runs separately and retains coverage and raw event references. [Scope and limits](COMPARISON.md#linux-and-windows-observations) |
| `verify_world_study(raw, plan_sha256=..., connected_source="primary")` | Verifies the canonical selection digest, reopens each sealed run and returns the version 6 five-world report with timing and resources. |
| `verify_saved_report(raw, candidate_source=None)` | Recomputes a saved strict comparison, fixture profile or platform observation report using the report's manifest digests. Returns `kind`, the SHA-256 of the original file bytes, the selected `candidate_source`, and the recomputed `report`. |
| `verify_broker_isolation(raw)` | Replays a fixed local broker isolation packet up to 128 KiB. Returns its SHA-256 and the original ASCII trace row, including the terminating line feed, for each control. Offsets and lengths are relative to the decoded `broker_jsonl` field for that control's ingress port. |
| `inspect_fixture_receipt(run_id, kind, source="primary", manifest_sha256=None)` | Verifies the bundle and returns the exact retained DNS, HTTP, or terminal receipt bytes. The server derives the locator from the verified fixture stdout. |
| `paired_startup(run_id, manifest_sha256=..., source="primary")` | Reopens the sealed enrollment and startup evidence. Returns the original index and its digest when retained. |
| `paired_packets(run_id, manifest_sha256=..., source="primary", record=None)` | Verifies the entire paired TAP capture and returns the selected source and packet records in capture order, including packets without a normalized event. Select one record to read its original bytes. |
| `network_corroboration(run_id, manifest_sha256=..., source="primary")` | Matches the pinned fixture receipts with independently retained TAP and simulator access log observations. Returns the protocol verdicts and original event locators. |
| `list_udp_probe_packets(after_run_id=None, limit=20)` | Lists canonical packet run IDs with ordinary completion markers in the operator-selected `udp_packet_root`. It scans at most 512 entries and returns up to 20 IDs. |
| `udp_probe_packet(run_id)` | Runs the offline packet verifier and returns its report, including the manifest SHA-256 and broker evidence locators. |
| `inspect_udp_probe_exchange(run_id, outcome, manifest_sha256=...)` | Re-verifies the selected packet and returns the exact broker JSONL record and its byte range from that manifest. |
| `inspect_udp_probe_workload_resources(run_id, manifest_sha256=...)` | Re-verifies the complete measured batch and returns the original kernel counter record in base64 with its artifact SHA-256. |
| `list_dns_frontend_studies(after_run_id=None, limit=20)` | Lists candidate run IDs within the dedicated `dns_study_root`, using the same bounded completion-marker inventory. |
| `dns_frontend_study(run_id)` | Replays the complete retained DNS study and returns the verified report, including each client's response and original artifact ranges. |
| `inspect_dns_frontend_study_artifact(run_id, kind, manifest_sha256=..., instance_id=..., machine_id=...)` | Replays the complete packet and returns the exact selected broker row or console receipt in base64 from the pinned manifest. |
| `list_isolation_studies(after_run_id=None, limit=20)` | Lists candidate run IDs within the independent `isolation_study_root`, using the bounded completion-marker inventory. |
| `isolation_study(run_id)` | Verifies the complete managed UDP isolation study across both enrolled environments and reports controls, recorded guest receipts, and any workload measurement. |
| `inspect_isolation_study_artifact(run_id, kind, manifest_sha256=..., ...)` | Returns the exact selected broker row, console phase, or workload record from a fully verified pinned packet. |
| `recorded_world(run_id, source="primary")` | Verifies the sealed bundle and returns the experiment ID, effective world, and world SHA-256. It accepts verified sealed runs with unsuccessful outcomes or unavailable collection coverage. |
| `prepare_replay(run_id)` | Reads the verified source and returns its recorded lab, fixture, world, collector and coverage requirements. The [Blackout controller](COMPARISON.md) owns execution and admission. |

Typed results serialize with `to_dict()`. Methods such as fixture profiles and network corroboration return report dictionaries. `ResearchAPIError.problem` carries a stable error code for invalid requests, unknown run or event IDs, unavailable evidence, budget limits, and incompatible operations. Inventory labels its verification scope as `manifest-only`. Event pages, event windows, and inspection verify the event log and raw artifacts, so their I/O cost depends on the full run even for a small response.

To search a run, supply its pinned manifest digest and 1 to 256 printable characters, including at least one non-space character. The HTTP search takes the text in the request body. It compares literal substrings without regard to case in each event ID, kind, collector ID, payload key and decoded payload value. It does not read arbitrary raw bytes as text. The service verifies the timeline before filtering and counts matches before pagination. For the next page, keep the same query, filters, source and digest and use the returned `next_cursor` as `after`.

Coverage and observed absence describe the original collector and event type, independently of text filtering. Zero matches say only that the verified observations contained no matching field. A search cannot establish that an event never happened.

For managed Blackout smoke and quiet runs, the API reconstructs observations from the retained supervisor frames before applying an event filter, opening a timeline window, or inspecting bytes. It refuses a missing or changed event even if the stored event log matches its manifest. Partial collections can still expose verified observations. An empty filtered page alone does not establish absence. [Blackout verification](COLLECTION.md#verify-retained-blackout-observations)

Event pages include `observed_absence`, a subset of `coverage` for file operations ruled out within a complete [quiet Blackout trace](COLLECTION.md#quiet-blackout-control). The API selects these records using the event type and collector filters before pagination. An empty list means the page supplies no such finding. Other profiles and incomplete traces always return an empty list.

Keep the root, its ancestors, and evidence writers under trusted operator control. Bundle hashes verify integrity against stored metadata. Evidence and replay provenance can contain private data. Display observed payloads and inspected bytes as data in any client.

## Process relationships

Use the manifest digest from the selected run. The CLI, Python API and authenticated service share the same [process tree](../chameleon/process_tree.py).

```sh
chameleon evidence process-tree "$EVIDENCE_ROOT" "$RUN_ID" --manifest-sha256 "$MANIFEST_SHA256"
chameleon evidence inspect "$EVIDENCE_ROOT" "$RUN_ID" "$EVENT_ID" --manifest-sha256 "$MANIFEST_SHA256"
```

The tree groups starts and exits within each collector ID and version. It assumes one PID namespace per source. It uses stored sequence order, including intervening file and other events. A start links to its reported parent only when exactly one earlier start for that PID remains attributable. An exit closes that generation. Later reuse of the PID creates a new node. A sequence gap ends PID-only associations for that source. In a [Sysmon selection](EVIDENCE.md#import-selected-sysmon-xml-records), the verified record set also binds each observation to a single process GUID and image. Overlapping starts remain ambiguous and their exit is shown separately.

Read `parent_status` and `lifetime_status` before interpreting a branch. A top-level node may be a process with an unreported or unresolved parent, a reported parent PID of zero, a self-reference, or an exit without an attributable start. Missing events establish neither absence nor continued execution. These are within-run observations. The separate [comparison](COMPARISON.md) uses normalized process identities for matching across runs.

The result lists parents before descendants, with siblings in recorded order. `parent_event_id` names the parent's original start. `depth` and `child_count` apply to the entire tree. Pass a non-null `next_cursor` as `--after` on the same pinned run for the next page. `matching_count` counts nodes. Each start and exit carries an event ID, source clock and original raw locator. Use the inspect command to verify either end of a lifetime.

## File activity

Use the selected manifest digest and read each non-null `next_cursor` as the next `--after` value. Only file observations count toward the page limit. A process start from an earlier portion of the run can still appear beside its file operation.

```sh
chameleon evidence file-activity "$EVIDENCE_ROOT" "$RUN_ID" --manifest-sha256 "$MANIFEST_SHA256"
chameleon evidence inspect "$EVIDENCE_ROOT" "$RUN_ID" "$EVENT_ID" --manifest-sha256 "$MANIFEST_SHA256"
```

Each record contains the original `event`, its `attribution` and an optional `process_start`. Use either event ID to inspect its original byte range. The [projection](../chameleon/process_tree.py) checks the full verified stream in collector sequence order before returning a page. It assumes one PID namespace per collector ID and version.

| Attribution | Evidence at the operation |
| --- | --- |
| `linked` | A single observed start for this PID remained active in the same uninterrupted source sequence. |
| `unreported` | The file observation omitted the PID. |
| `unresolved` | No start was available in this sequence. An exit or sequence gap can cause this. |
| `ambiguous` | Multiple starts overlap for this PID. |

A later PID reuse cannot redirect a previous link. Recorded paths retain their original spelling. Equal paths can refer to different files, and the operations alone cannot establish the final contents. An empty page supplies no evidence of absence. Read the collection coverage and any verified absence in the event response. The [five-world filesystem control](CASE_STUDY.md#check-the-filesystem-control) shows how to check a normalized match against different recorded paths.

## Managed run status

Give `chameleon status` the private Blackout or paired state directory containing `controller.sqlite3`. Select an exact experiment with `--run` to inspect a recorded outcome after it leaves the pending slot.

```sh
chameleon status /path/to/private-state
chameleon status /path/to/private-state --run EXPERIMENT_ID
chameleon status /path/to/private-state --run EXPERIMENT_ID --history
```

Use `--history` to find a failure that cleanup, publication or a recovery attempt has since moved past. The `history` array contains the selected run's retained phase entries, UTC timestamps and diagnostic identifiers in journal sequence order. Without `--run` it covers the pending run and is empty when the slot is vacant. The reader takes the history and status from the same read-only snapshot. It refuses malformed rows or more than 256 entries instead of returning a partial list.

Sequence numbers can have gaps. The history check rejects another run's events inside the selected sequence and a run that starts before it and continues afterward. A pending run keeps its place through cleanup and publication retries. Use the default status view to inspect the latest state when a complete history cannot be verified.

An `execute` entry can precede the analysis guest's resume. Check both role journals before drawing conclusions about guest activity. A second entry for a phase can record an error, and storage exhaustion can prevent the controller from writing it. The live journal can include attempts after the sealed lifecycle export's `finish` boundary. [Controller lifecycle records](COLLECTION.md#controller-lifecycle-records)

The command reports the controller's latest recorded phase and its durable cleanup and evidence status. `publication-pending` means cleanup was verified and evidence publication still needs to finish. `recovery-required` means reconciliation of a terminal record remains pending. An unfinished record is `in-progress` when a matching Linux lease is observed around the journal read and `pending` when that observation is inconclusive. A phase is recorded before its operation. Treat `no-pending-run` as a journal observation and use the enrolled preflight for VM state. [Controller recovery](INSTALL.md#live-linux-operations)

The lease field describes a point-in-time observation. Linux can report `observed` or `not-observed`, and unsupported or inconsistent observations are `unavailable`. Linux limits the visibility of `/proc/locks` by PID namespace. A successful read exits zero for every reported state. [Linux lock visibility](https://www.man7.org/linux/man-pages/man5/proc_locks.5.html) · [SQLite writer locking](https://www.sqlite.org/lockingv3.html)

### Native QEMU run journals

Use the original protected lab file to find a run ID when a native controller exits before printing it. Select `udp-probe`, `udp-probe-batch`, `dns-frontend-study`, or `isolation-study` as the profile. For `udp-probe`, also give `--topology` with its original topology document.

```sh
chameleon network status-native-run --profile udp-probe-batch --lab "$BATCH_LAB" --operator-authorized
```

The command reads the active reservation, or the latest retained reservation when the deployment is idle. Use `--run` for a specific historical run and check `active_run_id` for any current reservation. The member rows show the recorded phase and pending operation. A pending run can include members already recorded as retired. Use the reported run ID with the original enrollment for retirement or to verify a fully staged packet. [Native cleanup and recovery](WORLDS.md#verify-a-retained-native-paused-receipt)

Status opens the protected journal under its original lease. If SQLite needs to roll back an interrupted write, add `--rollback-interrupted-write` to authorize recovery of the existing database before reading. `rollback_enabled` records the selected mode. The output describes the durable journal state. The separate retirement and publication commands verify current process state or packet contents.

## Loopback HTTP service

```sh
python -m chameleon research serve /path/to/private/evidence
```

The first line on standard output is a JSON object with `origin` and `bearer_token`. Keep the token private and send it in the `Authorization: Bearer <token>` header. Use the exact IPv4 loopback origin and Host returned by the command. The listener chooses an available port by default and accepts `--port` for an explicit port. Press Ctrl-C to close the service.

| Request | Parameters |
| --- | --- |
| `GET /api/v1/runs` | Optional `after_run_id`, `limit`, and `source` query values |
| `GET /api/v1/controller/status` | Empty query and body. Returns `configured` and, when enabled, the pending journal observation. |
| `POST /api/v1/campaign/validate` | A version 1 schedule object up to 64 KiB. Returns the normalized schedule, its SHA-256, session and guest counts, and `execution_allowed: false`. |
| `GET /api/v1/campaign/status` | Empty query and body. Returns `configured` and the current provisional checkpoint summary when enrolled. |
| `POST /api/v1/campaign/verify` | Only `{"campaign_sha256":"…"}` with the independently retained lowercase digest. Rebuilds the index and returns its exact canonical ASCII text in `index_json` alongside verified sessions, manifest pins and per-machine comparison digests. Hash the decoded string without a trailing newline. |
| `POST /api/v1/runs/{run_id}/events/search` | JSON body with `text`, `source` and `manifest_sha256`. Optional `event_type`, `collector_id`, `after` and `limit`. Returns the verified event page with its source and manifest digest. |
| `GET /api/v1/runs/{run_id}/events` | Optional `event_type`, `collector_id`, `after`, `limit`, `source`, and `manifest_sha256` query values |
| `GET /api/v1/runs/{run_id}/event-window` | Required `anchor_event_id` and optional `limit`, `source`, and `manifest_sha256` query values |
| `GET /api/v1/runs/{run_id}/file-activity` | Required `manifest_sha256` and optional `source`, `after` and `limit`. Pages [file activity](#file-activity) with up to 64 operations per request. |
| `GET /api/v1/runs/{run_id}/process-tree` | Required `manifest_sha256` and optional `source`, `after` and `limit`. Pages the [verified process tree](#process-relationships) by node. |
| `GET /api/v1/runs/{run_id}/world` | Optional `source` query value. Returns `experiment_id`, `world`, and `world_sha256`. |
| `GET /api/v1/runs/{run_id}/events/{event_id}/raw` | IDs from a verified event response and optional `source` and `manifest_sha256` query values |
| `GET /api/v1/runs/{run_id}/fixture-receipts/{kind}/raw` | Receipt kind `dns`, `http`, or `terminal` and optional `source` and `manifest_sha256` query values |
| `GET /api/v1/runs/{run_id}/paired-startup` | Requires the exact `manifest_sha256`. Optional `source` selects the primary or candidate root. |
| `GET /api/v1/runs/{run_id}/paired-packets` | Requires the exact `manifest_sha256`. Optional `source` selects the evidence root. Optional `record` selects one PCAP record by its one-based number (1–512). |
| `GET /api/v1/runs/{run_id}/network-corroboration` | Requires the exact `manifest_sha256` and takes optional `source`. Uses DNS capture scope from the retained paired admission. Returns verdicts and original event locators from the shared corroboration verifier. |
| `GET /api/v1/runs/{run_id}/network-corroboration/syn-ack/raw` | Requires the exact `manifest_sha256` and takes optional `source`. Resolves the unique SYN-ACK from a verified transport handshake and returns its PCAP record in base64. The `event_id` field carries the fixed selector `syn-ack`. A missing or ambiguous packet returns 404. |
| `GET /api/v1/udp-probes` | Optional `after_run_id` and `limit` query values. Returns `configured`, `run_ids`, and `next_after_run_id`. |
| `GET /api/v1/udp-probes/{run_id}` | Empty query. Returns the verified retained single-pair or batch report, identified by its `scope`. |
| `GET /api/v1/udp-probes/{run_id}/exchanges/{outcome}` | Required `manifest_sha256` from the report. Batch packets also require a reported `instance_id`. Outcome is `probe-forwarded`, `reply-denied`, or `control-forwarded`. |
| `GET /api/v1/udp-probes/{run_id}/workload-resources` | Required `manifest_sha256` from a measured batch report. Returns `run_id`, `manifest_sha256`, `artifact`, `artifact_sha256`, and `data` as base64. Packets without workload evidence return HTTP 404. |
| `GET /api/v1/dns-studies` | Optional `after_run_id` and `limit`. Returns `configured`, `run_ids`, and `next_after_run_id`. |
| `GET /api/v1/dns-studies/{run_id}` | Empty query. Returns the verified study report. Host-monotonic nanosecond values are decimal strings so browser clients can preserve each digit. |
| `GET /api/v1/dns-studies/{run_id}/artifacts/{kind}` | Requires `manifest_sha256`, `instance_id`, and `machine_id` from the verified report. Kind is `broker` or `console`. |
| `GET /api/v1/isolation-studies` | Optional `after_run_id` and `limit`. Returns `configured`, `run_ids`, and `next_after_run_id`. |
| `GET /api/v1/isolation-studies/{run_id}` | Empty query. Returns the verified report. Host-monotonic timestamps and wide resource counters are decimal strings. |
| `GET /api/v1/isolation-studies/{run_id}/artifacts/{kind}` | Requires `manifest_sha256`. Use `broker` with `instance_id` and `case`, `console` with `instance_id`, `role`, and phase `routes`, `started`, or `success`, or `workload` with the digest alone. Returns the original artifact name, offset, length, base64 bytes, and SHA-256 of those bytes. |
| `POST /api/v1/compare` | JSON object with `baseline` and `candidate` ID arrays |
| `POST /api/v1/fixture-profiles` | JSON object with `baseline` and `candidate` ID arrays for a descriptive fixture profile report |
| `POST /api/v1/platform-observations` | JSON object with a Linux `baseline` ID array and a Windows Sysmon `candidate` ID array |
| `POST /api/v1/studies/worlds/verify` | Version 1 study plan as `application/json`, up to 64 KiB. Requires `plan_sha256`. Optional `connected_source` selects `primary` (default) or `candidate`. Add `require_resource_intervals=true` to require measured QEMU intervals. Omit the field for the default review. |
| `POST /api/v1/reports/verify` | Original saved report bytes as `application/json`, up to 2 MiB plus 12 bytes for the CLI envelope. Optional `candidate_source` is `primary` or `candidate`. |
| `POST /api/v1/replay/prepare` | JSON object with `run_id` and optional `manifest_sha256`. Returns the verified plan with `source_manifest_sha256`. |
| `POST /api/v1/replay/verify` | JSON object with the completed replay's `run_id`, optional `manifest_sha256` for that replay, and optional `source` to select the configured root for its original. Returns a verified lineage report with both manifest digests and exit codes. |
| `POST /api/v1/world/validate` | A v1 world object. Returns canonical settings and their SHA-256. |
| `POST /api/v1/network/validate` | A v1 through v4 network topology object up to 64 KiB. Returns `environment` and `environment_sha256`, matching `chameleon network validate`. |
| `POST /api/v1/network/inspect-flow` | Takes `environment`, its validated `environment_sha256`, and one `flow` with `source`, `destination_address`, `protocol`, and destination `port`. Returns the configured policy decision, bound to the same digest and query. A pin mismatch returns HTTP 409. |
| `POST /api/v1/network/broker-isolation/verify` | Original v1 isolation packet bytes as `application/json`, up to 128 KiB, with an empty query. Returns verified controls with exact `raw_row` text and nanosecond window endpoints as decimal strings. |
| `POST /api/v1/network/enterprise-demo/verify` | Original v1 or v2 enterprise demo packet bytes as `application/json`, up to 4 MiB, with an empty query. Returns the packet digest, verified workstation outcomes, original broker and independently received frames in hexadecimal, and host monotonic timestamps as decimal strings. |

The optional `source` query accepts `primary` or `candidate`. Choose the candidate root at service startup with `--candidate-root`. Service requests select these fixed sources by name. Strict comparison and replay preparation use the primary root. The service handles one connection at a time with bounded HTTP headers, body, response, and socket time. The topology validation route performs configuration validation in memory. Evidence verification follows the existing bundle and comparison budgets. Keep verified artifacts on trusted local storage because a filesystem read can outlast the socket deadline. Responses carry no-store and nosniff headers. [Controller replay](COMPARISON.md)

Supply the comparison report's lowercase `manifest_sha256` when following its evidence references. The service checks the digest against the opened bundle before reading observations or raw bytes. A different digest returns HTTP 409, even if the run, event, and byte locator match the report.

The `sealed-paired-startup` response identifies the run, manifest, source, deployment and world. The service verifies the bundle, reparses the simulator readiness frames and checks the index against them. It distinguishes four states.

| Status | Retained evidence |
| --- | --- |
| `unavailable` | An incomplete run explicitly discloses missing startup evidence. Both index fields are null. |
| `guest-only` | The index locates the link and service frames in the simulator console. |
| `admitted` | The index also records host admission and the readiness digest. |
| `qualified` | Version 4 admission includes the three control report references and ruleset digest. |

`index_json` preserves the original ASCII bytes including the final newline. Hash that string as UTF-8 to compare it with `index_sha256`. A run without paired enrollment is incompatible. A corrupt index fails verification with HTTP 503. The response always sets `reports_verified`, `journals_verified` and `live_containment_verified` to false. Use the [startup verifier](INSTALL.md#verify-a-retained-paired-startup) with independent pins to check external reports and journals.

The paired packet overview omits `raw_base64`. With `record=1`, the `records` array contains only the first packet and its `raw_base64` includes the 16-byte PCAP record header and original frame. A valid number beyond the retained count returns HTTP 404. The service requires the TAP scope sealed in the host admission. A missing scope or failed verification returns HTTP 503. For older runs with an independently recorded scope, use the [packet inspection CLI](COLLECTION.md#inspect-paired-packets).

The same endpoint can return `retained-paired-packet-prefix` for a [diagnostic prefix](COLLECTION.md#interrupted-packet-collection). **Run evidence → Packets** marks this as **Interrupted capture**. You can inspect the original records and per-frame kernel metadata. The final kernel packet and drop counts are unavailable. The browser rejects numeric counters for a prefix, including zero.

Sealed run summaries expose their verified manifest identity as `manifest_sha256`. The workspace carries that digest into replay preparation and exports it in the plan. A replacement bundle under the same ID causes HTTP 409 when it differs from the selected digest. Sealed replay summaries expose their recorded source digest when available. [Executing a pinned replay](COMPARISON.md#executing-a-blackout-replay)

In **Run evidence**, **Verify replay** checks the selected completed replay against its recorded original in the primary root. The report keeps both exit codes visible. Use the `source` selector in the replay verification API or `--source-root` in the CLI if the original is kept in a separate root. [Verifying a completed replay](COMPARISON.md#verifying-a-completed-replay)

World studies use the [canonical plan digest](COMPARISON.md#verify-recorded-repeatability-across-worlds) retained independently during selection. Blackout always uses the primary evidence root. The other four worlds use the selected connected root. Use the CLI when those runs span additional roots. The service checks the plan before opening evidence and returns HTTP 409 on a digest mismatch. A valid study with unmet expectations returns HTTP 200 with `ok` and `recorded_outcomes_met` both false. Inspect world issues and run issues to distinguish a missing reply across the cohort from a failed run.

Saved report verification always opens the baseline in the primary root. The default candidate source is `primary` for strict comparisons and `candidate` for fixture profiles and platform observations. Set `candidate_source` explicitly when the report used a different candidate root. The service verifies the report in memory and returns HTTP 409 if the pinned evidence is unavailable or the report differs from the recomputed result.

## Browser workspace

Install a [wheel built with workspace assets](INSTALL.md) to serve the browser from an installed CLI. For development, build in the source checkout using Node.js 22 or later. The lockfile pins React and its build dependencies. Both workflows use local assets and the same loopback API as programmatic clients.

```sh
npm --prefix web ci --ignore-scripts
npm --prefix web run build
python -m chameleon research serve /path/to/private/evidence --workspace
```

Open the `workspace` URL printed by the service and enter its `bearer_token`. The browser holds the credential in the current page session. The inventory reads sealed manifests. Event views, byte inspection, comparison, and replay preparation use verified bundles. The comparison can open an exact raw reference in the original run. The editor accepts versioned world JSON and exports the validated canonical bytes with the SHA-256 in the filename. The operator launches experiments and eligible replay plans through the controller CLI.

The **Offline Windows evidence** notice distinguishes [Sysmon XML selections](EVIDENCE.md#import-selected-sysmon-xml-records) from imported JSON Lines in both run and comparison views. For Sysmon, match the **Event record ID** to `System/EventRecordID` in the original XML. Each selected record names the same process GUID, so a start and exit on the same page can be linked across skipped channel numbers. The trace cannot establish what happened between them.

Filter the timeline by `registry-value-set` or `registry-value-delete` to inspect individual operations. Registry views and value names come from the import context. The timeline distinguishes an unnamed value from a value literally named `(Default)`. Comparisons omit the written data. Opening the original XML can expose it.

Open **Evidence → Process tree** for [process relationships](#process-relationships) across the run. Expand a branch or search the loaded nodes by PID, executable, event ID or collector. Search keeps the ancestors of each match visible. **Load more processes** adds up to 64 nodes. Use **Previous nodes** and **Next nodes** to move through the results when more than 128 rows are visible.

Select **Start** or **Exit** to inspect the normalized observation and its original bytes. The number beside each action is the collector's source sequence. Check the parent and lifetime labels before interpreting a branch. An unlinked exit has no attributable start. **Processes** still shows individual events on the current event page.

In **Evidence → Timeline**, enter a literal term in **Search full timeline** and select **Search run**. The results include matching observations beyond the first page. Kind and collector filters still apply. Select a result to check it against the original event and inspect its bytes. **Clear search** returns to the first unfiltered page for those filters. Other views label searches limited to the current page or loaded files.

Open **Evidence → Filesystem** to follow [file activity](#file-activity) across the run. Each row connects an observed process start to a create, modify or delete operation and its recorded path. A dashed line marks missing or ambiguous process attribution. Select the process or path to inspect the corresponding event and original bytes. **Open file history** in a timeline or comparison reference focuses the same run, manifest, source and exact recorded path.

**Follow path** matches the original spelling within the same collector and version. **Follow process** follows the selected start event, even if the PID is later reused. **Clear focus** restores the unfiltered records. **Load more files** adds up to 64 file operations in stored order. When the selected event is on a later page, load through that event to verify its identity before inspecting the focused history. The counters distinguish loaded operations from the run total. **Search loaded files** filters these operations by path, executable, PID, collector or event ID. Matching operations beyond the current batch appear once loaded.

For a quiet Blackout run, open **Evidence → Filesystem**. A verified absence lists the file operations, source artifact and guest-clock interval, including the start and excluding the end. Use **Kind** to check one operation. The search field filters event text only. The finding applies to the reviewed process during its trace window. For incomplete runs, expand **Collection coverage** to see which operations the trace could establish.

For a paired run, open **Evidence → Startup** to inspect the recorded controls before interpreting the timeline. **Evidence details** shows frame ranges, digests and the available clock information. **Original startup index (JSON)** displays the sealed record. The browser checks the selected source and manifest, rehashes the index and recomputes the recorded readiness digest when present. It preserves 64-bit namespace identifiers and timestamps. The displayed interval measures the gap between the final control and link inspection on the same monotonic clock. It cannot establish isolation during that interval.

For paired runs with packet collection selected, open **Evidence → Packets**. The table includes all retained analysis TAP records, including TCP controls without normalized events. The arrows show direction between the analysis and simulator ports. Times are signed differences from the first retained host realtime timestamp, with nanosecond precision. Filtering by protocol preserves the original record numbers and time origin. **Show in capture** opens the exact packet behind a selected network event.

Select a record number to read the original PCAP header and frame. The browser checks the response against the selected run, source, manifest, record metadata and frame hash before showing a hex dump. The first 16 bytes contain the record header. **Capture provenance** lists the manifest and PCAP digests. Older captures show unavailable kernel data. The kernel status and the observed UDP checksum form describe different properties of the packet. Neither establishes delivery. [Packet fields and limits](COLLECTION.md#inspect-paired-packets)

Native packet views and world studies require a browser that exposes the original numeric tokens through the JSON parser's `context.source` property. The workspace rejects fractional values, exponent notation and negative zero in unsigned numeric fields before displaying the report. This prevents a rounded value from passing an integer check.

For native UDP, DNS and isolation studies, the workspace checks that all recorded guest exits belong to the selected run and share one host boot ID. Each guest must have a distinct instance and machine combination, domain UUID, launch ID, process ID and command digest across the entire packet. A conflict prevents inspection. In a UDP batch the receiver and sender acknowledgments must also match each pair's recorded guests.

Add `--udp-packet-root /path/to/private/udp-packets` to inspect retained network qualification packets in **UDP probes**. The same private root can hold single-pair and concurrent batch packets. Select a run to verify its packet. A batch shows the shared broker window, receiver barrier, and resume acknowledgments. Select an environment instance to see its two forwarded datagrams and denied reply. Each exchange opens the original text from `broker.jsonl` for a single pair or `<instance>.broker.jsonl` for a batch, with the stored byte offset and length. The request pins the displayed manifest and verifies every pair in a batch before returning the selected bytes. Reopen a changed packet to inspect it again. [Managed UDP evidence](WORLDS.md#run-and-retain-a-managed-udp-probe)

In a measured batch, **Workload resources** shows the combined CPU usage change and the cgroup's lifetime memory peak before and after the run. The view identifies whether the packet supports exact PID checks or counts only. **Open kernel counter record** verifies and displays `workload-resources.json` as retained, including the original counter text from before launch, while the full roster was paused, and after retirement. New records also include both membership reads for each sample. The displayed values describe one dedicated cgroup on the recorded host. [Measurement scope and interpretation](COLLECTION.md#measure-the-native-udp-workload)

In measured UDP batches and isolation studies, **Observer namespaces** shows the host controller's PID and time namespace device and inode pairs. The workspace displays full decimal identifiers and checks all three samples when you open the retained record. Older records indicate that those IDs are unavailable. Compare both pairs only within the same host boot. To enforce their presence and agreement across a series, use [strict workload comparison](COLLECTION.md#compare-repeated-native-workloads).

The UDP endpoint returns numeric namespace identifiers. The isolation study endpoint returns decimal strings for these fields. Both original artifacts contain JSON integer tokens. Clients must preserve integers up to 18446744073709551615 without rounding.

For measured UDP batches and isolation studies, expand **Recorded launch profile** and select a guest by environment and machine. The list follows resume order across all environments. Compare each domain's configured memory, vCPU count, PCI slot and boot digests with the QEMU and firmware details below. Older measurements identify unavailable settings. Opening the original workload record checks its SHA-256 and matches the displayed profile to the retained bytes. [Comparing native workloads](COLLECTION.md#compare-repeated-native-workloads)

**Leaf memory limit** shows the setting sampled on the workload's Linux cgroup. **No leaf limit (max)** means the kernel reported `max`. An ancestor may still impose a limit. Older records show the setting as unavailable. **Local event changes** counts events between the first and last readings across the entire workload. Use **Open kernel counter record** in UDP probes or **Inspect workload counters** in isolation studies to check the displayed limit and event counts against all three samples. [Memory event fields](COLLECTION.md#measure-the-native-udp-workload)

In **UDP probes**, use **Local broker isolation study** to open the JSON packet from `chameleon network demo-broker-isolation`. Choose the **Isolation packet** file and select **Verify isolation packet**. The workspace displays the packet digest and the allowed and denied controls for each environment. Select **Inspect** to see the exact recorded row and its byte range in the ingress port's `broker_jsonl`. This view works without a retained UDP packet root and verifies the selected bytes in memory. [Local broker isolation study](WORLDS.md#local-broker-isolation-study)

In **Enterprise demo**, choose the JSON packet from `chameleon network demo-enterprise` and select **Verify enterprise packet**. Pick an environment instance to compare workstation DNS responses, direct or proxy HTTP ports, status codes and the directed application-server SYN control. Open a machine and an exchange to see the original ingress and egress bytes. **Independently received frames** shows the frames read at that machine's fixture endpoint. The workspace binds the displayed frames and timestamps to the selected packet and verifies it in memory through the local service. [Local enterprise demonstration](WORLDS.md#local-enterprise-network-demonstration)

Give `--dns-study-root /path/to/private/dns-packets` its own directory of retained DNS study packets. In **DNS studies**, select a run and environment to see the shared DNS service and each client's segment, frontend address, response, and broker completion time. The report includes the shared broker window, recorded resumes, and clean exit receipt count. **Broker** and **Console** open the exact selected bytes in base64, with their original file, offset, and length. The server replays every environment against the selected manifest before returning any bytes. [Managed DNS study](WORLDS.md#run-and-retain-a-shared-dns-study)

Give `--isolation-study-root /path/to/private/isolation-packets` a separate directory containing completed managed UDP isolation packets. In **Isolation studies**, select a run and environment to inspect its allowed and denied controls, original broker rows, and route, start, and success records for each guest. Measured packets also show the retained CPU and memory summary and open the original counter record. The server verifies both environments against the selected manifest before returning any bytes. [Managed UDP isolation study](WORLDS.md#run-the-managed-udp-isolation-study)

To see experiment status before sealed evidence is available, add `--controller-state /path/to/private-state` when starting the research service. The **Controller** view reads the pending record, the last phase in the journal, and the sampled lease from that one operator-selected state directory. It refreshes every five seconds while visible and on **Refresh status**. Keep the state and its ancestors under trusted local operator control. Use the enrolled preflight to check actual VM state and the controller CLI to recover pending work. [Managed run status](#managed-run-status)

Returning to **Fixture profiles** or **Linux and Windows observations** reloads both inventories. The workspace remembers the selected run IDs and manifest digests for each mode. **Compare** stays disabled until the loaded revisions match the entire selection. If a revision is missing, load more pages or review and select the intended revision. A replacement with the same run ID needs a new selection.

Use **Open recorded world** from a sealed run or from a row in the fixture profile comparison. The editor loads the world from that run's evidence root, checks the experiment ID and canonical SHA-256, and shows its origin. Export produces the standalone world JSON. Changing a field clears the recorded-world reference and requires validation again before export.

For strict comparisons, the workspace checks the collector inventory, run coverage, per-run counts, classifications and retained evidence references before displaying or exporting a result. These checks apply to both new and reopened reports. The workspace can only check the scope details retained in the report.

**Presence across runs** counts each selected run once. The lower fraction includes runs where the finding was observed. The upper fraction also includes indeterminate runs. **Change** subtracts the baseline fraction from the candidate fraction using the product of the two run totals as the denominator. For example, a baseline of 3/3 and a candidate of 0/2 with one indeterminate run give a change from −6/6 to −3/6. The range describes missing evidence in this sample. It gives no confidence level or prediction about future runs.

**Guest service responses** compares the sets of codes observed for each request. Two runs can have the same codes in different orders or with different counts. Use `chameleon summarize-report` to inspect the recorded exchange order for an application comparison.

Select **Evidence graph** on a finding to trace its normalized key through the baseline and candidate runs. In a verified campaign, B1 and C1 refer to the first scheduled repetition in each group. The selected run shows the session, repetition and machine. Standalone comparisons use report order. Each run button shows its recorded count. `0` means observed absence, `?` means indeterminate, and `+` marks an incomplete count. Select a run on either side to see its experiment ID, manifest digest, coverage limits and retained references. The graph shows how many additional references the report omitted. Only recorded events have byte links.

Choose an event on each side and use **Compare selected events** to center the two timeline windows independently. With a reference on only one side, **View selected event timeline** centers that run. **Inspect raw bytes** opens the selected record in Evidence. Selecting another finding resets each branch to its first run with a retained reference in display order. If no references are available, the branch shows the first run. Toggle **Evidence graph** again for the full run list.

Comparison timelines load the first 64 stored events per selected run. A shared chart uses the first usable timestamp of the selected source in each run as zero. Use **View finding timeline** to open up to 64 events around the first retained reference in each cohort. Each window follows the anchor's exact collector and clock. Both the timeline and direct finding links check the event type, collector ID, clock, recorded timestamp and raw byte locator against the finding. Direct links and timeline events also check the displayed collector version. A mismatch stops inspection before the browser requests raw bytes. Opening an evidence link or timeline event verifies its normalized fields and exact raw bytes against the selected run manifest and locator, even when the event is outside the first page. Use **Show run start** to return to the original view.

An anchored offset uses its own event's recorded timestamp as zero. Both chart views require a common collector ID, version, clock basis and domain, with usable timestamps in nondecreasing stored order in each lane. When a source clock regresses, the table keeps the original event order and exact timestamps. When the run-start pages share no source, the table shows both pages with each observation's source and original timestamp. Relative offsets describe observed timing within each run.

When you select a run, the workspace keeps its experiment ID and manifest digest together. A refreshed inventory cannot silently substitute a new revision of that run. Load any missing pages or update the selection before comparing. Both comparison modes check the returned IDs and digests against the selections before displaying results or offering an export. A new strict comparison also checks each run's fixture ID, world name and digest, timestamps, outcome, exit code, cleanup and evidence status against the loaded inventory. Reopening a saved comparison relies on the service to verify and recompute it from the enrolled evidence roots. If a manifest has changed, reconnect to load the current inventory and review the replacement before selecting it.

Use **Export report JSON** on any comparison result to download its exact bytes. To reopen a workspace export or successful CLI comparison, choose the **Saved report** file in Compare and click **Open saved report**. If the report used a separate candidate root, enroll that root when starting the service and select **Candidate evidence root**. For a fixture profile or platform observation report produced from one root on a service with two roots, select **Primary evidence root**. The workspace displays the recomputed result after verification and re-exports the original file bytes under their digest.

The workspace uses each run's source and manifest digest for timeline pages, finding windows, raw evidence, and fixture receipt inspection. Comparison links also work for runs outside the loaded experiment list. Select a run from **Experiments** to browse the current bundle, open its recorded world, or prepare a replay. Use `chameleon verify-report` with the original evidence roots to reproduce the saved result on the command line. [Saved report verification](COMPARISON.md#verifying-a-saved-report)

In Compare, select **Linux and Windows observations** to review Linux application traces and Windows Sysmon selections. If the Windows imports are in a separate directory, start the service with that directory as `--candidate-root`. Select one or more runs on each side. The table shows how many runs recorded each operation and how many remain unknown. Expand **Recorded SHA-256 digests** to check each cohort's identity. Open a linked event to inspect the original console line or Sysmon XML. [Scope and limits](COMPARISON.md#linux-and-windows-observations)

In Compare, select **Fixture profiles** to see the recorded `network-smoke` receipts across enrolled worlds. Start the workspace with `--candidate-root /path/to/other/private/evidence` to read the candidate cohort directly from another deployment. Open a receipt or trace reference to see its original byte range. The report describes the tested deployments and recorded observations. Network coverage and causal effects require independent evidence. [Fixture profile report](COMPARISON.md#fixture-profile-reports)

Select **Check independent evidence** on a fixture profile run to compare its reported DNS and HTTP codes with its retained TAP and simulator access log. The panel shows agreement, mismatches, and unavailable observations for that run. Open the TAP query or reply and the simulator access row in the original byte inspector. For a verified transport capture, **TCP setup** shows the host TAP interval from SYN to SYN-ACK when available. Open each of the three linked records to inspect the original packet and timestamp bytes. Ambiguous setup leaves the interval and packet selectors unavailable. The check and each byte read use the selected cohort's root and manifest digest. Captures without an independently retained TAP scope show **Capture scope unavailable**. [Network corroboration](COMPARISON.md#corroborate-one-network-smoke-run)

Choose **Open packet sequence** to follow the selected run into **Evidence → Packets**. This also works for a candidate outside the primary inventory. The workspace checks the capture counters, limits and linked DNS and TCP ranges against the report before showing the sequence. You can inspect individual records in an ambiguous handshake without assigning them to a connection or calculating a setup time. Return to **Compare** to continue with the same report.

The process view links observed starts and exits within the loaded page and one collector. A source sequence gap clears lifetimes tracked by PID alone. A reported parent PID can remain visible when the page cannot establish the corresponding parent observation.

Run `npm --prefix web run test:findings` to check comparison bounds and service policies without Chrome. After building, `npm --prefix web run test:browser` runs those checks and the full workflow in Chrome. Set `CHAMELEON_CHROMIUM` to an alternative installed Chromium executable and `CHAMELEON_PYTHON` to the controller's Python executable if needed. To test an installed workspace wheel from a fresh directory, choose one entry point.

- Set `CHAMELEON_CLI` to the absolute installed console executable for launcher checks.
- Set `CHAMELEON_INSTALLED_PYTHON` to the absolute Python executable of a virtual environment containing the wheel for a separate module check. The suite checks the import location and invokes `-I -B -m chameleon` for the service and CLI commands. This leaves launcher qualification open.

The checkout supplies the test fixture generators in both modes. The test seals synthetic evidence and launches a temporary loopback service. It checks that a replaced managed isolation packet invalidates earlier inspection links. On Linux, the test also generates the fixed local broker isolation study through the selected CLI over private Unix sockets, verifies the exact bytes offline, and checks the same packet and original broker rows in the browser. Other platforms exercise local broker packet inspection with a synthetic fixture.

### Campaigns

Use **Campaigns → Intake** for a reviewed Linux application. Run [application inspect](APPLICATIONS.md#inspect-a-file) in a private directory. Save its unmodified UTF-8 JSON output as `inspection.json` (up to 4 KiB). Select the **receipt only** and enter the application SHA-256 from an independent build record. Select **Check receipt**. The browser checks the version, fields and digest locally. It sends neither the receipt nor the digest to the service.

A match compares metadata. It cannot establish the origin of the receipt or confirm that an application was stored. [Import and verify the original file](APPLICATIONS.md#retain-and-verify-on-linux) using the displayed Linux commands. Review any loader and dependencies separately. **Clear receipt** removes both inputs. Changing the schedule never authorizes execution or enrolls a guest.

Choose **Campaigns → Design** to arrange standalone worlds or shared service groups. The first condition is the baseline. Choose 2 to 8 repetitions. For shared campaigns, keep the same machine IDs in each group. Adjust delay, seeded loss and broken service responses per machine. The enrollment determines whether shaping applies to service responses or guest packets.

Select **Independent services** to set DNS, HTTP and HTTPS separately per machine. This saves a version 2 schedule for [version 4 shared enrollment](APPLICATIONS.md#change-one-service-at-a-time). The editor keeps separate machine settings for the two schedule formats. The monitor shows the requested responses. Compare those settings with observed codes and per-run counts in the verified report. Recorded version 3 service worlds support read-only inspection and JSON export.

**Validate schedule** checks the design without reading guest files or starting any guests. **Download JSON** saves the canonical schedule. Changing a field clears the validation result. Follow [Use a workspace schedule](APPLICATIONS.md#use-a-workspace-schedule) to bind the design to private inputs and review the complete plan in the CLI. You can also monitor campaigns planned entirely in the CLI.

Use **Import schedule JSON** to reuse a standalone or shared version 1 schedule. Save any edits first. A successful validation replaces the draft and displays the canonical digest. The service accepts up to 64 KiB and rejects duplicate fields, private enrollment paths and unsupported settings. A failed import leaves the fields intact. Changing a field or cancelling during validation discards the pending result. The schedule contains no application or execution authorization. Bind the application and environment separately for each deployment.

To watch a campaign, first create the two dedicated directories required by the launch command. Start the service in another terminal, setting `PLAN` to the reviewed `plan_sha256`. Use the same directories for the campaign. On Linux both directories must belong to the operator and have mode 0700. Keep the terminal output, including the token, private.

```sh
python -m chameleon research serve "$private/evidence" --workspace \
  --campaign-root "$private/reports" --campaign-plan-sha256 "$PLAN"
```

Open **Campaigns → Monitor**. The monitor reads existing files without taking a controller lease. It polls about every four seconds while waiting for the plan or further checkpoints. A standalone checkpoint represents one guest. A shared checkpoint represents one session of the enrolled roster. Expand a machine to inspect its run ID and cleanup state. A missing checkpoint cannot distinguish a running guest from an interrupted campaign. Inspect the controller and journals before deciding how to recover.

For a partial campaign, expand **Inspect an interrupted campaign** to locate the first missing checkpoint or see which guests have unconfirmed cleanup. For shared services, expand **Reviewed digests** for the ordered group pins and select the abbreviated session ID to see it in full. Once the controller has stopped, [inspect the original directories](APPLICATIONS.md#diagnose-an-interrupted-campaign) in the CLI. The browser has no access to active journal roots.

If all checkpoints appear complete but the index is absent, **Missing reports** explains how to [rebuild the comparisons](APPLICATIONS.md#rebuild-missing-campaign-reports) offline. The monitor cannot confirm export completeness or supply a trusted digest. After reconstruction, serve the new report directory with the original evidence and plan digest, then verify the new index.

Once the controller publishes the index, enter the **Campaign SHA-256** saved independently from the successful launch result. Verification rebuilds the campaign from the reviewed plan, sealed bundles and checkpoints, including the exact JSON and HTML reports. The authenticated browser receives a summary and the exact verified index. It checks the index against the supplied SHA-256 and compares the order, run IDs, manifest pins and comparison digests with the summary before showing the snapshot. It never opens the saved HTML. Verification can take time for large campaigns and occupies the local service while it runs.

In the verified snapshot, expand any machine and choose **Open run evidence**. This works even when no finding references that run. Keyboard focus moves to the **Run evidence** heading. Check the session, machine and manifest digest there. The workspace requests the recorded run from the primary evidence root with that digest. A changed bundle fails verification. Check collector coverage before interpreting an empty timeline.

Under **Cross-world comparisons**, select a pair. For more than two comparisons, choose **Machine** and **Candidate condition**, review both network policies and select **Inspect comparison**. Changing either selection clears the previous report. The workspace recomputes the selected comparison and checks its digest and cohort manifest pins before showing findings, network observations and links to original evidence. For shared reports with network measurements, the machine, shaping layer, session ID and group digest must also match the campaign. A verified snapshot describes the collection at verification time. Use **Refresh records** to discard it and repeat verification after any change. Launch, cancellation and recovery stay in the CLI.

Select a finding to inspect its observations in schedule order. **Session** counts across the whole campaign. **Repetition** starts at one for each condition. The machine name and full run ID identify the evidence behind each count. An incomplete positive count is a lower bound. An unknown count cannot establish absence. Follow an observation link to its original bytes and check its clock and coverage before interpreting the sequence. Schedule order does not establish the timing of events inside a guest.

The exported report keeps its canonical experiment ID order and original digest. Match rows by the full run ID when comparing it with the schedule.

To prepare a replay of one campaign run, open the verified machine record or follow a finding to its original observation. For a completed run with a recorded exit code, verified cleanup and complete required evidence, select **Prepare replay** in **Run evidence**, then **Export plan**. The server checks the primary run ID and manifest digest from the verified index or comparison and requires a recorded exit code. Check `source_experiment_id` and `source_manifest_sha256` in the download. The plan records the inputs for one run. It grants no permission to launch guests or repeat a schedule.

### World study

Use **World study** to reopen a [version 1 repeatability plan](COMPARISON.md#verify-recorded-repeatability-across-worlds). Start the service with the root containing the Blackout controls. If the connected runs share a second root, add `--candidate-root` when serving and select **Candidate evidence root** under **Connected runs**. The CLI can also read a different root for each world.

1. Choose the plan file. Paste the independently retained canonical **Plan SHA-256** and select **Verify study**. The service reopens the sealed runs. The browser checks the returned worlds, run IDs and manifest pins against the selection. Changing the file, digest, source or interval requirement clears the current report and its byte inspector.
2. Read the DNS and HTTP targets alongside their observed counts. A shaped run can match its individual criteria after a timeout. Each enabled service still needs at least one corroborated reply in its world. The [Slow Internet example](CASE_STUDY.md#observations) illustrates this distinction. The bars compare the longest recorded controller window in each world. The windows include preparation and can exclude later publication.
3. Expand **Compare QEMU memory and retained evidence**. Switch between **Analysis** and **Simulator** to compare sampled resident memory within one role. Each scale starts at zero and ends at that role's highest sample. Select a run under **Peak records** to open the original observation in Evidence. All runs tied for the peak appear in report order. A measured zero, a missing observation and an unselected collector have different meanings. CPU deltas require at least two samples per run. The byte totals cover raw artifacts and normalized events across all roles and outcomes, excluding recovery files and filesystem overhead.
4. Select a world and, for a repeated condition, choose a run. Inspect its receipts alongside the analysis TAP and simulator log. **Open exit event** follows the original trace into Evidence when available. **Open recorded world** loads the effective configuration in the editor. Expand **Timing, QEMU samples and evidence identity** to check the selected manifest, sample coverage, and original peak RSS records.
5. Check the sample coverage before drawing conclusions. A sampled peak can miss the lifetime maximum, and different roles can peak at different times. The browser checks the per-world totals and peak links against the individual run records before allowing export. Select **Export study JSON** to save the version 6 report with its SHA-256 in the filename. Reproduce those bytes with `chameleon evidence verify-world-repeatability` using the same selection and roots with `--include-resources --include-timing --canonical`. A study with unmet expectations can still be exported. To verify it again, retain the original plan, independent digest and sealed bundles.

Select **Require QEMU intervals** before verification to check resource coverage separately from DNS and HTTP outcomes. Each run needs an analysis interval. Connected runs also need a simulator interval. Each interval must span two or more samples tied to the admitted process with a positive duration and a measured CPU delta. A zero delta counts. The intervals need not overlap. Select an issue to open that run's measurements. The browser checks the complete issue list against each role before enabling export.

A verified study returns HTTP 200 even if a requirement fails. With this option, the report sets `resource_intervals_required` to true, lists `resource_interval_issues` in run and role order and sets `ok` to true only if both `recorded_outcomes_met` and `resource_intervals_met` are true. Add [`--require-resource-intervals`](COMPARISON.md#include-resource-observations-in-a-repeatability-study) to the reproduction command for this export. The report cannot establish simultaneous coverage or a whole-machine peak.

The workspace reads resource and duration counters directly from integer tokens, preserving values above the JavaScript safe integer limit. It refuses fractional counts, exponent notation and quoted counters before display or export. If the browser lacks numeric token support, verify the plan with the CLI.

The report contains lab identities, run metadata and original evidence locators. Keep it private until reviewed for disclosure.

### Topology editor

Open **Topology editor** to build a multi-VM plan. **Load enterprise example** starts a draft with two private segments, shared DNS and HTTP, and a directional TCP grant. Assign each machine its own world profile, segment, and simulated service frontends. The preview groups attachments by segment and shows detached machines separately. Keep peer traffic explicitly scoped by source, destination, protocol, and port. [Network environments](WORLDS.md#network-environments)

Set **Bandwidth cap (bps)** on any connected machine to limit its authorized outputs. An [HTTP outage](WORLDS.md#scheduled-http-outages) uses topology version 4. Without an outage the editor uses version 3 for a [simulated HTTP proxy](WORLDS.md#simulated-http-proxy), version 2 for caps alone and version 1 without any of these options. Flow policy displays the configured rate on permitted paths. The [rate-limited example](WORLDS.md#per-machine-bandwidth-limits) explains what the broker measures.

Use **Validate topology** to check the draft with the CLI's validator. **Import topology JSON** validates the original file before replacing the draft. **Download topology JSON** exports the canonical bytes with the SHA-256 in the filename. An edit clears the validated export until the next successful check. Use the exported plan with `chameleon network validate` or the qualified adapter workflow. Live guest admission and containment are checked separately. [Network adapter workflows](WORLDS.md#network-environments)

After validation, use **Flow policy** to inspect a new flow from any machine in the plan. Enter the destination IPv4 address, protocol, and port. In the enterprise example, TCP port 8443 from `workstation-a` to `10.40.20.10` matches the application server grant. A new flow in the reverse direction needs its own grant. Query UDP port 53 at `10.40.10.2` from each workstation to see their distinct DNS responses from the shared frontend. The result describes configured policy and requested shaping. Routing, adapter admission, and delivery require live evidence. Edits clear the inspector until the topology has been validated again.
