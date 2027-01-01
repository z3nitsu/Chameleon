# Local evidence bundles

Each bundle is a direct child of a private, operator-owned local evidence root. Its directory name is the controller experiment ID. The writer records initial run metadata, retains raw bytes, and appends normalized observations. It publishes `manifest.json` after verifying the file contents, collection scopes, and event locators. Consumers see a sealed bundle when the final manifest is available.

## Provenance and coverage

Raw event inspection reads the entire referenced artifact and retains only the requested byte range from the chunks used to compute its digest. The reader checks the full length and SHA-256 before returning any of those bytes. A change outside the requested range also invalidates the inspection. Keep the evidence directory under exclusive control throughout verification.

- The initial record binds the experiment ID, fixture SHA-256, effective world and hash, lab binding digest, VM UUID, snapshot, baseline image digest, start timestamp, collector versions, required collection scopes, and optional replay source.
- Each event records a collector, a positive source sequence, its clock basis and domain, and an exact byte range of a raw artifact from that collector. Events cover process, filesystem, Windows registry, DNS, HTTP, connections, private Ethernet exchanges, fixture exit, resource measurements, and lifecycle. A UTC timestamp retains its supplied precision and spelling. Monotonic timestamps use nanoseconds in the identified source clock domain.
- Collection status is declared by collector and event class. Complete and partial scopes refer to a collector-owned raw artifact and a half-open observation window in one clock domain. Unavailable and unsupported scopes carry no window. An empty complete window records observed absence only for its declared scope. Missing coverage carries no absence claim.
- A successful `completed` outcome requires verified cleanup, an observed fixture exit code, and complete coverage of every required scope recorded before the run. Required coverage can be complete even when an optional scope is unavailable. An interrupted or failed outcome can still retain observed events and partial coverage.

[Application trace export](APPLICATIONS.md#compare-application-traces) maps a diskless reconstruction onto the version one lab fields. The binding hashes the template plan digest and host boot ID. Version two uses the exact plan. For explicit version three worlds, the reader verifies the full world-specific plan, then substitutes the canonical explicit Blackout settings for the world name, world hash and supervisor argument to derive the common template. The receipt still pins the original plan bytes. The lab UUID identifies this template. The running guest's UUID comes from the experiment ID. The snapshot name `diskless-initramfs` and baseline digest describe a fresh boot from the pinned image each time. No persistent snapshot is involved. Process start and exit are required. Collectors 2 through 6 also require a terminal resource sample. Collector 7 requires an explicit [fork inventory](APPLICATIONS.md#observe-one-forked-child) and treats per-process resources as unsupported because the parent’s totals may include a child. Optional file scopes can be partial even for a successful application. The guest coverage window runs from the launch observation through the completion observation, with an exclusive endpoint one nanosecond later.

For version four [shared services](APPLICATIONS.md#shared-services-for-isolated-guests), the template keeps the machine name, environment and certificate digest and normalizes the service policy to healthy, zero delay and zero loss. Each admission retains the group plan digest and fresh session ID. Retain the reviewed group plan separately to establish which other guests were enrolled. Session IDs do not establish overlapping execution.

New shared journals bind the session before dispatch. The start record and receipt carry the same version 1 `service_session` with `session` and `group_sha256`. If admission occurs, its facts must agree. Earlier journals can still establish membership through admission. [Group verification](APPLICATIONS.md#verify-an-entire-shared-session) requires the original group preview and independent pins for the plan and every receipt. A start record alone cannot show that a guest passed admission.

Before replying to the first nonempty TLS input frame of a connection, the controller publishes a private `tls-start-N.json` checkpoint. It records the next request number, monotonic start time, frame length and SHA-256 digest. The frame can contain only part of a handshake. No TLS payload or session keys are saved in the checkpoint. The `tls_starts` list links these observations to completed HTTPS attempts in order. An incomplete journal can also retain one final start without a corresponding request checkpoint, even when the list of completed attempts is empty. Verification reports this as `unresolved_tls_start`. Never infer a response code from a start.

The controller records protocol, attempt number, request and response digests, outcome and monotonic times. The HTTPS request digest covers decrypted HTTP and the response digest covers the TLS bytes sent to the channel. A dropped response has no code or response digest. Each completed attempt is checkpointed separately in private storage. Interruption can lose an observation between a write and durable publication. Recovery binds any contiguous saved prefix to an interrupted receipt with incomplete service coverage. The final retirement record is authoritative for a completed run. Its byte ranges back the exported network events. They describe service observations and contain neither packet captures nor proof of client receipt. Process and file evidence retains the guest clock and console references.

Version five uses the same channel records with response impairment disabled. The protected plan pins the guest packet configuration through its scheduler and supervisor arguments. The terminal `CHAMELEON NETEM` line records the loopback handle, queue limit, delay, loss percentage, seed and final packet counters. Verification checks these fields against the plan, parses the bounded counters and reproduces the receipt's `packet_queue`. A completed service exchange with zero transmitted packets conflicts with the guest report. Interrupted runs can retain earlier simulator observations without a final queue readback. Packet counts do not identify individual flows, establish delivery or describe a wire capture.

## Inspect an offline Windows trace

Use a private local file and the experiment ID and SHA-256 retained independently at collection. The command reads the entire file before returning a summary or a selected record.

```sh
chameleon evidence inspect-windows-trace observations.jsonl "$RUN_ID" --trace-sha256 "$TRACE_SHA256"
chameleon evidence inspect-windows-trace observations.jsonl "$RUN_ID" --trace-sha256 "$TRACE_SHA256" --sequence 7
```

The input is Chameleon's Windows trace version 1 interchange format. A synthetic record looks like this.

```json
{"schema_version":1,"experiment_id":"abababababababababababababababab","source_sequence":7,"timestamp":"2026-01-02T03:04:05.123Z","event_type":"registry-value-set","payload":{"key_path":"HKEY_USERS\\Example","value_name":"","view":"64-bit","pid":7}}
```

Use one UTF-8 JSON object per line with exactly these six fields. End each line with LF or CRLF. The file must contain 1 to 4,096 records and fit within 4 MiB. Each line including its terminator must fit within 32 KiB. The run ID is 32 lowercase hexadecimal characters. Sequences are positive, strictly increasing integers. The reader counts gaps starting at 1 and preserves source order even if the guest UTC clock moves backwards. Timestamps require UTC with `Z` or `+00:00` and at most six fractional digits.

Use the [event payloads](../chameleon/events.py) for process starts and exits, file creation, modification and deletion, [registry observations](#registry-observations) and connection attempts and outcomes. Omit unknown optional fields. The reader rejects process signals, PIDs outside 1 through 2,147,483,647 and exit codes outside 0 through 2,147,483,647. A parent PID of zero is allowed. Never truncate an ID or a status to fit. A connection outcome can reference a single earlier attempt as `windows-<source_sequence>`. The link must stay within the same observed process lifetime and cannot cross a sequence gap.

The summary lists counts by operation. Observed operations have partial coverage. Unseen operations are unavailable. A selected sequence also returns the event and its original line in `raw_base64`, including the terminator. The event's byte range refers to the pinned file. An invalid later record prevents inspection of an earlier one. Keep the file and digest together with the independently retained run identity.

This command inspects a standalone trace. It creates no experiment bundle, grants no launch authority and supplies no proof of guest identity, containment, cleanup or complete observation. For selected Windows event records, use [Sysmon XML import](#import-selected-sysmon-xml-records).

## Preview a Windows import

Use `preview-windows-import` to validate the [context](#import-windows-observations-for-comparison) and all records together before creating a bundle. It accepts version 1 JSON Lines and version 2 [Sysmon XML selections](#import-selected-sysmon-xml-records). It needs no evidence directory and writes no run.

```sh
chameleon evidence preview-windows-import context.json selection.xml --context-sha256 "$CONTEXT_SHA256"
```

Check the experiment ID, collector version, both digests, sequence range and operation counts. With record IDs 244, 257 and 271, `gaps_between_records` is 25. It counts only the intervening numbers missing from this selection. The records could belong to other processes. The count cannot establish event loss or absence of activity.

To review a single observation, append `--sequence 257`. The command returns the normalized event and its exact XML element or JSON line as `raw_base64` only after the complete input passes validation. Treat those bytes as sensitive. A missing record, invalid tail or mismatched digest fails the preview. Import checks the files again and can still fail if the destination is unavailable or the run already exists.

## Import Windows observations for comparison

Use `evidence import-windows-trace` when the trace has a separate, independently pinned context record. Keep both inputs private. The command verifies the context digest, then checks the trace against the digest and identity fields in that context. Only the operator supplies filesystem paths.

```sh
chameleon evidence import-windows-trace "$ROOT" context.json observations.jsonl --context-sha256 "$CONTEXT_SHA256"
chameleon evidence verify "$ROOT" "$RUN_ID" --manifest-sha256 "$MANIFEST_SHA256"
```

Use an existing private directory for `ROOT` (mode 0700 on Linux). Keep mounts and directories stable during import. The command creates one new directory for the recorded run ID and refuses to overwrite an existing run. Retain the returned manifest digest independently as `MANIFEST_SHA256`. An I/O failure after directory creation can leave an unsealed run. Preserve it for inspection with `evidence pending` and use a separate private root for recovery.

The context is a UTF-8 JSON object of up to 64 KiB. For a JSON Lines trace include exactly these fields.

| Field | Required value |
| --- | --- |
| `schema_version` | Integer 1 |
| `experiment_id` | The 32 lowercase hexadecimal characters present in every trace record |
| `application_sha256` | SHA-256 of the reviewed application |
| `trace_sha256` | SHA-256 of the complete trace including line endings |
| `lab` | Object containing `binding_sha256`, `vm_uuid`, `snapshot_name` and `baseline_sha256` from the recorded deployment |
| `world` | The recorded [version 1 world](WORLDS.md), including experiment settings |
| `started_at`, `ended_at` | Controller UTC timestamps in recorded order |

Supply lowercase hex SHA-256 digests. Keep the lab binding specific to the Windows deployment, runtime, capture configuration and application inputs. Use a canonical, nonzero VM UUID and a snapshot name of 1 to 64 ASCII letters, digits, periods, underscores or hyphens starting with a letter or digit. If the deployment or run context is missing, use [standalone inspection](#inspect-an-offline-windows-trace) instead of filling in assumed values.

The `windows-observations` profile retains the original context and trace. It rebuilds every event, source range and operation's coverage from those bytes during verification. For each observed operation the partial extent starts at the earliest guest timestamp and ends one microsecond after the latest. Unseen operations have no window. The guest clock can differ from controller UTC. The extent cannot establish continuous monitoring.

Open the run in the research workspace or [compare sealed runs](COMPARISON.md). Execution and cleanup remain `unverified`, even if the trace contains a process exit. The import cannot serve as a replay source or successor. Earlier readers may reject the profile.

## Import selected Sysmon XML records

Use context version 2 with a selection from one saved guest log. Keep the original EVTX, its independently retained digest, the selection criteria and the collector configuration private. The bundle preserves the selected XML. It cannot reproduce a conversion from binary EVTX or establish what the selection omitted.

1. Select one reviewed process from `Microsoft-Windows-Sysmon/Operational`. If needed, [find matching starts](#find-process-starts-for-a-reviewed-application) first. Use the [Sysmon event reference](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) to check that the saved configuration captured the needed operations and the application's SHA-256. Network collection is optional.
2. Export the selected records in increasing `EventRecordID` order as [Windows Event XML](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-event-element), for example with [EventLogRecord.ToXml()](https://learn.microsoft.com/en-us/dotnet/api/system.diagnostics.eventing.reader.eventlogrecord.toxml). Place the unmodified event elements inside one unqualified `<Events>` wrapper. Write UTF-8 without XML declarations, processing instructions, comments or DTDs. Use the default Windows event namespace on each `Event` and one `System` and `EventData` per record. Keep the provider name and GUID, computer, channel and unique named data fields intact.
3. Use the [context fields above](#import-windows-observations-for-comparison) with `schema_version` set to integer 2. The experiment ID comes from the context. Compute `trace_sha256` over the entire wrapped XML file. Add these four required fields and, for registry value operations, the name map described below. Retain the digest of the context separately.

| Field | Required value |
| --- | --- |
| `source_format` | `sysmon-xml` |
| `computer` | Exact `System/Computer` text shared by the selection |
| `root_process_guid` | Nonzero `ProcessGuid` in lowercase, hyphenated and enclosed in braces |
| `registry_views` | Map each selected registry record ID to its independently recorded view, for example `{"253":"64-bit"}`. Use `{}` for no registry records. Never infer a view from a path. |

For XML containing selected value writes or deletions, add `registry_value_names`. Map each selected **value** record ID to its independently recorded name. Use `registry_views` for both key and value records. Both maps must cover the corresponding selected records exactly. Omit the names map for older readers when no values were observed.

For example, suppose record 253 refers to the value `Suite\Item` under `HKLM\Software\Demo` and record 260 refers to that key's unnamed value. Supply these fields in the context.

```json
{
  "registry_views": {"253": "64-bit", "260": "64-bit"},
  "registry_value_names": {"253": "Suite\\Item", "260": ""}
}
```

Windows permits [backslashes in value names](https://learn.microsoft.com/en-us/windows/win32/sysinfo/structure-of-the-registry). Chameleon checks the exact suffix of `TargetObject` against a separator followed by the supplied name. For an empty name it requires the literal suffix `\(Default)`. A value actually named `(Default)` must be identified explicitly. The XML alone cannot resolve either ambiguity. Stop if independent name evidence is unavailable.

```sh
chameleon evidence import-windows-trace "$ROOT" context.json selection.xml --context-sha256 "$CONTEXT_SHA256"
chameleon evidence verify "$ROOT" "$RUN_ID" --manifest-sha256 "$MANIFEST_SHA256"
```

The first record must be process creation (ID 1). Its `Hashes` must contain a single matching SHA-256. Every record must agree on process GUID, PID and image. Lookup, selection and import reject a blank image or a dash placeholder. A start cannot identify itself as its parent by PID or GUID. A supplied parent GUID must be in braces with hyphens, allowing either letter case. Missing, empty and dash parent GUIDs remain supported. Older selections with contradictory identities will fail verification. Preserve their original bytes for investigation.

Use the exact [Sysmon manifest](https://github.com/microsoft/SysmonCommon/blob/main/manifest.xml) spelling for fields that Chameleon reads. For example, `SourceIsIpv6` may be absent, but a differently capitalized version fails validation. This also applies when rechecking older evidence. Keep the original source intact if a check fails.

A selected exit (ID 5) must be last and supplies no exit code. The importer accepts only these additional operations.

| Sysmon event | Observation |
| --- | --- |
| 3 | Outgoing TCP or UDP with `Initiated=true`. Records the destination and protocol as a connection attempt. No outcome is inferred. |
| 3 | Inbound TCP or UDP with `Initiated=false`. Records `connection-inbound` with the PID, protocol, both IP addresses and both ports. No delivery or acceptance is inferred. |
| 11 | `file-create-or-overwrite` at the recorded `TargetFilename`. The record cannot distinguish a new file from replacement of an existing file. |
| 12 | `CreateKey`, `DeleteKey` or `DeleteValue` under `HKLM` or `HKU`. Value deletions also require the value name. |
| 13 | `SetValue` under `HKLM` or `HKU`. Only the original XML retains the potentially sensitive `Details` field. |
| 23 or 26 | File deletion at the recorded `TargetFilename`. |

Inbound events require `SourceIp`, `SourcePort`, `DestinationIp` and `DestinationPort` from the [Sysmon network event](https://github.com/microsoft/SysmonCommon/blob/main/manifest.xml). The two addresses must be unscoped literals of the same IP family. If supplied, the `SourceIsIpv6` and `DestinationIsIpv6` flags must agree with them. Each port must be a decimal integer from 0 through 65535. The reader never resolves hostnames.

Inbound events and ID 11 each have a separate partial coverage row only when observed. ID 11 contributes to neither `file-create` nor `file-modify` counts. Existing selections without these operations retain their manifest layout. A missing row cannot establish absence. Older readers may reject bundles containing either operation.

The reader rejects unsupported records. It preserves each `Event` element's exact bytes and uses the guest's millisecond `UtcTime` as the event clock. The source sequence and `windows-<number>` ID use the positive event record number up to 9,007,199,254,740,991. Gaps are allowed. The selection must contain 1 to 4,096 events within 4 MiB, with at most 32 KiB and 256 elements per event and 16 attributes per element. [Compare selections](COMPARISON.md) only with other version 2 traces from compatible deployments.

### Find process starts for a reviewed application

When the process GUID is unknown, inspect a private mixed export before preparing the version 2 context. Use the exact guest computer name from the study records, the original trace digest and the reviewed executable with its independent digest.

```sh
chameleon evidence find-windows-processes source.xml \
  --trace-sha256 "$SOURCE_SHA256" --computer "$GUEST_COMPUTER" \
  --windows-application "$APPLICATION" "$APPLICATION_SHA256"
```

Use the same bounded XML and event IDs as [mixed export selection](#select-one-process-from-a-mixed-sysmon-export). On Windows, supply a [saved archive](#read-a-saved-sysmon-evtx-archive-on-windows) and add `--saved-evtx` to query that file. To include registry value writes in the lookup, add `--include-registry-values` alongside `--saved-evtx`. This returns a version 3 receipt with `archive_policy` set to `sysmon-saved-evtx-values`. The source digest covers the EVTX file. The response also reports the digest of the rendered XML. Use the same query for import.

For planned archives, include the [collector window check](#check-for-collector-interruptions-in-a-saved-archive) during lookup.

```powershell
python -B -m chameleon evidence find-windows-processes saved.evtx --saved-evtx --check-collector-window `
  --trace-sha256 $ArchiveDigest --computer $GuestComputer `
  --windows-application $Application $ApplicationDigest
```

The version 4 lookup receipt reports `collector_window` as `sysmon-v1`. All [collector policies](#check-for-collector-interruptions-in-a-saved-archive) use this query. You can also request registry value writes. `collector_records` counts all service changes, configuration changes and errors in the query. Each candidate's `collector_interruptions` counts those during its lifetime, through the end of the query if its exit is missing. One record can affect multiple overlapping processes. Lookup keeps affected candidates visible. Planned import rejects any candidate with a nonzero count. Zero cannot establish uninterrupted coverage or a matching pre-launch configuration.

For a study using `--require-collector-profile`, add `--collector-config-sha256 $ConfigDigest` to the lookup above. Use the configuration digest from the reviewed plan. The version 5 receipt reports `collector_window` as `sysmon-v2`. Each candidate's `profile_at_start` gives the status at its own launch and the service and configuration record numbers, when available. Use these numbers to review the saved log privately.

| Status | Recorded before this launch |
| --- | --- |
| `missing-service-start` | No start was available after the latest service stop, unknown state or error. |
| `missing-configuration` | The service started and no configuration change followed. |
| `unverified-configuration` | The latest configuration lacked a single usable SHA-256. |
| `different-configuration` | The latest configuration hash differed from the supplied digest. |
| `matching` | The recorded configuration matched the supplied digest and satisfied the selected ordering rule. |

For example, a configuration change between two overlapping launches can interrupt the first process and give the second a different profile. Check both `profile_at_start.status` and `collector_interruptions`. The stricter import requires `matching` and zero interruptions. Neither result establishes complete observation.

For a plan that allows the [initial installation pair](#check-an-initial-sysmon-installation), add `--accept-initial-collector-pair` alongside the configuration digest. Lookup then returns a version 6 receipt with `collector_window` set to `sysmon-v3`. It reports the same statuses and record numbers.

To inspect a saved archive before the first trial or after a reboot, add `--report-final-profile` to a lookup with `--saved-evtx --check-collector-window --collector-config-sha256 $ConfigDigest`. Keep the initial pair option consistent with the study plan. The version 7 receipt identifies the selected policy in `collector_window`. Its top-level `profile_at_end` gives the status and record numbers at the end of the query, even when `candidates` is empty. An empty query still fails.

For example, a launch can have a `matching` profile and exit before the service restarts. If the archive ends with that restart, `profile_at_end.status` is `missing-configuration`. Use `profile_at_start` and `collector_interruptions` to assess each launch. A successful lookup means the archive was inspected. It cannot establish current service health or authorize execution.

To locate earlier Sysmon errors even after a restart, add `--report-collector-errors` to a lookup with `--saved-evtx --check-collector-window`. This works with or without `--report-final-profile`. The version 8 receipt includes `collector_errors.count` for event 255 across the entire query. Its `first_sequence` and `last_sequence` are channel record numbers, both `null` when no error was returned. The summary omits error identifiers and descriptions. Review the original archive privately for details.

For example, an error before a service start and a matching configuration can leave `profile_at_end.status` equal to `matching` while `collector_errors.count` is positive. The count includes errors outside any selected process. It does not change the interruption checks for each candidate. A zero count cannot establish that the log covers every error.

The read-only lookup returns `candidates` in start-record order. Each contains the matching `root_process_guid`, PID, guest UTC start time, start record number, any recorded exit number and a list of registry record numbers. Multiple launches of the same image remain separate, including reused PIDs. Compare the candidates with the independent run record. Choose the matching GUID explicitly and determine each registry view and value name from the deployment. If attribution remains ambiguous, leave the export unassigned.

`starts_without_sha256` counts starts without a usable SHA-256 field. Malformed or repeated SHA-256 entries fail lookup. An empty candidate list cannot establish that an application never ran. Lookup checks framing and identity. [Preview the selected process](#preview-a-windows-import) for operation-specific validation before import.

To distinguish launches of the same executable with different arguments, include the [reviewed invocation](#verify-a-windows-invocation) for one trial.

```sh
chameleon evidence find-windows-processes source.xml \
  --trace-sha256 "$SOURCE_SHA256" --computer "$GUEST_COMPUTER" \
  --windows-application "$APPLICATION" "$APPLICATION_SHA256" \
  --windows-invocation invocation.json "$INVOCATION_SHA256"
```

This option returns version 2 for XML and the default archive query. Extended archive queries retain their version 3 or 4 policy. In each case the invocation check adds `invocation_sha256` and keeps every candidate with the reviewed executable digest. Each candidate has an `invocation_status` based on its process creation record.

| Status | Meaning |
| --- | --- |
| `matching` | The image, command line and working directory match exactly after XML decoding. |
| `different` | At least one available field differs, even if another is missing. |
| `incomplete` | There is no known difference, but a field is unavailable, blank or marked `-`. A valid process identity is still required. |

The response omits the launch strings. Each `source_ref` gives the zero-based byte offset and length of the start element in the pinned XML. For a saved archive, `rendered_xml_ref` refers only to the XML identified by `rendered_xml_sha256`. A match can occur more than once. Select the GUID independently and supply both checks again at preview, import and verification.

### Check the recorded process against a reviewed executable

Pass `--windows-application PATH SHA256` to [inspect the executable](INSTALL.md#inspect-a-reviewed-windows-application) independently of the guest log. Use the whole-file digest retained when the application was reviewed. For example, check the same private file at each step.

```sh
chameleon evidence preview-windows-import context.json selection.xml \
  --context-sha256 "$CONTEXT_SHA256" --windows-application "$APPLICATION" "$APPLICATION_SHA256"
chameleon evidence import-windows-trace "$ROOT" context.json selection.xml \
  --context-sha256 "$CONTEXT_SHA256" --windows-application "$APPLICATION" "$APPLICATION_SHA256"
chameleon evidence verify "$ROOT" "$RUN_ID" --manifest-sha256 "$MANIFEST_SHA256" \
  --windows-application "$APPLICATION" "$APPLICATION_SHA256"
```

Use the manifest digest from the import receipt for verification. The optional check requires a version 2 Sysmon trace. The file digest must agree with the independent pin, the context and the selected process creation record. It works with `--select-process` and `--saved-evtx`. A different process with the same PID cannot supply the hash. A mismatch during import prevents allocation of the run directory.

`application_check` appears only in the response to a successful check. The executable and its local path stay outside the bundle. Keep the reviewed file and its digest to repeat the check. Ordinary verification still works without the file. The match cannot authenticate the guest log or establish what executed.

### Verify a Windows invocation

Two trials can use the same executable with different arguments. To check which launch the selected process start describes, keep a private record of the intended invocation and its whole-file SHA-256 before the trial. Use the executable digest from the independent application review. This example shows the control condition of the [Windows observation fixture](../fixtures/README.md#windows-observation-control).

```json
{
  "schema_version": 1,
  "application_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "image": "C:\\ChameleonFixture\\windows_observation.exe",
  "command_line": "\"C:\\ChameleonFixture\\windows_observation.exe\" --control",
  "current_directory": "C:\\ChameleonFixture\\"
}
```

Use exactly these five keys in UTF-8 JSON up to 64 KiB. Replace the example digest and strings with the expected values for the trial. Supply this record together with the [reviewed application](#check-the-recorded-process-against-a-reviewed-executable).

```sh
chameleon evidence verify "$ROOT" "$RUN_ID" --manifest-sha256 "$MANIFEST_SHA256" \
  --windows-application "$APPLICATION" "$APPLICATION_SHA256" \
  --windows-invocation invocation.json "$INVOCATION_SHA256"
```

The same two options work with `preview-windows-import` and `import-windows-trace`. Both check the launch while reading the selected trace. A matching start still requires every later record to pass validation before import creates a run directory. For a mixed export or saved archive, only the selected process can supply the match. The reader compares `Image`, `CommandLine` and `CurrentDirectory` from that process's Sysmon ID 1 record after XML decoding. Case, quoting, spaces and trailing separators must match exactly. Missing fields, blank values and the `-` placeholder fail the check.

For a sealed bundle, `verify` first reproduces the complete timeline. It then checks the launch fields in the original start element using the verified event's byte range. The reader verifies the whole artifact digest while retrieving that element.

On success `invocation_check` contains the record digest, `start_event_id` and `raw_ref` within the retained XML. Keep the launch record and digest separately for repeat verification. An existing version 2 bundle can be checked without changing its manifest. The check does not add arguments to comparison keys or establish how the application interpreted them. Coverage stays partial. Use [source verification](#select-one-process-from-a-mixed-sysmon-export) to check the original selection as well.

### Prepare Windows observation inputs

Choose an existing empty local directory and keep it exclusively under your control throughout preparation. Linux requires mode `0700`. On Windows, verify the directory permissions and inherited file permissions yourself before writing. The command rejects links and reparse points but does not inspect Windows access control lists. Supply the reviewed [observation fixture](../fixtures/README.md) and its independently recorded whole-file SHA-256.

```sh
chameleon windows prepare-observation-inputs "$INPUTS" \
  --windows-application "$APPLICATION" "$APPLICATION_SHA256"
```

The command checks the x64 console image, writes `control.json`, `changed.json` and `sysmon.xml` with LF endings, and reads them back before reporting their digests. It neither copies nor runs the executable. The default records quote the full image path on drive C. Use `--drive-letter D` for another guest drive or `--unquoted-image` if both recorded launches will omit the quotes. Match the actual guest command lines exactly.

Review the three files and retain their digests separately for the [study plan](#plan-a-windows-observation-study). Compare the XML digest with the exact profile staged in the guest. Preparation cannot establish which rules are active. A failed write can leave partial files. Preserve them and retry in a new empty directory.

### Plan a Windows observation study

Before collection, use an unprivileged Linux account with the [verified cold snapshot](INSTALL.md#capture-and-restore-a-powered-off-windows-guest) for the disconnected guest. Keep both [invocation files](#verify-a-windows-invocation) and the reviewed console executable outside that directory. The two launches must differ only in the final argument. Choose two to eight control IDs and one to eight changed IDs. Use a fresh 32-character lowercase hexadecimal experiment ID for each trial.

Record the [provider digest](INSTALL.md#check-windows-inspection-executables), the SHA-256 of the reviewed Sysmon executable and its configuration file, the expected guest computer name and the SHA-256 of the disposable account SID in ASCII without a line ending. To [check the staged collector files](#check-the-staged-sysmon-files), review the exact fixture profile before recording its digest. Use your independent deployment records for these values. Save the output in a new file in private storage.

```sh
chameleon windows plan-observation-study "$COLD" \
  --deployment "$DEPLOYMENT" --deployment-sha256 "$DEPLOYMENT_SHA256" \
  --snapshot-name "$SNAPSHOT_NAME" --snapshot-sha256 "$SNAPSHOT_SHA256" \
  --provider-sha256 "$PROVIDER_SHA256" --world "$BLACKOUT_WORLD" \
  --collector-sha256 "$SYSMON_SHA256" --collector-config-sha256 "$CONFIG_SHA256" \
  --computer "$COMPUTER" --user-sid-sha256 "$USER_SID_SHA256" \
  --windows-application "$APPLICATION" "$APPLICATION_SHA256" \
  --control-invocation control.json "$CONTROL_SHA256" \
  --changed-invocation changed.json "$CHANGED_SHA256" \
  --control-ids "$CONTROL_1" "$CONTROL_2" --changed-ids "$CHANGED_1" > study.json
```

Use the [Blackout world](../examples/blackout.v1.json). The command checks the deployment, application and invocation files, hashes the read-only disk, UEFI variables and TPM state against the version 2 snapshot pin, and checks both GPT copies for EFI and Microsoft Basic Data partitions. It starts no guest. Provider, collector, computer and account inputs are declarations. Independently verify the actual runtime, isolation and collector readiness for each trial.

Retain `plan_sha256` separately before collection. It covers the canonical JSON of `plan`, including the sorted IDs for each condition. ID order carries no timing information. Use the exact `plan.lab` and `plan.world` objects in every [Sysmon context](#import-selected-sysmon-xml-records). The baseline digest covers the whole cold snapshot. The shared binding includes the deployment, provider, collector, account, application and both invocation digests. It also includes the digest of the UTF-8 computer name, lowercased only for all-ASCII names. Keep the receipt private.

To require [recorded configuration evidence](#check-the-recorded-configuration-before-launch) for every trial, add `--require-collector-profile` when creating the plan. This produces a version 2 plan with `collector_window` set to `sysmon-v2`. The requirement changes both the plan digest and the lab binding. Keep the new digests with the study. Planned preview and import require `--saved-evtx` and a matching version 2 collector window. [Study review](#review-repeated-windows-observation-trials) requires every original archive, even if all the sealed process records match. Use this option only when the original archives and a Windows renderer will be available.

To require a [prelaunch archive check](#bind-a-trial-to-a-prelaunch-archive) for every control and changed trial, add `--require-prelaunch` alongside `--require-collector-profile`. Version 4 binds this requirement and the selected collector policy to the plan and the shared lab identity. Save a fresh prelaunch lookup for each trial. Its actual digest belongs in that trial's original archive context. Omitting all the prelaunch checks still fails review under this plan.

Without the profile option the command preserves version 1 plans, which also support XML. For each trial, add `--study-plan study.json "$PLAN_SHA256"` to both [preview](#preview-a-windows-import) and import. Supply `--windows-application` and `--windows-invocation` with their respective paths and digests. For example, preview a control from a mixed export with

```sh
chameleon evidence preview-windows-import context.json source.xml \
  --context-sha256 "$CONTEXT_SHA256" --select-process \
  --study-plan study.json "$PLAN_SHA256" \
  --windows-application "$APPLICATION" "$APPLICATION_SHA256" \
  --windows-invocation control.json "$CONTROL_SHA256"
```

The experiment ID selects the expected condition. A different lab, effective world, computer, application or invocation fails before import. For a changed trial, use the corresponding changed invocation and its digest. Check `study_check.condition` and `study_check.plan_sha256` on each receipt. These checks also work with single-process XML and, on Windows, `--saved-evtx`. Planned archive imports require the [collector window check](#check-for-collector-interruptions-in-a-saved-archive). They leave the stored artifacts and partial coverage unchanged. Retain the plan separately for [review of the complete study](#review-repeated-windows-observation-trials).

### Check the staged Sysmon files

Use this offline check on Windows or Linux before collecting trials with the [observation fixture](../fixtures/README.md#windows-observation-control). It reads local copies of the collector executable, profile and both launch records against a [pinned plan](#plan-a-windows-observation-study). It never runs the files or contacts a service.

```sh
chameleon windows verify-study-collector --study-plan study.json "$PLAN_SHA256" \
  --collector "$SYSMON_EXE" --collector-config "$SYSMON_XML" \
  --control-invocation control.json "$CONTROL_SHA256" \
  --changed-invocation changed.json "$CHANGED_SHA256"
```

The executable must pass the [x64 console layout check](#check-the-recorded-process-against-a-reviewed-executable) and differ from the fixture. Use the exact [version 1 profile](../fixtures/windows_observation_sysmon.xml) for the dedicated disconnected guest only. Do not replace an existing host or enterprise policy. For another fixture drive, change the drive letter in all six filters to match both launch records. Use ASCII with LF or CRLF throughout, including the final newline. Pin the exact bytes after editing. Even equivalent XML reformatted by an editor fails this check.

The profile uses [Sysmon schema 4.90](https://github.com/microsoft/SysmonCommon/blob/main/manifest.xml) with SHA-256, reverse DNS lookup disabled and image filters for process creation and termination, network connections, file creation, registry activity and [non-archiving deletion events](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon). Verify compatibility with the reviewed collector version separately.

Retain the receipt with the plan. Success covers file identity and profile shape only. A different console executable with its own matching pin can pass. Independently verify publisher, version, installed bytes, active rules, service health and event delivery for each trial. The receipt always leaves `live_verified`, `guest_started` and `execution_allowed` false. An offline study review can still match without this check.

### Prepare a Windows trial copy

On an unprivileged Linux account, choose one ID from the [study plan](#plan-a-windows-observation-study). Use the [powered-off snapshot](INSTALL.md#capture-and-restore-a-powered-off-windows-guest) and allow space for a separate copy of the whole disk, firmware variables and TPM state. Create a private parent directory once. This example uses Bash.

```bash
mkdir -m 700 "$TRIALS"
inputs=(--study-plan study.json "$PLAN_SHA256" --deployment "$DEPLOYMENT"
        --experiment-id "$CONTROL_1" --trial-files "$APPLICATION" control.json changed.json
        --collector "$SYSMON_EXE" --collector-config "$SYSMON_XML")
chameleon windows prepare-study-trial "$COLD" "$TRIALS" "${inputs[@]}"
```

Check the returned `condition` and `invocation_sha256` against your assignment. The command checks the deployment, machine UUID, partition layout, cold snapshot, application and [collector inputs](#check-the-staged-sysmon-files) before publishing a new directory named for the ID. It refuses to overwrite existing state. Keep the receipt private and retain its `trial_sha256` separately. Repeat with the next ID for each control and changed trial.

```bash
chameleon windows verify-study-trial "$TRIALS" "${inputs[@]}" --trial-sha256 "$TRIAL_SHA256"
```

Recheck an unclaimed copy with the same arguments and the independently retained digest. The trial digest binds the plan, assignment and staged inputs to a local `copy_sha256` covering the parent identity, directory and file metadata. Replacing the copy with an identical restore invalidates that pin. Preserve unexpected changes for investigation. This check cannot prove prior usage or verify the live provider, guest or collector. Neither command starts a VM or authorizes execution.

#### Supply a Windows trial assignment after restore

The baseline cannot contain its own final digest or a future copy's identity. Before snapshotting, provision the UUID, registry query choice and local input paths independently. Use [guest_binding_sha256](../chameleon/windows_observation_plan.py) with the nine reviewed study input digests and the initial-pair policy. The resulting settings digest must match `plan.lab.binding_sha256` after planning. Keep the immutable enrollment separate from the writable trial directory.

For a prepared version 4 trial, [hold_boot_assignment](../chameleon/windows_boot_assignment.py) takes the initial `ExportBinding` without a prelaunch receipt. On an unprivileged Linux controller with `F_DUPFD_QUERY` support, it yields a read-only descriptor for a sealed memory file and its SHA-256. Keep the descriptor table private and the context open through provider retirement. The proposed [QEMU OEM string](https://www.qemu.org/docs/master/system/invocation.html) option references only the descriptor. It carries the canonical study, trial and copy pins, experiment ID and registry query choice. The assignment excludes file paths, credentials, application bytes and launch authority. Treat it as private.

Inside the guest, [receive_guest_assignment](../chameleon/windows_boot_assignment.py) requires the provisioned settings, five local inputs, an empty private destination and explicit operator authorization. It checks a single SMBIOS type 11 string with a `Chameleon-v1:` prefix, unpadded URL-safe base64 and a SHA-256 checksum over canonical JSON. It reproduces the plan and trial against the staged inputs before writing `study.json`, then reopens it and checks the firmware again. The returned binding can be used for prelaunch checks. Preserve unexpected partial files.

Use SMBIOS 2.7 or later for the assignment. A trusted provisioning process must publish the study before handing the plan to the standard account. Choose a fixed local drive and a dedicated directory with a protected access list. Keep the study, application and collector exports in separate directories.

| Principal | Study directory grant | Study file grant |
| --- | --- | --- |
| SYSTEM and Administrators | Full control for each, inherited by files and subdirectories | Full control for each |
| Enrolled standard user | Read and traverse (`0x1200a9`), plus an inherit-only file grant (`0x120089`, flags `9`) | Read only (`0x120089`) |

SYSTEM or Administrators must own both objects. No other entries are accepted. Provision permissions before receiving the assignment. Chameleon checks them without changing them. The trial account has no write access to the plan and no access to the collector's archive directory.

**Qualification pending.** These APIs do not start a provider. The [assigned trial profile](#bind-a-trial-to-both-provider-commands) can check the sealed source and provider arguments during a paused inspection. A deployment must still verify delivery through the actual firmware and confirm the guest prelaunch evidence before dispatch. The output-only serial channel remains unchanged.

#### Check the Windows trial account

Run this read-only check in the disconnected guest as the dedicated standard user intended for the [observation fixture](../fixtures/README.md#windows-observation-control). Use the version 4 plan and digests held by the operator. The user needs read access to the reviewed files. Keep privileged Sysmon access separate. Never give the trial user write access to the staged inputs.

```powershell
chameleon windows check-guest-account --operator-authorized `
  --study-plan .\study.json $PlanDigest --experiment-id $TrialId `
  --copy-sha256 $CopyDigest --trial-sha256 $TrialDigest `
  --trial-files $Application .\control.json .\changed.json `
  --collector $CollectorCopy --collector-config .\sysmon.xml
if ($LASTEXITCODE -ne 0) { throw "Windows trial account check failed" }
```

The check verifies the computer and preparation, compares the calling process's user SID with the plan and samples the primary token on both sides of an input recheck. It rejects thread impersonation, a split or elevated token, Administrators membership including deny-only groups, a service session, UI access, an app container or an integrity level other than medium.

The fixture policy permits only `SeChangeNotifyPrivilege`, `SeShutdownPrivilege`, `SeUndockPrivilege`, `SeIncreaseWorkingSetPrivilege` and `SeTimeZonePrivilege`. Only the first may be enabled. The checker resolves these [privileges](https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants) locally and never adjusts the token. Treat a refusal as a reason to review the baseline.

Keep the result private. It identifies the trial without reporting the username or SID. It cannot establish account provenance, directory permissions, collector readiness or the identity of a later process. It does not start the fixture or authorize execution.

#### Verify access to the Windows fixture

Add `--check-fixture-access` to `windows check-guest-account`. Supply the actual absolute guest executable as the application in `--trial-files`. Its spelling must match the reviewed invocation, for example `C:\ChameleonFixture\windows_observation.exe`. Keep the other inputs outside that directory. Require a version 2 result with `fixture_access_checked` true.

The directory must be directly under a fixed drive and contain only the single-link executable. Both objects must have a protected access list owned by SYSTEM or the built-in Administrators group. Use only explicit allow entries with the following access masks.

| Principal | Object | Access mask | Inheritance |
| --- | --- | --- | --- |
| SYSTEM and Administrators, one entry each | Directory | `0x1f01ff` | None, or both files and subdirectories |
| SYSTEM and Administrators, one entry each | Image | `0x1f01ff` | None |
| Trial user | Directory | `0x1200ab` | None |
| Trial user | New files | `0x13019f` | Object inherit and inherit only on the directory |
| Trial user | Image | `0x1200a9` | None |

The checker opens the existing directory with file creation rights and the image with read and execute rights. It binds both [file identities](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_id_info) to the inventory and verifies the image digest under a share lock. It checks the [owner and permissions](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-getkernelobjectsecurity) again before returning. It creates no file, changes no permissions and never loads the image. Preserve unexpected entries for review.

#### Check the fixture registry destination

Add `--check-registry-access` to `windows check-guest-account` to check the planned user's loaded profile. You can combine this with `--check-fixture-access`. Check for a version 3 result with `registry_access_checked` true. Require `fixture_access_checked` true as well when checking both resources.

For each verified token sample, the checker opens the enrolled SID under `HKEY_USERS` in the 64-bit view. It requests subkey creation rights on `Software` and checks that `ChameleonFixtureProbe` is missing. It [opens each component](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regopenkeyexw) with link inspection enabled and checks both ancestors for [link metadata](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rrp/d5ce9dcc-1f90-4f5a-b076-cc1d2c9b4195). It requests no value data and creates no keys. An unloaded hive, link marker, denied request, existing probe or uncertain handle cleanup stops the check. Preserve an unexpected key for investigation. Use a fresh verified restore for each trial.

The result cannot establish whether the fixture will create a key or whether Sysmon will record it. Check the recorded SID and registry view during review.

### Review a Windows observation trial

Use this offline review after importing the [Windows observation fixture](../fixtures/README.md#windows-observation-control) as a version 2 Sysmon bundle. Keep a separate manifest digest and [invocation record](#verify-a-windows-invocation) for each trial. Use the independently reviewed console executable. Obtain the disposable account's SID from the guest provisioning record. Set `USER_SID_SHA256` to the SHA-256 of the exact ASCII SID without whitespace, a byte order mark or a line ending. Do not take the expected SID from the trace being checked.

```sh
chameleon evidence review-windows-observation "$ROOT" "$RUN_ID" \
  --manifest-sha256 "$MANIFEST_SHA256" --condition control \
  --windows-application "$APPLICATION" "$APPLICATION_SHA256" \
  --windows-invocation invocation.json "$INVOCATION_SHA256" \
  --user-sid-sha256 "$USER_SID_SHA256"
```

For the other condition, select its run and pins and use `--condition changed`. The profile requires the exact directory `C:\ChameleonFixture\` with a trailing separator, allowing another drive letter. The image must be `windows_observation.exe` in that directory. The command line must contain its full path, optionally double quoted, one space and exactly `--control` or `--changed`. The check compares strings and never launches the image.

Save standard output as bytes to compare reviews across systems. A successful review writes compact JSON with sorted keys and one final LF. Compare the receipt digest only when the inputs and review version match. Earlier indented output can contain platform-specific line endings. Preserve any original receipt and its digest separately.

The review expects one record for each of the following observations.

| Operation | Required evidence |
| --- | --- |
| Process start and exit | A pinned start for the requested condition and a termination record for that process |
| Control file | Creation or overwrite and deletion of `chameleon-control.tmp` in the working directory |
| Registry key | Creation of `HKU\<SID>\Software\ChameleonFixtureProbe` under the expected user SID with an independently established 64-bit view |
| UDP attempt | Outgoing UDP from `127.0.0.1` to `127.0.0.1:43172` with a distinct, nonzero source port. The reader checks the original sender fields. An optional inbound record must agree on both endpoints |
| Changed file | For the changed condition only, creation or overwrite and deletion of `chameleon-changed.tmp` in the working directory |

Exit code zero and `ok: true` mean the review completed. Check `profile_status` separately. A `matching` profile contains the requested operations and no unexpected records. An `incomplete` profile lacks an expected observation. An outgoing attempt without a source address or port is unresolved. A `divergent` profile includes an extra, duplicate or conflicting record and takes precedence over gaps. Invalid pins, a mismatched launch or a damaged bundle fail the review.

For either fixture file, the review checks two optional fields in the [Sysmon deletion record](https://github.com/microsoft/SysmonCommon/blob/main/manifest.xml) (ID 23 or 26). The expected SHA-256 covers the ten bytes `Chameleon` followed by LF. The fixture writes plain text, so `IsExecutable=true` conflicts with its expected behavior even if the digest matches or is missing. Either conflict makes the profile `divergent` and adds the deletion event ID to `unexpected`. The deletion still counts as observed because deletion on close can occur even if the write fails.

If present, `IsExecutable` must be `true` or `false`. Invalid flags, malformed hash lists and invalid SHA-256 values fail review. With neither field available, the review checks only the deletion operation.

`missing` lists the unresolved operations. `unexpected` identifies conflicting or extra event IDs. Each entry in `observations` gives the event ID and its exact byte range in the retained XML. Use [source verification](#select-one-process-from-a-mixed-sysmon-export) to locate a record in the original export. The review preserves record order and checks operation counts without inferring execution order. It cannot prove absence, file contents, successful datagram delivery, exit status, containment or cleanup. Coverage remains partial even on a match.

### Review repeated Windows observation trials

Use one private evidence root for both conditions of the [Windows observation control](../fixtures/README.md#windows-observation-control). Keep the same deployment, world, computer, executable, working directory, command quoting and account. Change only the final argument from `--control` to `--changed`. Retain a pinned invocation record for each condition. Import each distinct launch separately and check the manifest digests against your original records.

Study review compares `User` and `IntegrityLevel` independently on each retained [Sysmon process start](https://github.com/microsoft/SysmonCommon/blob/main/manifest.xml). If any start reports a value, every start must report the same value for that field. For example, controls recorded at `Medium` and a changed trial recorded at `High` fail review even for the same user. ASCII labels can differ in case. A label containing non-ASCII characters must match exactly.

A missing, blank or `-` field leaves that observation unknown. When all starts lack one field, review can still compare the other field and the recorded operations. A match cannot establish the account's privileges. Verify the standard account and its SID independently.

Create a [strict comparison](COMPARISON.md) with at least two controls as the baseline and one or more changed trials as the candidate. For example, in a private directory with a new output filename, run the following.

```sh
chameleon compare "$ROOT" --baseline "$CONTROL_1" "$CONTROL_2" \
  --candidate "$CHANGED_1" > comparison.json
```

Check the selected run IDs and manifest digests before pinning the whole comparison file. Supply its SHA-256 and the independent application, invocation and account pins from the [individual trial review](#review-a-windows-observation-trial).

```sh
chameleon evidence review-windows-study "$ROOT" \
  --comparison comparison.json "$REPORT_SHA256" \
  --windows-application "$APPLICATION" "$APPLICATION_SHA256" \
  --control-invocation control.json "$CONTROL_SHA256" \
  --changed-invocation changed.json "$CHANGED_SHA256" \
  --user-sid-sha256 "$USER_SID_SHA256"
```

For a [planned study](#plan-a-windows-observation-study), add `--study-plan study.json "$PLAN_SHA256"` using the independently retained `plan_sha256`. Review verifies the plan structure, exact trial assignments, application, invocations, SID pin, computer, lab binding and effective world before returning a version 2 receipt with the plan digest. Review works offline without access to the VM or cold snapshot. It cannot verify when the plan was made or confirm the actual provider and collector. Omitting the option gives a version 1 receipt without a plan check.

The command reproduces the comparison and checks every launch against its condition. A changed comparison, reused process selection, different world or mismatched launch fails the review. Recorded computer names must match exactly, allowing case differences for ASCII names. A matching name alone cannot identify a physical machine. The SID pin checks the observed registry target. It cannot identify the user that launched the program. A missing registry record leaves a gap and an unexpected target creates a conflict. On success the canonical JSON receipt includes the comparison digest and both cohorts. The receipt is limited to 2 MiB including its final LF.

Read `profile_status` before interpreting counts. Any divergent trial makes the study `divergent`. Otherwise a gap makes it `incomplete`. Only a study with every expected profile is `matching`. In each cohort, `observed_runs` counts trials containing each operation once, including trials with conflicting records. Inspect `trials` for missing operations, unexpected events and original XML byte ranges. For example, a changed file deletion in one of two changed trials gives `changed-delete: 1`. The other trial might have lost that record. All coverage remains partial. This offline review cannot establish absence, causality, guest isolation or successful cleanup.

#### Recheck every saved archive

The comparison and plan alone leave collector windows unverified. On an isolated Windows system, add the following arguments to the review command above to reproduce every [saved archive selection](#reproduce-a-windows-selection). Use the original context and the independent context and rendered XML digests recorded for each trial. The context pins the binary archive. Keep these inputs and the receipt private.

```sh
--study-plan study.json "$PLAN_SHA256" \
--trial-evtx "$CONTROL_1" c1.json "$C1_CONTEXT_SHA256" c1.evtx "$C1_RENDERED_SHA256" \
--trial-evtx "$CONTROL_2" c2.json "$C2_CONTEXT_SHA256" c2.evtx "$C2_RENDERED_SHA256" \
--trial-evtx "$CHANGED_1" d1.json "$D1_CONTEXT_SHA256" d1.evtx "$D1_RENDERED_SHA256"
```

Supply each planned ID once, in any order. Each trial requires a distinct binary archive and rendering. Use the same [collector window policy](#check-for-collector-interruptions-in-a-saved-archive) and [archive query](#read-a-saved-sysmon-evtx-archive-on-windows) throughout both cohorts. Decide whether to include registry value writes before pinning the first context. To include them, supply `registry_value_names` in every context, using `{}` when a process has no value records. Otherwise omit the field throughout. The names themselves can differ by trial.

Review renders one archive at a time, checks the full query digest and reproduces both sealed artifacts. A mismatch or a recorded collector interruption during the selected lifetime fails the entire review. Even an empty name map selects a different query. Mixing queries could expose an unexpected value write in only one cohort. For earlier studies with mixed queries or no window policy, keep the original contexts and [verify each source separately](#reproduce-a-windows-selection).

The version 3 receipt adds `archive_selections` keyed by trial ID. Each entry gives the source digests, selection counts and `collector_window`. A missing exit leaves the interval open through the last queried record and the exit operation missing. Distinct digests cannot prove independent restores or collection without gaps. Check `profile_status` separately.

#### Reproduce the guest observations

For a version 4 plan, you can also compare the [guest capture](#compare-a-guest-capture-after-a-trial) with the original evidence during `evidence review-windows-study`. Keep all the `--trial-evtx` arguments above. Add one row like this for **each** control and changed trial, with that trial's own files and independently retained digests.

```sh
--trial-capture "$CONTROL_1" c1-before.evtx "$C1_BEFORE_SHA256" "$C1_RECEIPT_SHA256" \
  c1-capture.json "$C1_CAPTURE_SHA256" "$C1_TRIAL_SHA256" "$C1_COPY_SHA256"
```

Use the binary digest of the original prelaunch EVTX, the digest of the version 2 prelaunch receipt retained before launch, the post-trial receipt and its digest, then the prepared trial and restore copy digests. Obtain the last two from the independent preparation record. Each trial needs its own local restore identity even when the baseline content is identical. Never take these pins from the capture being checked.

Review renders the prelaunch export with the same query as the trial archive. It checks the exact prefix and reconstructs both receipts using the planned invocation, the reproduced selection and the guest's reported collector instance. A missing trial, changed receipt or inconsistent boundary fails the whole review. No live channel or service is queried.

The version 4 result adds `guest_captures` keyed by trial ID, with the five digest inputs, `exit_recorded` and partial coverage. Keep this result private. The checks establish consistency with the retained evidence. Verify the service, prepared files, restore, isolation, outcome and cleanup independently.

#### Match each capture to its preparation

For a study that retained [offline preflight reviews](#reproduce-the-guest-checks-before-a-trial), keep the archive and capture arguments. Add the reviewed collector executable and profile once, plus one preflight digest per trial. Use the SHA-256 of each original `windows verify-guest-preflight` output including its final line feed. For two controls and one changed trial, append these arguments to the same review command.

```sh
--study-collector "$COLLECTOR_COPY" sysmon.xml \
  --trial-preflight "$CONTROL_1" "$C1_PREFLIGHT_SHA256" \
  --trial-preflight "$CONTROL_2" "$C2_PREFLIGHT_SHA256" \
  --trial-preflight "$CHANGED_1" "$CHANGED_PREFLIGHT_SHA256"
```

This review reconstructs every trial digest from the plan, application, launch records, collector files and restore digest. It reproduces the account receipt with both access checks and combines it with the original prelaunch observation. Each selected process start must record Medium integrity. An unknown or conflicting integrity level prevents this additional check. Preserve the evidence for investigation.

The version 5 result adds `preflight_sha256` and `account_receipt_sha256` to each `guest_captures` entry. A match leaves coverage partial. The integrity level alone cannot identify the account that launched the process. Without these additional arguments the version 4 review keeps its original scope.

#### Review a study from paired exports

Use this path when the guest has shut down after sending two exports and you have the original preflight review for each trial. A trial export records the planned process before the operator selects a process and supplies registry metadata. It cannot replace a separate `compare-guest-capture` observation.

First [verify each retained session on Linux](#recheck-both-retained-exports-on-linux). Keep the original recordings and independently held digests. On the Windows review system, use a private local copy of each complete seven-file directory. Preserve the exact bytes. Keep the operator's context, application, launch records, collector files and reports outside these directories.

In `evidence review-windows-study`, keep the version 4 plan, `--study-collector` and every `--trial-preflight` argument described above. For each trial supply both rows below with its own ID, context and digests. Omit all `--trial-capture` rows.

```sh
--trial-evtx "$CONTROL_1" c1-context.json "$C1_CONTEXT_SHA256" "$C1_DIR/trial.evtx" "$C1_RENDERED_SHA256" \
  --trial-export "$CONTROL_1" "$C1_DIR" "$C1_SESSION_SHA256" "$C1_RECEIPT_SHA256" \
    "$C1_TRIAL_LINE_SHA256" "$C1_TRIAL_SHA256" "$C1_COPY_SHA256" "$C1_HANDOFF_SHA256"
```

Use the digest of `session.json` without a final newline, then the independently retained digests of the prelaunch and trial lines **including** their final LF. Supply the prepared trial and copy digests from the original preparation record. Use the observer's handoff digest for version 2 sessions. For version 1 use the literal `none` as the last argument. Keep one session version across both cohorts.

Review compares the frames with the guest lines, checks the extracted archives and reproduces the preflight review. It checks the full Sysmon query for a single planned application start, then matches the rendered digest, record count and collector window to the sealed process selection. A conflicting start or a missing trial fails the study. A missing exit remains visible.

The version 6 report records `guest_exports` by trial ID. When every trial carries a [dispatch receipt](#dispatch-the-reviewed-fixture-inside-the-windows-guest), the report uses version 7 and adds `dispatch_sha256` to each entry. This review requires the original preflight digests, the matching dispatch assignment and an exact match to the recorded Sysmon start. Mixing trials with and without dispatch receipts fails review. The report omits the private receipt and process ID. Coverage stays partial and `sender_verified` stays false. File agreement cannot establish sender identity, timing, isolation, successful execution or cleanup. Keep the report private.

#### Reconcile site approvals across the study

To review the [site decision](#record-a-single-use-dispatch-approval) alongside each dispatch, include the following option once per control and changed trial. Use a separate private copy of each site's two-file ledger. Obtain the consumption digest from the independent retention step before the site acknowledged the request.

```sh
--trial-approval "$CONTROL_1" "$C1_APPROVAL_DIR" "$C1_CONSUMED_SHA256"
```

The directory must contain only `approval.json` and `consumed.json`, both in their original canonical form without a trailing newline. Every trial must provide a dispatch receipt and a provider handoff digest. Review reconstructs the approval from the verified dispatch fields and the independently pinned handoff, then matches its digest to the consumption record. A missing trial, duplicate consumption digest, changed file identity or mismatched decision fails the entire review.

The version 8 report adds `approval_sha256` and `consumption_sha256` to each `guest_exports` entry. It omits the ledger contents. Matching records cannot prove who requested approval, whether the reply arrived or whether a later retry occurred outside the ledger. Coverage stays partial. Preserve incomplete ledgers separately for incident review.

### Select one process from a mixed Sysmon export

Use `--select-process` when the saved XML contains records from multiple processes on the same guest. First restrict the export to event IDs 1, 3, 5, 11, 12, 13, 23 and 26. Keep the version 2 context described above, with `trace_sha256` computed over the entire input file and `root_process_guid` set to the reviewed process. Supply registry views and value names only for the selected process. Keep the pinned context and the mixed source private.

```sh
chameleon evidence preview-windows-import context.json source.xml \
  --context-sha256 "$CONTEXT_SHA256" --select-process --sequence 257
chameleon evidence import-windows-trace "$ROOT" context.json source.xml \
  --context-sha256 "$CONTEXT_SHA256" --select-process
```

Both commands check the source digest, framing, provider, computer, record order and process identifiers across the entire input. The same size and record limits apply before filtering. The selector ignores other process GUIDs even if their PIDs or image names match. Only the selected records undergo operation-specific validation. A missing process start, a changed identity, a selected event after exit or an invalid selected record fails the whole operation. Without the flag the reader still rejects a mixed export.

The bundle retains a new `<Events>` wrapper around the exact selected elements and a canonical context with the new trace digest. The top-level `context_sha256` and `trace_sha256` identify those retained artifacts. The `selection` receipt records the input digests and counts before and after filtering. Save the receipt independently for [source verification](#reproduce-a-windows-selection).

For a requested preview record, `source_ref` addresses the original input and `event.raw_ref` addresses the retained XML. Both refer to the same element bytes. A sequence belonging to another process is rejected. Ordinary bundle verification checks the retained selection only. It cannot recover excluded events or prove that the original export was complete.

### Read a saved Sysmon EVTX archive on Windows

This development feature needs qualification with an authorized Windows guest archive. Use an isolated Windows analysis environment and a private copy of a saved Sysmon log. Never point the command at an active log. The input must be a single-link regular file with an `.evtx` extension on local storage, up to 64 MiB. Keep the path and its parent directories under exclusive control.

Use the [version 2 context](#import-selected-sysmon-xml-records) with `source_format` set to `sysmon-evtx`. Set `trace_sha256` to the independently recorded digest of the binary archive. Supply the reviewed process GUID, computer, application digest and registry views for that process. Retain the digest of the context independently. `--saved-evtx` already selects one process and cannot be combined with `--select-process`.

```powershell
python -B -m chameleon evidence preview-windows-import context.json saved.evtx `
  --context-sha256 $ContextDigest --saved-evtx --sequence 257
python -B -m chameleon evidence import-windows-trace $EvidenceRoot context.json saved.evtx `
  --context-sha256 $ContextDigest --saved-evtx
```

The reader checks the binary digest before and after a [file-only Windows query](https://learn.microsoft.com/en-us/windows/win32/api/winevt/nf-winevt-evtquery). The pinned context determines which query runs during preview, import and later source verification.

| Context | Selection policy | Sysmon event IDs |
| --- | --- | --- |
| Without `registry_value_names` | `sysmon-saved-evtx` | 1, 3, 5, 11, 12, 23, 26 |
| With `registry_value_names`, including `{}` | `sysmon-saved-evtx-values` | 1, 3, 5, 11, 12, 13, 23, 26 |

For value writes and deletions, supply the [independent name map](#import-selected-sysmon-xml-records). An empty map requests the extended query and fails if the selected process has value records. Both queries include ID 12. A selected value deletion without its name fails import. Retain the original context for each study. Changing the query can change the rendered digest and offsets even if only unrelated processes contributed additional records.

Both queries read forward, use [Windows event XML rendering](https://learn.microsoft.com/en-us/windows/win32/api/winevt/nf-winevt-evtrender) and wrap the rendered UTF-8 records in `<Events>`. The XML size and record limits apply to that entire result before process selection. `source_records` counts queried records. Events outside the query are excluded from all counts.

Keep the archive, the input context and the selection receipt together. `selection.source_trace_sha256` identifies the archive. `selection.rendered_xml_sha256` identifies the wrapped query result. The top-level digests identify the selected XML and derived context in the portable bundle. With `--sequence`, `rendered_xml_ref` locates the event within the rendered XML and `event.raw_ref` locates it in the selected XML. Neither offset addresses the binary archive. The preview returns the rendered element in `raw_base64`.

The sealed bundle can be verified on another platform without Windows APIs. Reproducing the conversion requires the original archive and a compatible Windows renderer. No retained XML can prove which events the guest recorded or omitted.

### Check for collector interruptions in a saved archive

Every [planned study](#plan-a-windows-observation-study) that imports a saved EVTX needs a `collector_window` in the original context. Choose the policy before pinning the context.

| Study plan | Allowed `collector_window` | Required configuration evidence |
| --- | --- | --- |
| Version 1 | `sysmon-v1` or `sysmon-v2` | Only `sysmon-v2` requires the recorded profile and the plan's configuration digest. |
| Version 2 | `sysmon-v2` | [Service start followed by matching configuration](#check-the-recorded-configuration-before-launch) |
| Version 3 | `sysmon-v3` | The same sequence or the [initial installation pair](#check-an-initial-sysmon-installation) |
| Version 4 | The planned `sysmon-v2` or `sysmon-v3` | The selected policy plus a [prelaunch archive prefix](#bind-a-trial-to-a-prelaunch-archive) for each trial |

Other archive imports may opt in. Each policy extends either query above with [Sysmon events](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) for service state changes (4), configuration changes (16) and errors (255). The existing queries remain available to [reproduce earlier selections](#reproduce-a-windows-selection) with their original contexts.

Chameleon checks the provider, channel, computer and record order before process selection. A collector event after the selected start and before its exit blocks preview and import. Without an exit, the check runs through the last queried record. Retain an interrupted archive privately for investigation. A restart, even with unchanged rules, may leave a gap.

On success `selection.collector_window` gives the policy, start and exit record numbers and the count of collector events outside that interval. A missing exit is `null`. The rendered digest and source count cover all returned records. The sealed trace retains only the selected process. Keep the original context, archive and receipt for later verification. A clean interval cannot establish delivery of every event or the active configuration. XML-only imports cannot perform this archive check.

#### Check the recorded configuration before launch

For a study that requires a recorded service start and configuration change, set `"collector_window": "sysmon-v2"` in the original EVTX context. Add `collector_config_sha256` with the lowercase SHA-256 of the independently reviewed XML file. Pin the context before import. Planned preview, import and archive review require this digest to match the study plan. Use the same registry selection as during process lookup.

In channel record order, event 4 must report `Started`, then event 16 must report the expected `ConfigurationFileHash` as a single `SHA256=<hex>` value before the selected process starts. Only the most recent configuration counts. A service change or error clears the previous observations. A new start and matching configuration are then required. All three policies reject interruptions during the process. See the [Sysmon event definitions](https://github.com/microsoft/SysmonCommon/blob/main/manifest.xml).

The receipt adds `service_sequence`, `configuration_sequence` and `collector_config_sha256`. Use the two record IDs to inspect the original archive. A truncated log, missing hash or different record order can prevent verification even when the service ran. Preserve the failed source. Replaying an older `sysmon-v1` context checks interruptions only. Neither policy verifies the running binary, proves complete delivery or upgrades partial coverage.

#### Bind a trial to a prelaunch archive

Two exports of the same growing log can have different digests and include the same application starts. For a single-launch trial, save the Sysmon archive before launching the reviewed application. Keep the archive, its digest and the check receipt independently of the guest.

For a [version 4 study](#plan-a-windows-observation-study), check the saved file on Windows. The command reads the collector policy and configuration digest from the pinned plan. Give the exact computer name recorded in the archive and one of the planned trial IDs. Add `--include-registry-values` if the post-trial query will include registry value writes.

```powershell
$receipt = chameleon evidence check-windows-prelaunch .\before.evtx `
  --trace-sha256 $BeforeDigest --computer $GuestComputer `
  --study-plan .\study.json $PlanDigest --experiment-id $TrialId `
  --windows-application $Application $ApplicationDigest
if ($LASTEXITCODE -ne 0) { throw "Prelaunch archive check failed" }
$check = $receipt | ConvertFrom-Json
$check.prelaunch
```

The command requires a matching final profile, no earlier start with the application digest, a SHA-256 for every other recorded start and room for another record. Review `collector_errors` even on success. Earlier errors remain visible after a later service start and matching configuration. The command never starts a guest or permits execution.

For an optional check under an earlier profile plan, use [process lookup](#find-process-starts-for-a-reviewed-application) with `--report-final-profile`, the planned configuration digest and the same collector and registry options you will use after the trial. Require `profile_at_end.status` to be `matching`, an empty `candidates` list and zero `starts_without_sha256`.

In the original post-trial EVTX context, copy the `prelaunch` object from the receipt. For a manual lookup, construct this object from exactly its `source_records` and `rendered_xml_sha256`. Use the count of returned records, which can differ from the last channel record number. Use the digest of the rendered XML here. Keep the binary post-trial archive digest in `trace_sha256`. Pin the updated context.

With `sysmon-v2` or `sysmon-v3`, selection reproduces the earlier rendering through that many complete records and checks the recorded profile at that boundary. The only start with the reviewed digest must follow it. A start without SHA-256 anywhere in the query or a collector change or error after the boundary fails the check, even after process exit. An unrelated start with a different digest is allowed. Use the same check for every archive in a study.

Compare `selection.collector_window.prelaunch` with your independent receipt. The sealed process projection omits these source fields. Recheck the original archives during review. A log rollover or rendering change can prevent reproduction. Preserve both sources if that happens. A matching prefix cannot establish the time of capture, an independent restore or complete delivery.

#### Save the prelaunch archive in the guest

Use `windows export-guest-prelaunch` only in the authorized, isolated Windows guest. Run collection separately from the standard account used for the fixture. Prepare an empty private directory on a fixed local drive with an absolute path, no links and at most 15 components below the drive root. Reserve a separate directory for each export.

The directory must belong to SYSTEM or Administrators and have a protected access list with exactly two explicit full-control grants, one to SYSTEM and one to Administrators. Both grants must apply to the directory, subdirectories and files. The file must have the same trusted owner choices and exactly those two full-control grants, explicit or inherited. The command never changes permissions.

Use the version 4 plan and the original digests from the [prepared trial](INSTALL.md#inspect-a-prepared-trial-while-paused). Supply the staged collector and the actual installed image separately. For a service named `Sysmon64`, use that name in place of `Sysmon`. Use `--include-registry-values` only if that query is intended for the whole study.

```powershell
$check = chameleon windows export-guest-prelaunch --operator-authorized `
  --study-plan .\study.json $PlanDigest --experiment-id $TrialId `
  --copy-sha256 $CopyDigest --trial-sha256 $TrialDigest `
  --trial-files $Application .\control.json .\changed.json `
  --collector $CollectorCopy --collector-config .\sysmon.xml `
  --running-collector Sysmon $InstalledImage --computer $GuestComputer `
  --archive-directory $BeforeDirectory
if ($LASTEXITCODE -ne 0) { throw "Preserve the directory and investigate the prelaunch export" }
$BeforeDigest = ($check | ConvertFrom-Json).source_trace_sha256
```

The command samples the local Sysmon channel, limits [EvtExportLog](https://learn.microsoft.com/en-us/windows/win32/api/winevt/nf-winevt-evtexportlog) to the selected event types through the last observed record ID and creates `before.evtx`. It requires the saved rendering to match both the initial and final channel samples. On success, retain the original file and the same version 2 receipt used by [offline preflight review](#reproduce-the-guest-checks-before-a-trial). Independently verify the file digest and protect the receipt outside the guest.

The 64 MiB binary limit is checked after Windows writes the file. Provide a separate storage limit and external deadline for native calls. An error can leave an incomplete archive. Preserve it as unverified evidence and use a new directory for any authorized retry. The command never clears the channel or overwrites an earlier archive.

#### Compare the guest channel with the prelaunch export

Use `windows compare-guest-prelaunch` only inside an independently isolated, authorized Windows guest. It reads the local Sysmon operational channel. Keep using `evidence check-windows-prelaunch` for offline review. Neither command starts an application or changes the collector.

Use the version 4 plan, the original control and changed launch records and the reviewed files from the [prepared trial](INSTALL.md#inspect-a-prepared-trial-while-paused). Obtain `copy_sha256` and `trial_sha256` from the independently retained host preparation. Supply a staged copy of the collector executable. Give the computer name exactly as recorded in the pinned EVTX. Run the following in PowerShell with the same registry selection used for post-trial review.

```powershell
$check = chameleon windows compare-guest-prelaunch --operator-authorized `
  --study-plan .\study.json $PlanDigest --experiment-id $TrialId `
  --copy-sha256 $CopyDigest --trial-sha256 $TrialDigest `
  --trial-files $Application .\control.json .\changed.json `
  --collector $CollectorCopy --collector-config .\sysmon.xml `
  --prelaunch-archive .\before.evtx $BeforeDigest --computer $GuestComputer
if ($LASTEXITCODE -ne 0) { throw "Guest prelaunch comparison failed" }
$check | ConvertFrom-Json | Select-Object channel_matches_archive, prelaunch, collector_errors
```

The comparison reconstructs the preparation digest from the staged files and supplied copy digest. It checks the [local DNS computer name](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-getcomputernameexw) and saved query before reading the channel. It requires byte-identical rendered records, including collector events. Add `--include-registry-values` to include event 13 in both queries. The [channel reader](../chameleon/windows_event_reader.py) accepts no remote session, alternate channel or custom query. It returns no event bodies through the command.

Allow at most 4,096 records, 32 KiB per rendered event and 4 MiB per rendering. The prelaunch boundary must leave room for another record. The comparison checks a 90-second deadline between operations and each query has its own 30-second budget. Use an independent external deadline for blocked native calls. Stop on a mismatch and preserve the original export. Review earlier collector errors even if the comparison succeeds. A match describes one sample and grants no permission to launch.

For a running collector observation, add `--running-collector Sysmon $InstalledImage` to the same command. Use `Sysmon64` instead for a service with that exact name. Set `$InstalledImage` to the independently reviewed absolute local executable path with the exact spelling reported by Windows. Keep the single-link staged review copy in `--collector`. This additional check needs local service status, limited process query and synchronization rights, channel configuration access and read access to the installed file. It never starts a service or enables a channel.

Require a version 2 result with `channel_enabled_at_both_checks` true and a `running_collector` observation. The reader checks the [service status](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-queryservicestatusex), holds the process and installed file across the query and verifies the file against the plan's collector digest. It compares the recorded service start with the running process lifetime using guest UTC at millisecond precision. The private instance digest binds the service name, image digest, process ID and creation time. A version 1 result covers the channel comparison alone.

Preserve both the archive and the result if any check fails. Verify driver operation and actual delivery independently. Repeat the observation after any restart, clock discontinuity, profile change or gap. An earlier success cannot authorize another trial.

#### Reproduce the guest checks before a trial

Before the trial, retain the exact version 2 prelaunch output and its SHA-256 independently of the guest. In PowerShell, use the original single line in `$check` from the command with `--running-collector`. Save it as UTF-8 without a byte order mark and with one final line feed. Use a new private file. Do not reserialize the JSON or derive the original digest from the post-trial channel.

```powershell
if (($check | ConvertFrom-Json).schema_version -ne 2) { throw "Running collector observation required" }
$receipt = [IO.File]::Open($NewReceiptPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
try {
  $bytes = [Text.Encoding]::UTF8.GetBytes($check + "`n")
  $receipt.Write($bytes, 0, $bytes.Length)
} finally { $receipt.Dispose() }
$ReceiptDigest = (Get-FileHash -LiteralPath $NewReceiptPath -Algorithm SHA256).Hash.ToLowerInvariant()
```

Save the `windows check-guest-account` output the same way. Require both `--check-fixture-access` and `--check-registry-access` for that command. A version 3 account receipt can cover the registry alone, so check both flags. Keep the two receipt files, their digests and the original binary EVTX outside the guest.

On an isolated Windows review machine, use the independently retained version 4 plan, host preparation digests and reviewed files. The following command reads the saved EVTX without querying a live channel or service. Repeat the original `--include-registry-values` choice.

```powershell
$review = chameleon windows verify-guest-preflight `
  --study-plan .\study.json $PlanDigest --experiment-id $TrialId `
  --copy-sha256 $CopyDigest --trial-sha256 $TrialDigest `
  --trial-files $Application .\control.json .\changed.json `
  --collector $CollectorCopy --collector-config .\sysmon.xml `
  --prelaunch-archive .\before.evtx $BeforeDigest --computer $GuestComputer `
  --account-receipt .\account.json $AccountDigest `
  --prelaunch-receipt $NewReceiptPath $ReceiptDigest
if ($LASTEXITCODE -ne 0) { throw "Guest checks could not be reproduced" }
$review | ConvertFrom-Json | Select-Object condition, prelaunch, collector_errors
```

The review reconstructs the preparation digest, compares both receipts byte for byte and checks the reported collector image against the plan. Retain the original review line with its final line feed and record its SHA-256 independently. Investigate any earlier collector errors. A match still leaves actual privileges, collector health, isolation and restoration to independent checks. It never authorizes execution.

#### Dispatch the reviewed fixture inside the Windows guest

The guest-only Python API [`windows_guest_dispatch.dispatch_observation`](../chameleon/windows_guest_dispatch.py) can run the [reviewed observation fixture](../fixtures/README.md#windows-observation-control) once per approved assignment. **Live qualification is pending.** There is no host launch command or site approval service. The deployment must independently verify isolation, the fresh restore and collector readiness. Run the dispatcher under the planned standard account, separate from the collector.

Supply the version 4 `ExportBinding` with the original prelaunch receipt path and digest, the registry query choice and the prepared trial and copy pins. Use the exact installed fixture path. Supply `reviewed_application_sha256` from the independent build review and `preflight_sha256` from the [offline review](#reproduce-the-guest-checks-before-a-trial) including its final line feed. The dispatcher reconstructs that digest using the expected account receipt with both access checks. It requires `operator_authorized=True`.

The site supplies a synchronous `claim(request)` callback. Compare the experiment ID, condition and digests of the plan, trial, copy, application, invocation, prelaunch receipt and preflight review against independently retained values. Atomically consume the matching single-use approval in durable site storage before returning exactly `True`. Never retry a consumed or uncertain claim, even if process creation fails. Keep the approval path separate from the output-only export channel.

The dispatcher checks the computer name, SMBIOS UUID and [boot assignment](#supply-a-windows-trial-assignment-after-restore), rechecks the assignment around approval and creates the selected process suspended. It finishes the fixture and registry access checks before allowing the child to run. Setup has a cooperative 60-second limit and the process wait is five seconds. Enforce a hard deadline outside the guest covering setup, callback, execution and cleanup.

Keep the result and site decision private. Success reports the PID, creation time as decimal Windows FILETIME ticks, condition, assignment pins and zero exit code. Both `live_verified` and `execution_allowed` remain false. A process created suspended can generate a start event even when it never runs. Preserve partial evidence on any failure. Verify the process observation, archive and cleanup independently. See the [guest trust boundaries](THREAT_MODEL.md#assets-and-trust-boundaries).

#### Record a single-use dispatch approval

Use [hold_dispatch_approval](../chameleon/windows_dispatch_approval.py) on the trusted Linux site after independent preflight review. Keep the approval outside the guest, restore tree and evidence receiver. Reserve one stable, empty private directory (mode `0700`) for the entire lifetime of the trial. Supply the site's own binding with its pinned prelaunch receipt, the reviewed executable and preflight digests, and the writer handoff digest from the independent observation.

```python
from chameleon.windows_dispatch_approval import hold_dispatch_approval

with hold_dispatch_approval(
    directory=approval_directory, binding=site_binding,
    preflight_sha256=review_pin, reviewed_application_sha256=application_pin,
    handoff_sha256=observed_handoff_pin, budget=trial_budget,
    operator_authorized=operator_authorized, retain=retain_consumption,
) as claim:
    approved = claim(authenticated_request)
```

Authenticate the request and its source separately, bind it to this handoff and check live containment before calling `claim` on the original thread. The site writes `approval.json` on entry. The first attempt consumes the callback even on a mismatch. An exact match writes and syncs `consumed.json` before calling `retain(digest, budget)`. Retain that SHA-256 independently of the directory and return exactly `True` only after durable storage. Both records and the prepared inputs must still match before acknowledgment.

A failed or ambiguous result blocks dispatch. Preserve the directory even if only the approval exists. Never replace, empty or roll it back to retry the same assignment. Neither record proves that the guest received approval or started an application. This API provides local decision storage only. Deployment still requires a separately authorized path for the request and response.

#### Save the trial archive in the guest

After a separately authorized trial, use a **different empty directory** with the [prelaunch export permissions](#save-the-prelaunch-archive-in-the-guest). Use the original binary archive and independently retained version 2 receipt digest. Keep the service name, installed image and registry query choice unchanged.

```powershell
$export = chameleon windows export-guest-trial --operator-authorized `
  --study-plan .\study.json $PlanDigest --experiment-id $TrialId `
  --copy-sha256 $CopyDigest --trial-sha256 $TrialDigest `
  --trial-files $Application .\control.json .\changed.json `
  --collector $CollectorCopy --collector-config .\sysmon.xml `
  --running-collector Sysmon $InstalledImage --computer $GuestComputer `
  --prelaunch-archive (Join-Path $BeforeDirectory before.evtx) $BeforeDigest `
  --prelaunch-receipt-sha256 $ReceiptDigest --archive-directory $AfterDirectory
if ($LASTEXITCODE -ne 0) { throw "Preserve both archive directories and investigate" }
$summary = $export | ConvertFrom-Json
$AfterDigest = $summary.source_trace_sha256
$summary | Select-Object source_records, exit_recorded, collector_window, coverage_status
```

For a trial with a [guest dispatch receipt](#dispatch-the-reviewed-fixture-inside-the-windows-guest), append `--dispatch-receipt .\dispatch.json $DispatchDigest` to the command before running it. Retain the exact canonical JSON line including the final LF and obtain its SHA-256 independently. A missing file or digest mismatch stops collection before the trial archive is written. A matching digest still requires the planned assignment, preflight review, PID and Sysmon start time to agree. Preserve any archive left by a failed check.

The version 2 output includes the private dispatch record and its digest. Omitting the option produces version 1 without a dispatch claim. Never drop a failed receipt to retry an export.

This creates `trial.evtx` with the same storage and time limits as the prelaunch export. Before sampling the live channel, the command verifies the original receipt against the running collector. It checks the saved query against both live samples, reproduces the prelaunch prefix and requires one matching application start with the planned invocation. An ambiguous start, inconsistent lifetime or later collector change prevents a successful receipt. A missing exit yields `exit_recorded: false` and an open observation window. A recorded exit does not establish its status.

Retain both archives and the original receipt lines privately. Check `source_trace_sha256` against the binary file and `rendered_xml_sha256` against the [saved selection](#reproduce-a-windows-selection). Use the latter digest for `--trial-evtx`. Review the process identity, registry views and any registry value names before constructing the archive context. The export leaves those choices to the operator and creates no experiment bundle.

#### Transfer a Windows archive over an output-only channel

For a guest collector integration, pass `export_sink=writer` to [compare_guest_prelaunch](../chameleon/windows_guest_prelaunch.py) when creating a new prelaunch or trial export. The callable accepts bytes and returns the number written. Provision one private binary stream per export or use the [two-phase session](#retain-both-exports-on-one-open-pipe). Use a supervisor deadline that also covers blocking I/O. The CLI keeps its usual single JSON line and never writes the archive to the terminal.

Each [frame](../chameleon/windows_export_channel.py) starts with ASCII `CHMEVT1` followed by LF and a four-byte unsigned big-endian archive length. The original EVTX (up to 64 MiB) follows, then the canonical receipt with one final LF (up to 64 KiB). The last 32 bytes are the binary SHA-256 digest of everything before them. The sender withholds this trailer until its final file and service checks pass. Close a single-export stream after one frame. On failure stop sending, close the writer and keep the original files and any partial output.

On the controller, use independently prepared inputs. Set `prelaunch=None` for the first frame. For the trial, supply the retained prelaunch receipt path and its independently recorded SHA-256. Use the same registry query policy on both sides.

```python
from chameleon.windows_export_frame import ExportBinding, inspect_frame

binding = ExportBinding(
    trial=prepared_trial, copy_sha256=verified_copy_digest,
    prelaunch=prelaunch, include_registry_values=False,
)
size, archive_digest, receipt_line = inspect_frame(
    held_recording, binding=binding, check=budget.check,
)
```

Use a stable, exclusively held binary recording at offset zero. The reader checks the transfer and its trial association without opening Event Log or taking filenames from the guest. Independently verify the sender result, file pins, event selection and containment. A guest can fabricate a consistent frame. A timeout during the last write can leave a complete frame with an unknown sender outcome. This interface alone neither attaches a guest device nor qualifies a live deployment.

#### Export over a dedicated Windows guest serial port

The experimental [COM1 sender](../chameleon/windows_serial_export.py) is for an isolated guest collector only. A live serial deployment remains unqualified. The existing paused inspection profile has no serial device. Never use a physical port, a host port or a general-purpose console. Before enabling this integration, independently verify a dedicated virtual UART with a single output-only destination, continuous host draining, exclusive collector access and a host watchdog. The sender cannot distinguish a physical UART from a virtual one.

Keep one sender on one thread through the [two-phase transfer](#retain-both-exports-on-one-open-pipe). Supply a prepared trial, its copy digest and the enrolled collector service name and executable path. Each export requires its own fresh, protected guest directory. The example assumes independent host control over whether a trial may proceed.

```python
from chameleon.windows_serial_export import open_com1_export

with open_com1_export(
    trial=prepared_trial, copy_sha256=verified_copy_digest, computer=guest_name,
    running_collector=(service_name, collector_path), include_registry_values=False,
    operator_authorized=operator_authorized,
) as sender:
    before = sender.prelaunch(before_directory)
    # Continue only after independent host retention, authorization and trial observation.
    after = sender.after_trial(trial_directory)
```

To match a separately retained [guest dispatch](#dispatch-the-reviewed-fixture-inside-the-windows-guest) to its Sysmon window, use `sender.after_trial(trial_directory, dispatch_receipt=(dispatch_path, dispatch_digest))`. The sender verifies the file against the independent digest before collecting the trial. If the trusted caller holds the original canonical JSON bytes with one final LF in memory, use `dispatch=dispatch_line` instead. Supplying both fails. Either input produces a version 2 trial export with the dispatch receipt and its SHA-256. Omitting both produces version 1. A failed attempt consumes the second export.

The collector verifies the assignment, successful guest result and preflight digest. It requires the selected process ID and UTC creation time to match the Sysmon process start. The comparison truncates Windows FILETIME to milliseconds, with no tolerance for clock differences. A mismatch blocks transmission of the second frame. Preserve any local archive for inspection. The receiver can check the receipt and transfer without rendering the archive. Reproducing the process match requires [reviewing the retained study](#review-repeated-windows-observation-trials) on Windows.

The sender never launches an application. It holds one exclusive write-only handle from the first frame through context exit. The second export rechecks the first archive and collector receipt. Neither return value establishes successful closure. Treat any error, including a failed close after a complete frame, as an uncertain transfer. Preserve the original archives and partial recordings. Closing the guest handle cannot establish host EOF.

The [Windows adapter](../chameleon/windows_guest_serial.py) requires COM1 mapped to `\Device\Serial0`. It checks binary 115200 baud, eight data bits, one stop bit, no parity and no flow control. Each synchronous write requests at most 4096 bytes with a one-second driver timeout. Each phase has 90 seconds including collection. The admission check reserves ten bits per byte, the header, a full 64 KiB receipt, the trailer and one timeout. Even with no collection overhead, an archive of 959,700 bytes or more cannot fit. Measure sustained throughput and enforce a lower limit on the actual deployment. A stalled driver still requires the external watchdog.

#### Retain a guest export on Linux

An authorized Linux launcher can use [receive_guest_export](../chameleon/windows_export_receiver.py) for one stream from an isolated collector. The launcher supplies the exclusive read end of a nonblocking anonymous pipe with close-on-exec set, above standard descriptors. The receiver borrows it. The launcher owns closure, must exclude other readers and writers and must independently confirm the sender identity. Never allow a return path. The paused inspection profile has no guest export device.

```python
from time import monotonic
from chameleon.controller import Budget
from chameleon.windows_export_receiver import receive_guest_export

received = receive_guest_export(
    reader=read_fd, destination=empty_private_directory, binding=binding,
    budget=Budget(prepared_trial.experiment_id, monotonic() + 120),
    operator_authorized=operator_authorized,
)
```

Use the [export binding](#transfer-a-windows-archive-over-an-output-only-channel) for the expected phase. Allocate a separate empty, operator-owned mode-0700 directory for each phase, outside the restore, registry and inspection journals. Reserve space for the recording and extracted copies (about 129 MiB plus filesystem overhead) and enforce an independent storage deadline. The receiver polls for cancellation and EOF. A sender that keeps the pipe open cannot complete a transfer.

The receiver writes `frame.bin` before decoding the receipt. After EOF it reads the recording back, checks the binding, and extracts `before.evtx` and `before.json` or `trial.evtx` and `trial.json` under fixed names. It synchronizes and rereads the files and publishes `transfer.json` last. Keep the returned artifact lengths and digests separately. For the trial, pin the previous `before.json` using its digest in the first result. The original guest receipt includes its final LF. Keep the raw recording private.

Preserve the directory on every error. A failed or interrupted transfer can leave a bounded prefix and partially extracted files. If the final publication is uncertain, the receiver raises `RecoveryRequired`. Quarantine the directory and reconcile the retained bytes with the independently recorded sender and controller outcomes. File presence alone cannot confirm publication. Never reuse a nonempty destination.

#### Check a provider writer before receiving Windows evidence

On unprivileged x86-64 Linux, [handoff_export_writer](../chameleon/windows_export_writer.py) checks the output pipe shared with a direct child of the calling thread. Run it while the provider is quiet, before starting receiver threads. Keep both descriptor tables stable. The launcher must independently verify the provider image, start ticks, paused state, device assignment and isolation. The existing paused inspection profile has no export device.

Use an anonymous pipe created with `os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)`. Set `O_APPEND` on the write end while preserving `O_NONBLOCK`. Wrap that end in an owning, unbuffered binary file with `os.fdopen(write_fd, "wb", buffering=0)`. Supply only that end to the provider. The supported descriptor layout requires two non-inheritable write-only duplicates in the provider, above standard I/O. The original slot number can change.

```python
from chameleon.windows_export_writer import handoff_export_writer

handoff = handoff_export_writer(
    reader=read_fd, writer=writer, provider_pid=provider.pid,
    provider_start_ticks=approved_start_ticks, budget=trial_budget,
    operator_authorized=operator_authorized,
)
```

The check compares the open file descriptions before closing the launcher's writer. It repeats the pipe, task and slot checks after closure. It never reads stream bytes, launches a process or signals the child. On any error stop the trial, close the launcher writer if still open and preserve the reader for bounded evidence recovery. The caller owns the reader throughout.

Keep the returned object private. Retain `handoff.handoff_sha256` outside the controller. The digest covers the experiment, Linux boot, controller and provider process generations, pipe identity, mount and descriptor numbers. The observation cannot establish continuous custody, identify the guest application or authorize execution.

#### Independently check the export pipe

Use [observe_export_handoff](../chameleon/windows_export_observer.py) from a separate Linux observer in a dedicated trial deployment. Its [supervisor roles](../chameleon/windows_supervisor_roles.py) must already have completed controller-only preflight. Enroll the experiment ID as the run ID and use the trial's provider digest. Keep this enrollment separate from the paused inspection protocol, which requires a distinct run ID and admits no export device.

```python
from chameleon.windows_export_observer import observe_export_handoff

record = observe_export_handoff(
    roles, reader=controller_reader_slot, qemu_pid=qemu_pid, swtpm_pid=swtpm_pid,
    handoff_sha256=trusted_launcher_digest, binding=observer_binding,
    budget=trial_budget, operator_authorized=operator_authorized,
)
```

Supply the controller's reader number as metadata. Never send the observer an open copy. Use independent copies of the prepared trial inputs, with `prelaunch=None`. The observer takes both live role and resource observations around two descriptor scans. It requires exactly one reader in the controller, the two provider writers and no endpoint in either the TPM process or the observer. It reconstructs the digest independently. A disagreement during the scans leaves only retirement available.

Preserve the private record outside the controller. Check its origin, claim, trial pins, role observations and resource limits independently. Return the observer's handoff digest to the original launch thread over the protected host control channel. Keep the provider paused until that thread has repeated the descriptor and quietness checks.

```python
from chameleon.windows_export_writer import recheck_export_writer

recheck_export_writer(
    handoff, observed_sha256=confirmed_observer_digest,
    budget=trial_budget, operator_authorized=operator_authorized,
)
```

Perform this check before starting the receiver thread. Supply only the digest from the verified observer record. An error blocks the trial. Preserve the reader and any early bytes. The function never releases the provider. Independently verify provider arguments, hardware and isolation before any release. The site owns the final `retired` role check and cleanup even on error. The descriptor tests use inert Linux processes. Live Windows transport remains unqualified.

#### Reserve a Windows export trial

Use [claim_trial_files](../chameleon/windows_trial_reservation.py) on the unprivileged Linux controller for a [fresh trial copy](#prepare-a-windows-trial-copy) with a version 4 study plan. Use the initial export binding, the provider digest from the held executables and a budget whose run ID is the experiment ID. A disk-only rehearsal uses a separate run ID and consumes a different copy.

```python
from chameleon.windows_trial_reservation import claim_trial_files

with claim_trial_files(
    trials=trial_root, deployment=deployment_path, registry=machine_registry,
    binding=initial_binding, provider_sha256=provider.provider_sha256,
    code_fd=firmware_fd, monitor_fd=monitor_fd, tpm_fd=tpm_fd,
    budget=trial_budget, resources=resources, operator_authorized=operator_authorized,
) as held:
    held.recheck()
    reservation_digest = held.claim_sha256
    state_slot, machine_slot = held.state_fd, held.reservation_fd
    # Keep this context open throughout independent observation and provider retirement.
```

The controller recomputes the prepared copy identity while holding the restore locks, before writing the one-use marker. It verifies the staged inputs again before returning the handles. If any marker was written, preserve the state and registry for reconciliation even if the context failed to open. Closing the context releases the local locks. The durable machine reservation stays active until explicit retirement.

Give the observer the digest and slot **numbers** over the private control channel. Never transfer the registry descriptor. The [reservation observer](../chameleon/windows_trial_leases.py) matches the controller generation, both directory locks, the state directory identity and both marker files. It checks each retained duplicate with `KCMP_FILE` and requires stable descriptor numbers and mounts. It reads process metadata and marker files without taking locks or opening the disk. Missing lock metadata, replacement markers or a retirement record invalidate the observation. These point-in-time checks cannot prove uninterrupted custody or grant guest execution.

#### Prepare an assigned trial transport

On unprivileged x86-64 Linux with kernel 6.10 or later, [open_trial_transport](../chameleon/windows_trial_transport.py) combines the [reservation](#reserve-a-windows-export-trial), [sealed assignment](#supply-a-windows-trial-assignment-after-restore) and [writer handoff](../chameleon/windows_export_writer.py). Use it once in place of a separate `claim_trial_files` call. It consumes the same fresh restore and takes the same keyword arguments plus `control_fd`, the TPM emulator's endpoint of the private TPM control pair.

Keep the context on the controller's main thread through provider retirement. With `open_trial_transport(**options, control_fd=control.fileno()) as transport`, use `transport.restored` for the locked claim and `transport.layout` for the assigned trial profile and descriptor numbers. Call `transport.recheck()` before transferring any endpoints. Only QEMU receives the export writer and the read-only assignment. Keep the reader, the reservation and the assignment anchor private to the controller.

Before handing off any endpoint, call `qemu, tpm = transport.prepare_guards(provider)` with both executable pins held by [open_windows_provider](../chameleon/windows_provider.py). This checks the provider against the study, rechecks the sealed assignment, storage and quiet channels, and returns the exact argument and descriptor lists for each guard. The TPM role uses only its control socket and state directory. All launch slots must be distinct and close-on-exec in the controller.

Keep both returned specifications within the trusted controller. Recheck before transfer and retain the two guard argument digests independently. Preparing the roles never starts a provider or authorizes dispatch. The disk-only inspection gate rejects an assigned trial.

After a separately supervised paused start, call `transport.handoff(provider_pid=pid, provider_start_ticks=ticks)` with the pinned QEMU generation. This consumes the local writer in one attempt. Check the returned handoff with the independent observer and hardware inventory before starting a receiver. The helper performs no provider launch, resume, application dispatch or automatic retirement.

After the supervised TPM child takes its control socket, close the controller's copy. Before releasing QEMU, call `transport.recheck_before_qemu(resources=resources, swtpm=tpm_process)` with the [controller's original reservation and socket observations](#reconcile-the-controllers-trial-channels) and the pinned child process. Verify the TPM executable and command line before this call. Linux may still be opening and closing temporary descriptors during startup. The controller waits for two sleeping observations of the same direct child, at least 25 milliseconds apart, while checking its process identity, control socket and state directory. The wait respects cancellation and ends at the earlier of four seconds or the trial deadline. A sleeping process alone cannot establish readiness or confinement.

The full inventory runs twice, with a recheck of the reserved files and quiet export pipe in between. A missing descriptor during either scan aborts the handoff. The controller must retain three original sockets and the child must own the fourth. It checks the shared state directory description and the standard streams. It rejects duplicate state directories, disk and firmware files, the assignment and the export pipe in the TPM child. Repeat the check while the QEMU guard is waiting. Independently verify the TPM image, confinement and process identity throughout startup.

A failed prelaunch check or handoff closes the local writer. Abort the trial and keep `transport.reader` available for bounded recovery inside the context. Never close or replace this borrowed descriptor. If bytes remain or EOF is unconfirmed at context exit, catch `TrialOutputPending` and take ownership of its nonblocking `stream`. Preserve pending data in private storage within the evidence budget and explicitly close the stream. An empty nonblocking read with a live writer can return `None`. Only `b""` indicates EOF. Leave the machine reserved for reconciliation on any failure.

#### Bind a trial to both provider commands

For a trial with an export port, use [observe_trial_handoff](../chameleon/windows_export_observer.py) in place of the pipe-only observation. Use a fresh enrollment. Before controller preflight, independently verify the active restore reservation and prepare the following private claim using the initial export binding.

```python
from hashlib import sha256
from chameleon.windows_export_observer import observe_trial_handoff, open_trial_resources, trial_claim_record

claim = trial_claim_record(
    observer_binding, claim_sha256=reservation_digest,
    inspection_policy_sha256=approved_policy_digest,
)
claim_record_sha256 = sha256(claim).hexdigest()
```

Retain the exact claim bytes. Enroll the digest as `SupervisorEnrollment.claim_record_sha256` and use the experiment ID as the run ID. The claim binds the reservation and host policy to the VM, baseline, provider, deployment, prepared copy, study assignment and registry collection choice. The disk-only inspection journal uses a different claim format.

Enter `open_trial_resources` before either provider exists. Supply the four socket inode numbers from the controller's original verified pairs in order of controller, QEMU monitor, QEMU TPM link and software TPM control. The observer checks that inventory around controller-only preflight and matches each role to the subsequent commands. Keep the context open while the site coordinates the paused handoff. Obtain both argument digests from independently retained launch intents for these process generations. Never derive the trusted digests from the live command lines being checked.

```python
with open_trial_resources(
    roles, trials=trial_root, registry=machine_registry, state_fd=state_slot,
    reservation_fd=machine_slot, expected_inodes=channel_inodes, binding=observer_binding,
    budget=trial_budget, operator_authorized=operator_authorized,
) as resources:
    # Wait for the site to confirm paused negotiation and close sampling duplicates.
    record = observe_trial_handoff(
        roles, resources=resources, reader=controller_reader_slot,
        qemu_pid=qemu_pid, swtpm_pid=swtpm_pid,
        handoff_sha256=trusted_launcher_digest, binding=observer_binding,
        deployment=deployment_path, qemu_arguments_sha256=qemu_intent,
        swtpm_arguments_sha256=swtpm_intent, budget=trial_budget,
        operator_authorized=operator_authorized,
    )
```

For a trial without a firmware assignment, require a version 2 `windows-supervised-trial-handoff` record with the controller preflight, enrolled claim digest, both intent digests, matching handoff digest and `resources_sha256`. Version 1 covers the commands and pipe only. A failed authorized attempt leaves only retirement available. Always verify retirement separately.

The observer reconstructs the complete commands and checks both argument digests before and after the pipe scans. It [compares inherited resources](../chameleon/windows_trial_resources.py) on both sides of those scans and once more after the final live process check. All three observations must agree on the leases, firmware, variable store, disk, TPM state directory and socket slots. Verify the intent origin, actual reciprocal socket peers and [paused hardware](#inspect-the-paused-windows-trial-port) separately. This diagnostic cannot authorize execution.

For a [boot assignment](#supply-a-windows-trial-assignment-after-restore), the controller must keep `hold_boot_assignment(binding)` open. Call `source.recheck(binding)` on the yielded source before handoff. Pass `assignment=source` to `TrialProfile` and the controller's `TrialResources`. Only the borrowed slot can go to QEMU. Keep its private duplicate in the controller. Send the enrolled descriptor number, SHA-256 and file identity to the outside observer through the private control channel. Never send the open file.

The observer must independently reconstruct the matching `AssignmentSource` and supply it as `assignment` to both `trial_claim_record` and `open_trial_resources`. This produces a version 2 claim and requires a version 3 handoff. The observer matches the descriptor metadata and the shared open file description across processes. The controller rechecks the actual data, file seals and registry query choice around channel inspection. Reject a source with a different identity even if its bytes match. The unassigned profile continues to reject extra firmware arguments.

#### Reconcile the controller's trial channels

Use [inspect_trial_channels](../chameleon/windows_trial_channels.py) on the Linux thread that owns both direct children. Before handoff, keep a separate controller-side `TrialReservation` under the same enrollment and capture `TrialResources` with the four original sockets still open. Use `OriginalChannels.observe` to verify both initial pairs in the pinned namespace with the two enrolled provider profiles. Pass the original controller, monitor, link and TPM control inode numbers to both observers in that order.

After negotiation, close temporary samples. Obtain the exact canonical bytes of the outside [version 2 or 3 observation](#bind-a-trial-to-both-provider-commands) and its SHA-256 from independent site custody. Pass the command digests from both launch guards and the controller's original trial binding. Keep the provider paused and the output pipe quiet. For a channel check alone, use the following inputs with `inspect_trial_channels(**checks)`. For a full paused inspection, pass them to the [combined check](#inspect-the-paused-windows-trial-port) below.

```python
from chameleon.windows_supervisor_arguments import trial_provider_layout
from chameleon.windows_trial_channels import inspect_and_quit_trial, inspect_trial_channels

layout = trial_provider_layout(plan, pins, qemu_cmdline, swtpm_cmdline)
checks = dict(
    controller=verified_channel, resources=controller_resources, layout=layout,
    qemu=qemu_process, swtpm=tpm_process, original=original_channels, policy=policy,
    handoff=handoff, observation=observer_bytes, observed_sha256=site_digest,
    binding=controller_binding, qemu_arguments_sha256=qemu_intent,
    swtpm_arguments_sha256=swtpm_intent, budget=trial_budget,
    operator_authorized=operator_authorized,
)
```

The controller reconstructs the arguments from its local machine settings and launch slots and compares them with the two distinct guard digests. The [receipt verifier](../chameleon/windows_trial_receipt.py) checks the complete record before sampling the channels. It matches the enrollment, trial, launch intents, controller and provider generations. It verifies the preflight and both paused process samples, including workload membership, memory limits and counter continuity. The controller requires the same provider thread rosters in its own measurement.

The controller rechecks the quiet writer, original monitor and TPM control pairs, negotiated data pair and inherited storage. It requires enforcing provider profiles. If a check fails, stop the trial, preserve evidence and use the site's retirement procedure. These checks neither start a guest nor prove retirement.

On a compatible unprivileged x86-64 Linux test account, run the following diagnostic from the checkout with `UNIX_DIAG` already available. It uses temporary files and idle children. It exercises reciprocal sockets and storage with synthetic state. It omits provider profile enforcement and guest execution.

```sh
CHAMELEON_TEST_WINDOWS_CHANNELS=1 CHAMELEON_TEST_WINDOWS_PEERS=1 PYTHONPATH=tests \
  python -B -m unittest -v test_windows_trial_resources.TrialPeerTests
```

#### Inspect the paused Windows trial port

The [trial profile](../chameleon/windows_trial_hardware.py) adds one output-only COM1 device to a disconnected restore. Setup and disk-only inspection continue to reject this device. Before inspection, independently verify the deployment, the controller's exclusive QMP peer, both provider identities and the [writer handoff](#independently-check-the-export-pipe). The provider that owns the two writers must also own the monitor peer.

Use [trial_provider_layout](../chameleon/windows_supervisor_arguments.py) with both complete, NUL-terminated process command lines. It checks the executable paths and all arguments against the deployment and enrolled provider pins. The extra launch descriptor must be unique across both commands. The only allowed backend appends to a preopened descriptor with no input path.

Use the [controller inputs](#reconcile-the-controllers-trial-channels) and the enrolled QMP version on an already paused provider. The combined operation takes ownership of the monitor stream when negotiation begins.

```python
inspect_and_quit_trial(**checks, expected_version=enrolled_version)
```

The operation checks channels before and after the hardware inventory. Every vCPU thread ID reported by QMP must belong to the observed QEMU workers. The monitor checks the quiet pipe, COM1 port, interrupt, character backend and descriptor set. The reported source must match one of the two observed writer slots, which can differ from the launch number. Only a matching second host sample and a final `prelaunch` response permit the quit request. Preserve the reader and any bytes on failure.

Success means the paused provider acknowledged quit. Verify provider exit, pipe EOF and retirement separately. Scripted QMP replies and an inert Linux writer exercise the contract. Live provider behavior and guest throughput remain unqualified.

#### Retain both exports on one open pipe

When one provider owns the writer for the lifetime of the guest, use [receive_guest_session](../chameleon/windows_export_session.py) on a dedicated receiver thread. Use the same Linux descriptor controls as for a [single export](#retain-a-guest-export-on-linux), a fresh directory with space for both recordings and extractions (about 258 MiB plus overhead), and an initial binding with `prelaunch=None`. Keep the writer open between the two exports. No other console traffic is allowed.

```python
from threading import Event
from chameleon.windows_export_session import receive_guest_session

prelaunch_retained = Event()
result = receive_guest_session(
    reader=read_fd, destination=empty_private_directory, binding=binding,
    budget=trial_budget, operator_authorized=operator_authorized,
    retain=retain_digest, prelaunch_retained=prelaunch_retained,
)
```

Supply a fresh event shared with the host observer. The budget's run ID must equal the planned experiment ID. Implement `retain_digest(phase, receipt_sha256, budget)` to store the digest outside the receiver directory and return exactly `True` on success. Keep this operation bounded and synchronous. Waiting for guest activity inside the callback can block the only reader. An external watchdog must enforce the hard deadline.

For a checked handoff, replace `reader=read_fd` with `reader=handoff`. Start the receiver in the original controller process. It checks the boot, controller generation, experiment and held pipe before reading. Version 2 of `session.json` includes `handoff_sha256`. Match that digest and the experiment, plan, copy, trial, condition and archive policy to the [independent record](#independently-check-the-export-pipe). A bare descriptor produces a version 1 session without a handoff digest. Both versions leave sender verification open.

1. Send the prelaunch frame. The receiver checks the first archive and receipt against the trial pins, syncs the extracted files and calls the observer with `prelaunch`. It requires a quiet, open writer before and after retention. A successful check sets the event. The event records only that checkpoint and stays set if a later step fails.
2. The deployment must independently check preflight, isolation, sender identity and authorization before [guest dispatch](#dispatch-the-reviewed-fixture-inside-the-windows-guest). No channel message or event can approve execution. Send the trial frame after observation. The receiver checks it against the retained first receipt and calls the observer with `trial`.
3. Close all writer copies at retirement. Only after EOF and another readback can the receiver publish `session.json`. The six artifact entries cover both `before` and `trial` with suffixes `.bin` (original frame), `.evtx` and `.json` (guest line). Preserve them even on failure.

The session rejects missing, out-of-order and trailing bytes. A successful transfer cannot establish sender provenance, event authenticity, application exit or VM cleanup. Measure throughput and enforce limits on the actual device. The byte limit alone does not establish that a device can finish within the guest export deadline.

#### Recheck both retained exports on Linux

After the receiver returns, retain the SHA-256 of its canonical result outside the transfer directory. Preserve the two phase digests supplied to `retain_digest` separately. For a version 2 session, take the handoff digest from the [independent observation](#independently-check-the-export-pipe). Supply `None` only for a version 1 session. Never derive these expected values from the directory under review.

```python
from hashlib import sha256
from chameleon.evidence_manifest import canonical_json
from chameleon.windows_export_session import verify_guest_session

# At successful receipt, save this value in independent storage.
session_pin = sha256(canonical_json(result)).hexdigest()

# Later, use the retained pins and the original binding without a prelaunch path.
verified = verify_guest_session(
    destination=private_directory, binding=binding, budget=review_budget,
    session_sha256=session_pin, prelaunch_receipt_sha256=before_pin,
    trial_receipt_sha256=trial_pin, handoff_sha256=observed_handoff,
)
```

Use a fresh review budget for the same experiment. The verifier takes a nonblocking shared lock on the private directory, checks all seven files and reconstructs the receipt from the original frames. It compares the extracted archives and guest lines without rendering events. A match preserves the original partial coverage and unverified sender status. If a transfer stopped early or any check fails, keep the directory intact for investigation. A partial transfer cannot produce a verified session.

To repeat the review from a Linux terminal, supply the same staged inputs and independent digests. This example checks a version 2 session that included registry values.

```sh
chameleon windows verify-export-session \
  --session "$EXPORT_DIRECTORY" "$SESSION_SHA256" \
  --prelaunch-receipt-sha256 "$BEFORE_SHA256" --trial-receipt-sha256 "$TRIAL_LINE_SHA256" \
  --handoff-sha256 "$HANDOFF_SHA256" --include-registry-values \
  --study-plan "$PLAN" "$PLAN_SHA256" --experiment-id "$EXPERIMENT_ID" \
  --trial-sha256 "$TRIAL_SHA256" --copy-sha256 "$COPY_SHA256" \
  --trial-files "$APPLICATION" "$CONTROL_INVOCATION" "$CHANGED_INVOCATION" \
  --collector "$COLLECTOR" --collector-config "$COLLECTOR_CONFIG"
```

Omit `--handoff-sha256` for version 1. Omit `--include-registry-values` when the original archive policy excluded event 13. The session digest covers canonical `session.json` **without** a trailing newline. Each phase digest covers the original guest line **including** its final LF. The CLI prints the verified session with a final LF for terminal use. Keep that output outside the export directory. The CLI checks a two-minute budget between reads. Use an external watchdog where a blocking filesystem operation could exceed that budget.

When each session has an independently retained preflight review, [review the paired exports with the study](#review-a-study-from-paired-exports) on Windows.

#### Inspect an interrupted Windows export

After independently confirming that the receiver and writer have stopped, preserve the original directory. If it has no `session.json` and you independently retained the prelaunch line digest, run this read-only Linux check with the same prepared trial and registry query. Write any saved output outside the directory.

```sh
chameleon windows diagnose-export-session \
  --session "$EXPORT_DIRECTORY" --prelaunch-receipt-sha256 "$BEFORE_SHA256" \
  --study-plan "$PLAN" "$PLAN_SHA256" --experiment-id "$EXPERIMENT_ID" \
  --trial-sha256 "$TRIAL_SHA256" --copy-sha256 "$COPY_SHA256" \
  --trial-files "$APPLICATION" "$CONTROL_INVOCATION" "$CHANGED_INVOCATION" \
  --collector "$COLLECTOR" --collector-config "$COLLECTOR_CONFIG" --include-registry-values
```

Omit `--include-registry-values` when the original query excluded event 13. The check requires the three prelaunch files and accepts an ordered prefix of `trial.bin`, `trial.evtx` and `trial.json`. The final trial file can be empty. The report lists byte counts and SHA-256 digests. Without a separate trial line digest, all trial bytes remain unverified.

If the observer also retained the trial line digest, supply `--trial-receipt-sha256 "$TRIAL_LINE_SHA256"`. This requires all three trial files and checks their consistency with the original prelaunch, trial and copy. Even then, `trial_verified` covers only the transfer of that phase. It cannot establish a process outcome, sender identity, event coverage, shutdown or successful publication.

If the site recorded a [single-use approval](#record-a-single-use-dispatch-approval), add the following option to check whether the site consumed it before the interruption.

```text
--dispatch-approval "$APPROVAL_DIR" "$CONSUMED_SHA256" "$PREFLIGHT_SHA256" "$HANDOFF_SHA256"
```

Supply the original site directory and independently retained digests. The check reconstructs the request from the trial, copy, reviewed application, preflight and pinned prelaunch. It requires both site records to match that request and handoff. An active writer, missing record or different digest prevents verification.

The version 2 report sets `dispatch_approval_consumed` when the site spent the approval. Only a separately pinned trial with a matching dispatch receipt can set `dispatch_receipt_verified`. Even a complete receipt cannot prove the guest ran the application. A lost reply or partial frame leaves the approval spent. Never retry it.

A successful diagnosis leaves `session_verified` and `reusable` false. Keep the evidence quarantined and exclude it from completed studies. Never create a missing session receipt or infer an absent operation from a missing record. If any session receipt exists, preserve it and use the [complete session check](#recheck-both-retained-exports-on-linux) with independent pins.

An interruption during publication can leave a hidden `.receipt-*.pending` file. Both checks reject this ambiguous inventory. Preserve the entire directory for investigation. Never rename or remove a staging file to make a check pass.

#### Compare a guest capture after a trial

After a separately authorized trial, preserve the original binary EVTX and prepare its [archive context](#bind-a-trial-to-a-prelaunch-archive) with the original `prelaunch` object. Use the same trial, service, computer and registry choices. Supply the binary archive digest in `$AfterDigest`. The following command reads the local channel again and writes no evidence.

```powershell
$capture = chameleon windows compare-guest-capture --operator-authorized `
  --study-plan .\study.json $PlanDigest --experiment-id $TrialId `
  --copy-sha256 $CopyDigest --trial-sha256 $TrialDigest `
  --trial-files $Application .\control.json .\changed.json `
  --collector $CollectorCopy --collector-config .\sysmon.xml `
  --running-collector Sysmon $InstalledImage --computer $GuestComputer `
  --prelaunch-archive .\before.evtx $BeforeDigest --prelaunch-receipt-sha256 $ReceiptDigest `
  --trial-context .\after.json $ContextDigest --trial-archive .\after.evtx $AfterDigest
if ($LASTEXITCODE -ne 0) { throw "Guest capture comparison failed" }
$capture | ConvertFrom-Json | Select-Object condition, selection, exit_recorded, coverage_status
```

The comparison requires the same service instance, the original prefix and a unique application start matching the assigned invocation. The full rendered query must match the post-trial export. A missing exit leaves `exit_recorded` false. Coverage stays partial even with a recorded exit. Preserve both samples and the raw exports on failure. A new event after export can cause a mismatch.

Save the original single line in `$capture` using the same UTF-8 and final line feed convention as the prelaunch receipt, with a separate new file and digest. Retain the digests outside the guest. During [independent review](#reproduce-the-guest-observations) supply the independently recorded rendered XML digest for `--trial-evtx` and check it against `selection.rendered_xml_sha256`.

#### Check an initial Sysmon installation

Sysmon can log the configuration before its first service start. To accept that ordering, add `--accept-initial-collector-pair` alongside `--require-collector-profile` when creating the study plan. Keep the resulting plan and its new lab binding. The plan uses version 3, or version 4 with `--require-prelaunch`. Use `"collector_window": "sysmon-v3"` and the same independent `collector_config_sha256` in every original archive context. Earlier plans cannot opt in during import or review.

This policy accepts the usual start followed by configuration. It also recognizes exactly two initial channel records in the opposite order. Record **1** must be event 16 with the matching configuration hash. Record **2** must be event 4 with state `Started`. Chameleon requires the second `EventData.UtcTime` to fall between zero and one second after the first, inclusive. This conservative bound is a Chameleon policy. Absolute channel IDs prevent filtered or later pairs from matching just because they appear first in a query.

The initial pair expires on a restart, stop or error. After a reboot, check for a matching event 16 **after the latest service start and before launch**. If the service starts again without that record, lookup reports `missing-configuration` for the launch under both `sysmon-v2` and `sysmon-v3`. A later configuration change cannot validate an earlier launch. Preserve the archive and repeat the trial only after verifying the collector. Keep the original study policy.

Verify the running configuration and archive origin independently. Guest-supplied times and record numbers cannot establish freshness or rule out log replacement.

### Reproduce a Windows selection

To check which original bytes support a finding, use the sealed manifest digest and the **original** context digest from `selection.source_context_sha256` in the independently saved import receipt. The context pins the full source file. With a mixed XML export, use the record number from the finding's `source_sequence`.

```sh
chameleon evidence verify "$ROOT" "$RUN" --manifest-sha256 "$MANIFEST_SHA256" \
  --windows-xml context.json "$ORIGINAL_CONTEXT_SHA256" source.xml --sequence 257
```

For a saved archive, run the following on Windows with the additional `selection.rendered_xml_sha256` from the original receipt. This checks the complete rendered query result, including records excluded by process selection.

```powershell
python -B -m chameleon evidence verify $EvidenceRoot $RunId --manifest-sha256 $ManifestDigest `
  --windows-evtx context.json $OriginalContextDigest saved.evtx $RenderedDigest --sequence 257
```

Both commands verify the sealed timeline, repeat the original selection, and compare the exact derived context and trace digests with the manifest. The result includes the reproduced `selection` receipt. With `--sequence`, `selected_ref` locates the retained element. The corresponding `source_ref` or `rendered_xml_ref` locates it in the mixed or rendered XML. The verifier returns offsets without printing record contents. Omit `--sequence` to check the entire selection without requesting a locator. Add `--windows-application PATH SHA256` to check the reviewed executable in the same operation.

Several different exports can produce the same selection. Use the original pins from a trusted record. Reproducing a selection cannot establish source authenticity, coverage of omitted events or guest execution.

## Registry observations

The version 1 event envelope supports four additional operation names. Use `registry-key-create` and `registry-key-delete` for keys. Use `registry-value-set` and `registry-value-delete` for values. A set operation records a write and cannot establish whether the previous data differed. The payload excludes registry value data.

| Field | Meaning |
| --- | --- |
| `key_path` | Literal `HKEY_LOCAL_MACHINE` or `HKEY_USERS` followed by one or more nonempty backslash-separated subkeys. Supply the resolved hive. |
| `view` | The observed registry view, one of `32-bit`, `64-bit` or `shared`. Omit the observation if the view is unknown and mark the corresponding coverage incomplete. |
| `value_name` | Required for value operations only. An empty string denotes the unnamed value. The name `(Default)` is a distinct literal. |
| `pid` | Optional observed process ID. The normalizer resolves it within the same collector stream. A gap invalidates PID-only links. Sysmon XML also requires the selected process GUID and image in each record. |

Paths and names each allow up to 4,096 UTF-8 bytes with no NUL. Comparisons preserve spelling and view. They make no inference about aliases or case-insensitive equivalence. Check the event type, collector coverage and source bytes in the timeline. A missing actor cannot establish a change in process attribution. Key paths and value names can themselves be sensitive. Raw records are retained without redaction and can contain value data. Review the collector's output before retaining or sharing a bundle.

This is an offline interchange format. Older readers can refuse bundles containing new event types. Schema checks alone cannot prove a registry change or qualify a Windows collector.

## Integrity and limits

`chameleon.evidence.EvidenceWriter` accepts validated run metadata and bounded raw streams, then appends normalized event mappings. `EvidenceBundle.open` reads the sealed manifest and checks its initial run identity. `verify` checks file sizes, SHA-256, event counts, attribution, and byte ranges. Hashes detect changes relative to the recorded manifest. They carry no independent attestation of a guest or collector's truthfulness.

The event reader parses an in-memory copy of the log captured during digest verification. `open_artifact` returns a read-only, seekable snapshot of one verified artifact. Budget memory for the entire artifact while the stream is open, even for small reads. For one observation, use `inspect` with a locator from the same bundle. It checks the whole file while retaining only the requested range. Each operation checks its own input. Separate reads do not provide an atomic snapshot of the directory.

Each bundle can retain up to 128 raw artifacts, 64 MiB per artifact, 256 MiB total raw evidence, and 25,000 normalized events with a 32 MiB total event log. Individual serialized events and returned raw spans are bounded to 32 KiB. The evidence root must be private and stable during writes and reads. Readers reject linked files, invalid IDs, unexpected fields, duplicate JSON keys, and oversized input.

When following a saved report, pass its run digest to `evidence inspect --manifest-sha256` before reading the referenced event. `evidence inspect-fixture-receipt` requires the digest and resolves the original stdout span for the selected receipt kind. Both commands verify the selected bytes against the sealed manifest. [Inspect report references](COMPARISON.md#fixture-profile-reports)

The [timeline reader](../chameleon/observation_verification.py) checks every listed artifact and the event log before `evidence verify`, `evidence inspect` or the research API returns an observation. It checks managed Blackout observations against the original console, ordinary network smoke observations against the retained analysis frames, broker exchanges against their rows and QEMU measurements against their original sample records. Even a request for one event can fail when a different observation contradicts its source. For an unsupported collector the generic checks establish file integrity, attribution and byte ranges only.

If a managed network experiment ends before console capture, each analysis scope must be unavailable. The bundle must retain the missing-console limitation and cannot supply a guest trace, fixture output, supervisor wait record or guest exit. Independent packet, HTTP and resource observations can still make the result partial. Standalone trace and receipt imports can declare the same collectors. They remain readable without managed admission records, analysis coverage or a console disposition.

For a paired run, the reader rebuilds packet events and coverage from the original capture and HTTP observations from the retained simulator access rows and console. Replay preparation applies these same collector checks to eligible source runs. [Replay verification](COMPARISON.md#verifying-a-completed-replay) checks both participants. The packet reader checks the recorded analysis TAP scope when present. If a selected collector retained no capture, its coverage must be unavailable. Older runs without a sealed TAP identity remain readable. [Packet inspection](COLLECTION.md#inspect-paired-packets) requires an independent scope for those runs.

For DNS measurement fixtures, inspection reconstructs the guest streams, events and coverage from the retained console frames. An interrupted run may lack a usable console and still have an independently verified TAP query. A completed guest trace can also remain readable when packet collection failed. Neither case establishes a corroborated measurement. The dedicated measurement, replay and comparison checks still require their original sources.

Replay preparation requires the original paired enrollment and simulator readiness evidence whenever a source claims paired collectors. Even without optional collectors, replay, comparison and timeline inspection reparse the retained startup frames and their canonical index. They recompute the readiness digest for a host admission, including any launch qualification pins. A changed control digest can invalidate the admission even after the bundle has been resealed. A partial managed run can explicitly report missing startup bytes. An imported analysis trace with only collector declarations remains inspectable and cannot establish paired replay eligibility.

The startup reader checks the recorded capture scope against the selected packet collector even if the run ended before the first packet. A version 4 host admission must include the TAP scope exactly when capture was selected. Older admissions may leave the scope unknown. A qualified resource run must also retain both process identities, and queue statistics require the admitted simulator output identity. The readiness digest alone cannot verify collector selection. Keep an independent manifest pin and check the TAP identity against the enrolled deployment during [journal verification](INSTALL.md#verify-a-retained-paired-startup).

Paired enrollment, simulator startup and queue discipline collectors supply raw records only. The timeline, comparison and replay readers reject events or coverage assigned to any of those collectors, including an unavailable scope added to an interrupted run.

An interrupted paired capture can retain two diagnostic artifacts, `paired-packet-prefix-pcap` and `paired-packet-prefix-metadata`. The version 4 receipt covers a nonempty sequence of complete records with the original per-frame kernel metadata, socket identity and observation brackets. It marks the sequence incomplete and omits final socket counters and closure. The [reader](../chameleon/network_smoke_store.py) checks both artifacts against the sealed analysis TAP admission and enrolled peers. It rejects packet events or available packet coverage alongside this prefix. A prefix alone leaves the evidence status unavailable.

The completed capture and diagnostic prefix share one write-once staging file. An identical retry after a lost acknowledgement is safe. A different receipt or PCAP cannot replace the first commit. [Storage recovery tests](../tests/test_paired_packet_prefix_store.py)

Use a digest recorded when the run was accepted to detect replacement of the entire bundle, including its manifest.

```sh
chameleon evidence verify "$EVIDENCE_ROOT" "$RUN_ID" --manifest-sha256 "$MANIFEST_SHA256"
```

The writer publishes a checksummed artifact index entry after each raw file is flushed. `python -m chameleon evidence pending <root> <experiment_id>` verifies these committed raw artifacts without sealing the bundle. It lists orphan raw IDs separately for investigation, with no completeness or attribution claim for those bytes. The pending command preserves the original files and leaves the normalized event log alone.

Managed Blackout and network-smoke runs stage their source captures before publication. Each run uses one private publication directory. A retry can rebuild an incomplete candidate from the retained captures or verify and publish a sealed candidate from an earlier attempt. If the bundle was already published before the acknowledgement failed, recovery verifies the existing bundle against the staged captures before clearing the pending state. A publication retry after verified cleanup only touches evidence and journals.

New Blackout bundles can also retain controller lifecycle records through the finish that opened publication. A bundle with lifecycle events and unavailable guest observations has partial evidence. Required guest coverage and the recorded fixture exit still describe the guest observation separately. [Controller lifecycle records](COLLECTION.md#controller-lifecycle-records)

Managed Blackout and paired command results add `diagnostic.code` with value `storage-capacity-exhausted` for recognized filesystem or SQLite capacity failures. The accompanying `diagnostic.phase` names the controller phase when available. A failure outside a controller stage reports a null phase. Read this diagnostic alongside the run's outcome, cleanup status, and pending flags. When publication remains pending after verified cleanup, recover the same run after storage becomes available. The current diagnostic clears after a successful recovery, while recorded lifecycle errors remain in the journal.

Per-bundle limits bound an individual attempt. Native storage qualification must also measure aggregate retained evidence and guest disk usage and verify that an enforced evidence quota preserves journal capacity for stop, reset, and recovery. Host-wide quotas and retention policy remain pending. [Release resource budget](ROADMAP.md#resource-budgets)

## Qualify recovery after storage exhaustion

Use a disposable Linux mount namespace. The [qualification tool](../tools/qualify_evidence_quota.py) deliberately fills one dedicated tmpfs during publication. It runs the real evidence writer with a scripted Blackout lifecycle. Keep production storage, VM disks, journals and other writers off this volume.

Have the operator prepare an empty, private, writable whole tmpfs with explicit block and inode limits. The maximum size is 16 MiB. The example uses 4 MiB and 256 inodes. Set `VOLUME` to its canonical absolute mount path and `STATE` to a new empty directory on a different device. Both directories must belong to the same nonroot operator with mode `0700`. That account needs read and search access through the protected parent directories. Set `POLICY` and `REPORT` to new private file paths outside both directories.

Run both commands as that operator in the same mount namespace. [Preparation](../tools/prepare_evidence_quota.py) reads the existing mount, checks the two requested limits and records its identity. Qualification checks the mount and state again before writing.

```sh
(
  set -euC
  umask 077
  python3 -B -m tools.prepare_evidence_quota --directory "$VOLUME" \
    --capacity-bytes 4194304 --inode-capacity 256 > "$POLICY"
  python3 -B -m tools.qualify_evidence_quota --mount-policy "$POLICY" \
    --state "$STATE" > "$REPORT"
)
```

Require a successful exit and `ok: true`. The report records `ENOSPC` for allocation and publication. Recovery in a separate process must publish the pending run under its original ID, preserve the baseline manifest and console, verify cleanup and leave no publication pending. The controller checks the run ID and pending terminal record under the recovery lease before recording a retry. A stale receipt cannot authorize a different pending run, changed terminal result or new VM cleanup. Preserve the two sealed bundles from the qualification subdirectory and verify their manifest pins on durable storage before retiring the mount. Host-wide capacity and live guest fault handling require separate tests. [Resource budgets](ROADMAP.md#resource-budgets)

## Test Blackout storage with a scripted provider

The [Linux integration test](../tests/blackout_quota_linux.py) exercises the managed Blackout publisher, SQLite journals, recovery and archive reader without a hypervisor. It fills a real disposable tmpfs. The provider, disk and guest observations are scripted. Run this test explicitly from a trusted checkout as the nonroot operator. Normal test discovery does not start it.

Use a fresh dedicated volume with the [same preparation requirements](#qualify-recovery-after-storage-exhaustion). Set `SCRATCH` to a new empty private directory on a different device. Keep `POLICY` and `REPORT` outside both directories. Reserve the namespace and both directories for the test. With permission to exhaust this volume, run the following commands.

```sh
(
  set -euC
  umask 077
  python3 -B -m tools.prepare_evidence_quota --directory "$VOLUME" \
    --capacity-bytes 4194304 --inode-capacity 256 > "$POLICY"
  mkdir -m 0700 "$VOLUME/evidence"
  PYTHONPATH=tests python3 -B -m blackout_quota_linux --scratch "$SCRATCH" \
    --mount-policy "$POLICY" --authorize-scripted-quota > "$REPORT"
)
```

Require exit zero, scope `scripted-blackout-tmpfs`, `archive_verified: true`, `publication_pending: false` and `live_containment_verified: false`. Both `filesystem.errno` and `publication_errno` must be 28 on Linux. The six [capacity samples](#qualify-blackout-publication-on-a-full-volume) record the control, allocation failure and recovery.

The test retains the two synthetic bundles on the disposable volume. Its separate copy and journals are temporary and close with the test. Use a new volume for another trial. A live deployment still needs its own evidence, original journals and durable archive.

## Qualify Blackout publication on a full volume

This [operator test](../tools/qualify_blackout_quota.py) uses the reviewed smoke fixture on a disposable zero-NIC Blackout VM. It needs one baseline boot and one additional boot on the same Linux host boot. Keep the observer in the same PID and time namespaces. The recorded host PID and start ticks must identify a different QEMU process on each boot. The second process cannot have earlier start ticks than the baseline. Matching ticks require different PIDs. If the two observations cannot establish a second process, the tool skips the filler allocation and allows ordinary publication. The archived journal check also rejects repeated process identities, even with different libvirt domain IDs. Reserve the deployment exclusively until verification and evidence export finish. The test deliberately exhausts the evidence filesystem after guest shutdown and verified reset.

1. Provision a fresh dedicated tmpfs in a disposable mount namespace as described [above](#qualify-recovery-after-storage-exhaustion). Prepare its mount policy while empty. Keep the mount, namespace and boot stable throughout. Reserve separate devices for evidence and for the state and disk. Keep logs, enrollment files, reports and every other writer off the tmpfs.
2. As the nonroot operator, create only `$VOLUME/evidence` with mode `0700`. Use a fresh [version 2 enrollment](#independent-evidence-storage) with this exact directory, its device and inode, and the same byte and inode totals as the mount policy. Use a new private state directory and a dedicated VM identity. Existing deployments retain their original enrollment.
3. Before registering the VM, run the [read-only storage check](../tools/check_blackout_quota.py) in that namespace. Use the same protected lab, world and mount policy files throughout the trial.

   ```sh
   python3 -B -m tools.check_blackout_quota --lab "$LAB" --state "$STATE" \
     --world "$BLACKOUT_WORLD" --mount-policy "$POLICY"
   ```

   Require exit zero, scope `blackout-quota-storage-preflight` and `ok: true`. Keep the deployment, world and canonical mount policy digests for comparison with the final report. On refusal, `stage` identifies the failed check. For `mount-policy`, compare both limits and the enrolled child with the saved policy. For `registration`, check the disk identity and use a fresh deployment. Preserve all existing registrations and journals.

   The check requires empty state and evidence directories, all data blocks free and at least 44 available inodes. Allow at least 46 inodes in total. The [tmpfs mount root](https://github.com/torvalds/linux/blob/v7.0/mm/shmem.c#L4804-L4813) and its evidence directory already consume two. The `reference_budget_bytes` estimate includes one retained smoke control and the larger of two needs. Staging rounds each file limit up to a page and leaves one page for the filler. Recovery needs room for a second sealed control after releasing the filler. The reference control allows 9 KiB for events, 5 KiB for the manifest and one page per remaining file. This budgets 897,024 bytes with 4 KiB pages and 2,359,296 bytes with 64 KiB pages. Actual captures and publication can need more. The check creates no state, reserves no space and makes no provider calls. `provider_checked` is always false.

4. With approval for the baseline, [run the Blackout control](INSTALL.md#run-and-recover-blackout). Require a clean first run with the original smoke fixture, exit zero, complete required observations, at least one QEMU resource sample and verified cleanup. Verify the sealed bundle. Record its experiment ID and manifest SHA-256 independently as `CONTROL_ID` and `CONTROL_PIN`.
5. With approval for the second boot and publication failure, run the following command from the matching checkout in the same namespace. Use a new private report path on durable storage.

```sh
(
  set -euC
  umask 077
  python3 -B -m tools.qualify_blackout_quota --lab "$LAB" --state "$STATE" \
    --world "$BLACKOUT_WORLD" --mount-policy "$POLICY" --baseline "$CONTROL_ID" \
    --manifest-sha256 "$CONTROL_PIN" --authorize-publication-quota > "$REPORT"
)
```

Before the second launch, the tool checks the retained baseline, current staging capacity and the enrolled directory inventory. At least 26 inodes must be occupied, including the two roots, four shared directories and 20 entries for the first run. At least 20 must still be available for the second run. The archive check includes the original tmpfs root even though the copy starts at its evidence directory.

The controller records the second result and verifies reset before the tool opens an unnamed filler file. The allocator and publisher must each report `ENOSPC`. While the filler is held, the first bundle must remain readable, the second capture must match its staging digests, and the controller must record publication as pending. The tool closes the filler, rechecks both observations and asks a fresh controller to retry only that publication. It compares the resulting bundle with the original staged inputs and the controller lifecycle through `finish`.

The baseline and recovery runs require distinct fixture XML digests in the mutation journal. A digest matching the blank baseline or another run fails verification. The tool checks the baseline before dispatching the second run and checks both definitions again during archive verification.

Require exit zero, `ok: true`, scope `native-blackout-evidence-quota`, two distinct run IDs, verified cleanup, zero additional provider mutations and no pending publication. Cancellation observed before allocation skips the filler. After exhaustion, the tool releases the filler and checks the original recovery inputs even if the operator cancels. A cancelled test cannot establish a passing result.

Compare `deployment_sha256`, `world_sha256` and `mount_policy_sha256` with the preflight result. The report's `filesystem.samples` records the block size, available data bytes and available inodes at six points. Each sample uses the open evidence directory and checks the mount identity before and after reading the counters.

| Sample | Expected observation |
| --- | --- |
| `baseline` | Only the control run is retained. The controller has checked staging capacity before dispatch. |
| `staged` | The second capture is complete. Its staged inputs take space and the filler will consume the remaining data blocks. |
| `filled` | The unnamed filler has consumed all remaining data blocks. The publisher has yet to create its candidate directory or file. |
| `full` | The first attempt to write `run.json` failed. Zero data bytes and some inodes remain available. |
| `released` | Closing the filler returned all its data blocks. The failed candidate directory and empty file still occupy inodes. |
| `recovered` | The controller sealed the new bundle and verified both runs. |

`filesystem.filler_inode_charge` is the decrease in available inodes from `staged` to `filled`. Closing the filler must return exactly that amount between `full` and `released`. A discrepancy stops automatic publication recovery and leaves the record pending for inspection.

`filesystem.retained_growth_bytes` and `filesystem.retained_growth_inodes` measure the decrease in available capacity from `baseline` to `recovered`. They include the second run's staged inputs and sealed bundle. They exclude the temporary filler, journals, VM disks and storage elsewhere on the host. These point measurements cannot establish peak memory use.

On failure, keep the VM unavailable for scheduling. Check `chameleon status "$STATE"` and retain the original mount, state, spool and enrollment. Reconcile any identity, evidence or provider mismatch before authorizing further recovery. The qualification command expects a single clean control and cannot be rerun against a partially completed workspace. This test covers publication after cleanup. Capacity exhaustion during collection and total deployment storage require separate measurements.

## Verify an archived Blackout quota trial

After a successful trial, record the SHA-256 of the original version 3 report immediately. Use `sha256sum -- "$REPORT"` and keep the lowercase digest as `REPORT_PIN` in a trusted record separate from the archive. The digest covers the exact stdout bytes including the final newline. Keep the original `CONTROL_PIN` from before the second boot. Computing either digest from an untrusted copy defeats the check.

Choose a new absolute `ARCHIVE` path in a private parent on a **persistent filesystem separate from the temporary volume**. Keep it outside the controller state. Keep the report, enrollment, mount policy and other files outside the archive. With exclusive access, copy the entire evidence directory, including the hidden `.blackout-smoke` spool, `.chameleon-evidence` claim and empty directories. Preserve ownership and permissions, including mode `0700` on the archive root. Flush the copy and verify it before retiring the volume. A reboot or unmount can destroy the only copy of a pending capture.

```sh
(
  set -eu
  umask 077
  test ! -e "$ARCHIVE"
  test ! -L "$ARCHIVE"
  cp -aT -- "$VOLUME/evidence" "$ARCHIVE"
  sync -f -- "$ARCHIVE"
)
```

Run the [archive verifier](../tools/verify_blackout_quota.py) from the matching checkout as the original nonroot Linux operator. Keep the original registered state directory and its settled journals, the registration database beside the enrolled disk, the enrollment and referenced baseline XML, and the saved mount policy. Reserve the deployment exclusively. Adding another run changes the required two-run history. The verifier can read the archive after the tmpfs is gone and makes no provider calls.

```sh
python3 -B -m tools.verify_blackout_quota --lab "$LAB" --state "$STATE" \
  --archive "$ARCHIVE" --mount-policy "$POLICY" --report "$REPORT" \
  --sha256 "$REPORT_PIN" --manifest-sha256 "$CONTROL_PIN"
```

Require exit zero, `ok: true` and scope `verified-blackout-quota-archive`. The verifier matches both captures to the sealed bundles and registered journals through the publication retry. It checks the six recorded capacity samples against the enrolled limits and the minimum space required by the retained files, using the original block size. Use the matching earlier checkout for version 2 reports. They lack a separate measurement of the filler before publication. The result labels the filesystem observations as recorded and leaves both live verification flags false. See the [trust limits](THREAT_MODEL.md#blackout-fault-qualification).

Use the verified `recovered_run_id` and `recovered_manifest_sha256` as `RECOVERED_ID` and `RECOVERED_PIN` for individual bundle checks.

```sh
chameleon evidence verify "$ARCHIVE" "$CONTROL_ID" --manifest-sha256 "$CONTROL_PIN"
chameleon evidence verify "$ARCHIVE" "$RECOVERED_ID" --manifest-sha256 "$RECOVERED_PIN"
```

## Independent evidence storage

Blackout and paired operator enrollment schema version 2 adds one `evidence_storage` object to the version 1 fields. The `directory` is a canonical absolute Linux path to an existing, empty, operator-owned `0700` directory. Enroll its filesystem device and inode under `directory_identity`, and set positive `capacity_bytes` and `inode_capacity` ceilings for the filesystem's reported total allocation. The evidence filesystem must be separate from the journal and VM disk filesystems. Paired enrollment also excludes the direct-log filesystems. [Evidence storage enrollment](../chameleon/evidence_storage.py)

On the prepared Linux lab, `stat -c '%d %i' "$evidence_dir"` prints the decimal device and inode. `stat -f -c '%S %b %c' "$evidence_dir"` prints the fundamental block size, total blocks, and total inodes. Multiply the first two filesystem values to obtain the reported byte total.

Provision a dedicated, writable, persistent local filesystem with independent backing capacity. The controller checks filesystem totals using the open directory and binds the root to one deployment and state directory. Filesystem totals describe the volume. Quotas shared with other writers and thin-provisioned backing pools require separate operator qualification. Keep the enrolled directory and mount stable while an operation is active.

Use a fresh state directory for a version 2 enrollment. Keep the enrolled evidence filesystem accessible during recovery even if it is full. The controller and mutation journals stay under `--state`, and all capture staging and publication files stay on the evidence volume. Point `evidence verify`, comparison, and the research service at the enrolled evidence directory. Existing version 1 enrollments continue to use `state/evidence`.
