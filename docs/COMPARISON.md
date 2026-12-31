# Research comparisons and replay

Use sealed bundles from the same fixture identity and hash, lab binding and baseline, collector versions, required collection policy, and configured timeout. Each cohort uses one effective world hash. Repeated runs of the same world characterize observed variability. A candidate world can use a different hash to describe a controlled contrast.

```sh
python -m chameleon compare runs --baseline ID1 ID2 ID3 --candidate ID4 ID5
```

`compare` and `summarize-report` write compact JSON with a single LF terminator on Windows and Linux. Capture standard output as bytes to preserve the digest. Earlier reports ending in CRLF remain verifiable. Keep those files unchanged because the digest covers the exact bytes, including the line ending.

The command verifies stored evidence before comparing it. It groups normalized observations by collector, event class, and comparison key. The report shows per-run occurrence counts, cohort denominators, whether counts varied across comparable repeated runs, and raw evidence references. An observed absence requires a completed experiment and complete controller UTC observation windows with matching start offsets and durations. Missing coverage, incompatible clocks or windows, and ambiguous normalization make absence indeterminate. When another observation could match on its known fields, the report retains both observations and withholds the absence claim. Report classifications describe the supplied runs and support later interpretation by a researcher.

Process keys use observed parent relationships and preceding lifetimes within the same source. Ambiguous or missing lineage remains visible in the scope report. Blackout fixture scratch paths have an explicit normalization rule. DNS names are matched across ordinary case and qualification differences. HTTP responses and connection outcomes require attributable request or attempt references for matching. The original normalized event and raw locator remain available through `chameleon evidence inspect`.

[Imported Windows observations](EVIDENCE.md#import-windows-observations-for-comparison) use their own fixture and collector identities. Compare runs with the same application digest and recorded deployment. Each comparison rechecks both retained input files for every run. A process lineage, registry change or connection attempt seen on both sides can match. A file change seen only on the candidate side remains indeterminate because the baseline trace cannot establish absence. Counts are observations within partial records. Linux application evidence cannot be pooled with this profile.

[Sysmon selections](EVIDENCE.md#import-selected-sysmon-xml-records) use `windows-trace` version 2 and cannot be mixed with version 1 JSON Lines. Each record identifies the selected process by GUID, PID and image within its own run. A gap between channel record IDs leaves observation coverage partial while retaining this explicit attribution. The `selected-sysmon-process` key compares the literal image path within a common application digest. It makes no claim about the parent lineage or equality of process instances across runs. A Sysmon ID 11 finding retains the combined `file-create-or-overwrite` operation. If only one selection contains that operation, the difference is indeterminate. Registry views are operator-supplied context. Inspect both the context and the selected XML when reviewing a registry finding.

Strict comparisons require a distinct computer and process GUID pair for each Sysmon selection across both cohorts. Overlapping exports of one launch can have different digests and experiment IDs. Choose one representative selection for each launch. The check ignores case and allows PID reuse. Distinct identities alone cannot establish independent trials.

For an older strict report that counted the same selection twice, `verify-report` still checks the original manifests and report contents. Its receipt includes `repeated_sysmon_selection: true` and a warning when it finds a duplicate. Rebuild that comparison with distinct selections before reopening it in the workspace, calculating repetition statistics or exporting HTML.

Registry value findings compare the operation, selected process, key path, view and literal value name. Two writes can match even if their data differs. A set event alone cannot establish whether the data changed. Keep the [value names and views](EVIDENCE.md#import-selected-sysmon-xml-records) with the original records to review that distinction.

Sysmon network findings keep the two directions separate. An inbound key includes the selected process, protocol, literal source and destination addresses and both ports. A changing ephemeral source port produces separate keys. Even on loopback, seeing both directions for one process cannot prove that a specific send reached a specific socket. Inspect the original ID 3 records before interpreting a difference.

For [diskless application traces](APPLICATIONS.md#compare-application-traces), the reader reconstructs the journal, collector coverage, process and file events, resource sample and raw locators. The application hash, guest image, profile, provider and host boot must agree. Version two requires the same plan. Version three permits variation in the selected world and its validated supervisor argument. The supervised child uses the `supervised-application-root` lineage. Its original PID remains on the process records. File keys preserve exact paths without attributing a writer. Each process measurement comes from a single final `wait4` observation, so the minimum and maximum coincide. The report keeps CPU time and peak memory separate for each run. General process samples remain unaggregated.

For [explicit application worlds](APPLICATIONS.md#compare-behavior-across-worlds), `application_responses` groups retained sends by DNS name and type or HTTP method, host and target. Each cohort lists observed codes, per-run counts and one raw reference per code and run. The comparison reports whether the observed code sets differ when both sides supplied a response. Missing responses leave that decision unresolved. A changed response is a positive observation even when the general event classifications cannot establish absence. Interpret the application’s file and exit behavior separately.

Version four compares [shared service runs](APPLICATIONS.md#shared-services-for-isolated-guests) for the same machine, environment, pinned certificate and guest template on the same host boot. Delay, loss, seed and failure policy can vary between cohorts. Plain HTTP uses the normalized authority `fixture.test`. HTTPS uses `fixture.test:443` to keep the two transactions distinct. Only completed simulator writes contribute response codes. A dropped reply leaves a request observation and no corresponding response. Service coverage is partial when any exchanges were recorded and unavailable otherwise. Service times use a separate monotonic clock and do not order guest events. Group composition and concurrent load can change between runs. Check the admission records and repeat with controlled peers before attributing a behavioral difference to shaping.

Version five uses the same comparison constraints and also keeps the packet scheduler module pin fixed. Compare packet runs against a packet control with delay and loss set to zero. Version four response shaping and version five packet shaping use distinct collector versions and cannot be pooled. Both preserve the normalized HTTPS authority and exact target, so API health and version checks remain separate. The run limitations summarize the final guest queue sample independently from the simulator observations. Regenerate saved version four reports from retained bundles to pick up corrected simulator attribution.

For managed Blackout smoke bundles, strict comparison reconstructs the trace events and their byte locators, checks the decoded files against their console frames, and verifies any recorded exit against the trace, fixture receipt, and supervisor wait. A retained event or coverage claim that disagrees with these sources blocks the comparison. [Blackout observation verification](COLLECTION.md#verify-retained-blackout-observations)

New managed Blackout comparisons use `normalization_version: 2`. A complete smoke or quiet trace can establish a starting point at the reviewed fixture's first successful execution. The comparison checks the unique root PID against the reconstructed trace and labels its lineage `reviewed-blackout-fixture-root`. Only children with a verified relationship to that lineage inherit it. The parent outside the trace remains unknown. The original PID, event and source bytes are unchanged.

A failed cleanup can leave complete trace evidence. Such observations can support a positive match. A run with unavailable guest coverage cannot support an absence claim. For example, a file creation observed in a complete trace and missing from an overflowed console has an `indeterminate` comparison result. Saved version 1 reports still use the original missing-parent rule. Normalization and report schema versions are independent.

For network smoke v2, strict comparison reparses the retained trace before identifying the reviewed fixture root. It matches the one scratch file across the randomized temporary directory names. The original path and byte range stay on each event. Use the same reviewed fixture digest in both cohorts. [Filesystem evidence profile](COLLECTION.md#network-smoke-filesystem-control)

For managed paired packet evidence, strict comparison rebuilds DNS and selected TCP setup observations from the original PCAP and verifies the enrolled peers, coverage, and byte locators. It checks the boot, namespace, and TAP against the controller's startup receipt when that receipt records the capture scope. Earlier bundles can still support positive observations. Their namespace and TAP remain recorded declarations, and comparison checks the host boot ID when the older startup retains one. Missing captures contribute unavailable coverage. Saved comparisons still use the same report format. [Paired packet collection](COLLECTION.md#paired-network-smoke-startup)

For managed paired HTTP evidence, strict comparison replays the retained nginx access rows and verifies the normalized requests, responses, coverage, and raw byte locators. An enrolled collector in an HTTP-enabled paired world contributes unavailable coverage when no capture was retained. [Simulator HTTP collection](COLLECTION.md#paired-simulator-http-access-rows)

The comparison includes observed exit status, recorded experiment wall duration, and available resource extrema with raw references. The wall duration includes orchestration. Resource extrema describe guest and host samples, with one additional process scope for verified application traces. Strict comparison reconstructs events from the single-process and paired QEMU resource formats before using those values. Each finding has bounded reference examples and omitted-reference counts. Each cohort may contain up to eight runs. The combined comparison budget is 20,000 events, 32 MiB of event logs, and 512 MiB of raw artifacts. The canonical report has a 2 MiB limit and reports truncation of its bounded sections. The CLI adds a small JSON success envelope. [Evidence contract](EVIDENCE.md) · [Resource sample verification](COLLECTION.md#verify-retained-resource-samples)

Strict comparisons with verified Ethernet broker observations use report schema version 2. The broker section identifies the run, instance, ingress port, and effective plan digest. It shows configured shaping separately from observed writes, simulated drops, and exchanges with no output. Wait samples include completed shaped writes and retain raw references for the minimum and maximum recorded broker waits. The first retained simulated drop also has a raw reference. The report counts only retained observations. Receiver delivery, overall packet loss, and unobserved attempts require independent evidence. The workspace shows these values in **Broker measurements** and opens their original frames. Reports include up to 128 broker records within the existing byte limit. Saved strict reports in either version can be recomputed from their pinned bundles. [Private Ethernet broker](COLLECTION.md#private-ethernet-broker)

Both report types include `manifest_sha256` for each run. The digest covers the compact, sorted UTF-8 serialization of its verified sealed manifest with the terminal line feed used by the evidence writer. The manifest records the hashes and sizes of the original event log and raw artifacts. Keep the verified source bundles to resolve report locators and reproduce the comparison.

In the workspace, **Export report JSON** saves the exact successful response. The filename contains the SHA-256 of those bytes. The file preserves full integer precision, cohort provenance, and the report's recorded limits regardless of the displayed filter. Treat reports as private research data because they contain run metadata and observations. [Workspace and service](RESEARCH.md#browser-workspace)

## Summarize repeated observations

Run `summarize-report` on a saved strict comparison. Use the SHA-256 of the exact report file from the original export. A CLI envelope or trailing newline changes this digest. For the [offline example](#try-a-comparison-without-a-vm), set `REPORT_SHA256` to the `report_sha256` printed by `demo comparison`.

```sh
python -m chameleon summarize-report comparison-demo/comparison.json \
  comparison-demo/evidence --report-sha256 "$REPORT_SHA256"
```

Add `--candidate-root` for a separate candidate evidence directory. The reader checks the report digest, verifies each manifest and recomputes the full comparison before returning statistics. Keep both files private. Fixture profile reports require their own interpretation.

Each entry in `variability.findings` summarizes one retained normalized key. Its `source` is a JSON Pointer into the saved comparison. Follow the pointer, select `baseline.runs` or `candidate.runs` and use the zero-based indexes from the summary to find the original observations, coverage and raw byte locators. Report order follows run IDs. Check `omitted_findings` and each run's omitted references before drawing conclusions.

- **Frequency** uses all runs in that cohort as the denominator. A positive but incomplete count still establishes presence. An indeterminate run might have contained the event.
- **Counts** group only complete measurements, including verified zeros. Check `complete_count_runs` and inspect `limited_run_indexes` separately. Equal presence can hide different numbers of occurrences.
- **Presence change** subtracts the baseline fraction from the candidate fraction. Divide both bounds by `denominator`, the product of the cohort sizes. The lower bound assigns all unknown baseline runs to presence and all unknown candidate runs to absence. The upper bound reverses those assignments. An interval that includes zero and another value leaves the direction unresolved.

In the example, all three baselines and both candidates create `/demo/request.tmp`. The change for creation is zero. All three baselines record deletion. One candidate has a verified absence and the other lacks sufficient coverage. The deletion change therefore ranges from −6/6 to −3/6. Neither endpoint identifies what happened in the incomplete run. These bounds describe missing observations in the supplied records. They do not quantify sampling error, establish comparable exposure times or identify a cause.

### Inspect application service order

For strict application comparisons, `summarize-report` also returns `service_sequences`. Use `baseline.patterns` and `candidate.patterns` to compare recorded sequences. Each pattern lists the zero-based indexes of matching runs in that cohort. For example, two runs can both record two HTTP 200 responses and one 503. The sequences `503, 200, 200` and `200, 503, 200` identify different positions for the failure. A comparison of distinct status codes alone would miss that difference.

Patterns preserve the recorded protocol, request fields, outcome and code. Timestamps, event identifiers and offsets do not affect grouping. Check the coverage of each run before interpreting a match. Partial observations can share a pattern with complete records. Runs with no recorded exchanges appear under `without_exchanges`. Unsupported collection, unavailable observations and an idle collection window can all produce an empty list.

Both `summarize-report` and the [shared campaign summary](APPLICATIONS.md#summarize-a-shared-campaign) include `service_order` for application comparisons. It counts distinct patterns per cohort and patterns common to both. The two `*_without_exchanges` lists index the corresponding runs in the comparison, starting at zero.

`first_consistent_difference` identifies the earliest one-based position where all baseline runs recorded the same exchange, all candidate runs recorded the same exchange and the two exchanges differ. Earlier positions may vary. Each example points to the request event in the first run on its side. Inspect the protocol and request before comparing outcomes. Different requests can occupy the same position. A recorded drop is an observation. A missing exchange cannot establish a difference.

A null result can mean that traces match, that repetitions vary or that one trace ends early. Inspect the individual sequences to distinguish those cases. This comparison uses collector order only. It cannot establish timing, delivery or a causal relationship.

Follow a run's `exchanges` in collector sequence order. The one-based ordinal counts recorded exchanges across protocols. A scheduled outage counts only plain HTTP requests. Use `request_ref` or `response_ref` with the run ID and manifest pin to [inspect the source event](#try-a-comparison-without-a-vm).

For each HTTP or HTTPS attempt, `earlier_dns_ordinals` links to all earlier DNS questions for the same host in that run. Follow the one-based ordinals in `exchanges` to inspect their codes, outcomes and original bytes. Matching ignores ASCII case and removes the recorded HTTPS `:443` suffix. The original names and patterns stay unchanged. Even a failed or dropped query appears in this list. An empty list means the trace contains no earlier match. The ordering alone cannot prove that the application needed DNS, received an answer or used it.

- In a standalone trace, a request and response come from one console line with one guest timestamp. Their time difference cannot measure latency. Separate lines can have equal timestamps.
- In a shared trace, the simulator records an attempt on its own clock. An explicit response drop has a request, a null code and no response reference. Packet queue counters cannot attribute a loss to a particular request. A recorded write leaves delivery to the guest unconfirmed.
- The trace order describes each run independently. Do not merge guest and simulator timestamps into one chronology or infer that a DNS observation caused a later request.

## Application network measurements

For shared application traces with pre-dispatch session records, the workspace and HTML report show **Application network**. The JSON section `application_network` (version 1) names the machine, environment and shaping layer. Its rows follow the baseline runs, then the candidate runs. Each row identifies the session and reviewed group digest. The verifier reconstructs these values from the retained plan and receipt. A session cannot count twice in this comparison. Distinct sessions can still share workload or host conditions.

Read the configured delay, loss and seed alongside two separate observations.

- The simulator records completed requests and counts replies written to the channel or deliberately dropped. TLS starts count connections observed at the first TLS frame. A write cannot prove delivery. For older journals the start count is `null`. Comparisons made entirely from these older journals omit this section.
- In packet mode, `packet_queue` reports packets sent, dropped and still queued at the final guest sample. A single request can involve many packets. At full loss a guest can report a dropped packet while the simulator records zero requests and zero dropped replies. In response mode the queue field is `null`.

Use [session verification](APPLICATIONS.md#verify-an-entire-shared-session) to check the peers in each launch. Compare the same machine across launches and inspect the individual response codes and application observations before interpreting any differences.

## Try a comparison without a VM

The [offline example](../chameleon/comparison_demo.py) asks whether a client records a retry after a service failure. All inputs are synthetic. The example uses the same evidence writer, strict comparison, report verification and raw inspection paths as other bundles. It performs no DNS lookup, HTTP request, guest launch or application execution.

Start in a private directory. Choose a new destination. If creation fails, preserve any partial output for diagnosis and use a different destination for the next attempt.

```sh
python -m chameleon demo comparison comparison-demo
python -m chameleon verify-report comparison-demo/comparison.json comparison-demo/evidence
```

The first command writes five sealed bundles and a saved report, then verifies the report against all five manifests. Its JSON output includes the report digest, the two lists of run and manifest pins and a suggested `inspect` selection. The second command independently recomputes the comparison. Copies of the same example have identical IDs and bytes. Counting copies as additional trials would overstate the evidence.

| Observation | Three Ghost Internet baselines | Two Broken Internet candidates | What to inspect |
| --- | --- | --- | --- |
| HTTP response | Three HTTP 200 responses | Two HTTP 503 responses | Both groups use a fixed address. The request can follow either a DNS address or NXDOMAIN. |
| Retry worker | Absent in all three windows | Present in both windows | The client starts `/demo/retry`, which creates `/demo/retry.flag`. Compare the process lineage across different PIDs. |
| Cache file | Created in one window | Absent in both windows | A baseline-only finding can vary between unchanged trials. |
| Temporary file deletion | Recorded in every window | One observed absence and one unavailable trace | The result is **Indeterminate**. Required coverage is complete, while deletion telemetry is optional in this example. |

In the [browser workspace](RESEARCH.md#browser-workspace), serve `comparison-demo/evidence` and open `comparison-demo/comparison.json` under **Compare → Saved report**. Leave the candidate source at its default. Select the 503 finding and open **Evidence graph**. The three baseline runs have observed absences for that response. Both candidate runs have a reference. Choose **C2** and **Inspect raw bytes** to open the second candidate's original JSON line. Select **UTF-8** to read it. Every line includes `"synthetic":true`.

For a CLI inspection, substitute the three fields from the printed `inspect` selection.

```sh
python -m chameleon evidence inspect comparison-demo/evidence EXPERIMENT_ID EVENT_ID --manifest-sha256 MANIFEST_SHA256
```

The returned `raw_base64` encodes the original line. The synthetic lab identity, clock, snapshot, exit status and cleanup fields illustrate the bundle format. The fixture digest covers the five scenario scripts expressed as ordered event data. The demonstration cannot qualify a deployment or establish a cause for an observed difference. For measured results, see the [KVM case study](CASE_STUDY.md).

## Linux and Windows observations

Use `--platform-observations` to review supervised Linux application runs alongside offline Windows Sysmon process selections. Put Linux IDs in the baseline and Windows IDs in the candidate. Omit `--candidate-root` when both sets are in one private evidence directory.

```sh
python -m chameleon compare "$linux_root" --platform-observations \
  --baseline "$linux_id" --candidate "$windows_id" --candidate-root "$windows_root" \
  > "$private/platforms.json"
python -m chameleon verify-report "$private/platforms.json" "$linux_root" --candidate-root "$windows_root"
```

Each side keeps its own application digest, deployment binding, collector version, required coverage and world fixed. The Windows side requires the Sysmon selection format (collector version 2). Check the tasks, arguments and inputs yourself. Matching binary hashes within a group do not guarantee matching launches. Strict comparisons still reject mixed platforms.

Platform report version 2 accepts one selection per Windows computer and process GUID pair. The check ignores case and uses the retained Sysmon context. Importing another slice of the same launch under a fresh experiment ID can otherwise count that launch twice. If the identity repeats, inspect the original records and select one representative import or collect a distinct launch. PID reuse alone is allowed. The report omits computer names and process GUIDs. Distinct identities cannot establish that trials were independent. When verifying a version 1 report, `verify-report` warns about repeated selections without changing the saved report.

You can still verify saved version 1 reports against their original bundles. That version checked only the experiment IDs for duplicates. Recreate the report from the same runs to apply the selection check.

For each side, the report counts runs with a root process start, a root exit and a file removal. Each category contributes at most one observation per run. Each example points to the original event and raw byte range. Unknowns stay in the denominator, even when a collector reports complete coverage within its own scope. Inspect the recorded outcome and cleanup state alongside each observation.

Linux excludes child starts and exits. Top-level `/tmp` notifications can coalesce, include moves out of the directory and lack writer attribution. Windows deletions belong to the selected process. The report keeps paths, clocks, process IDs and exit statuses separate. It cannot establish absence, equivalent workloads or a platform effect. Use `verify-report` for reproduction. Statistical summaries and HTML export require strict comparisons.

## Fixture profile reports

Use a fixture profile report to inspect what the same pinned `network-smoke` fixture reported across enrolled profiles, such as zero-NIC Blackout and paired Ghost. Supply sealed evidence bundles from the exact same fixture identity and source hash. Within each cohort, the runs must share one effective world, lab deployment and collector policy. The report surfaces differences in the recorded world, deployment and collection metadata between cohorts.

```sh
python -m chameleon compare BLACKOUT_EVIDENCE --fixture-profiles --baseline ID1 ID2 --candidate ID3 --candidate-root PAIRED_EVIDENCE
```

The positional path is the baseline evidence root. With `--candidate-root` omitted, both cohorts use that root. The command reads and verifies the sealed bundles. It can inspect the two sessions' evidence directories in place.

In the browser workspace, choose **Fixture profiles** on the Compare screen. Start the research service with `--candidate-root` to compare directly against a second deployment's evidence directory. The workspace shows the configuration differences and opens the original fixture receipts and trace spans. [Workspace and service](RESEARCH.md#browser-workspace)

Use **Check independent evidence** on a run to corroborate its fixture receipts against the original TAP and simulator access log. The panel follows the run's exact manifest digest and uses the capture scope recorded in the paired admission. The saved profile report retains its existing descriptive format. [Corroboration workflow](#corroborate-one-network-smoke-run)

The report shows fixture-origin DNS, HTTP and terminal receipts, positive process observations re-decoded from the retained trace, and any exit status recorded by the controller. Network smoke v2 reports also include reviewed filesystem observations. Each receipt and trace observation links to the run, raw artifact, byte offset and length. Counts distinguish a missing stdout artifact, a missing receipt in retained stdout, and an explicit `unavailable` outcome with the fixture's reported error. The report also shows stream decoding issues that can prevent later receipts from being read.

Take the experiment ID and `manifest_sha256` from the report's run entry and use that run's evidence root. To inspect an event, supply the event ID from its trace reference. For a fixture receipt, select `dns`, `http`, or `terminal`. Both commands return the original bytes in base64 and reject a bundle that differs from the selected manifest.

```sh
chameleon evidence inspect "$EVIDENCE_ROOT" "$RUN_ID" "$EVENT_ID" --manifest-sha256 "$MANIFEST_SHA256"
chameleon evidence inspect-fixture-receipt "$EVIDENCE_ROOT" "$RUN_ID" dns --manifest-sha256 "$MANIFEST_SHA256"
```

This descriptive report establishes neither protocol coverage nor observed absence, and recorded differences do not establish a causal effect of the world. The strict comparison without `--fixture-profiles` keeps its existing compatibility and coverage rules. The [Ghost and Broken Internet comparison](CASE_STUDY.md#reproduce-the-comparison) used separate paired deployments and reproduced from the sealed inputs. The comparisons of three zero-NIC Blackout controls with Ghost and Broken Internet also reproduced from the original bundles. [Evidence contract](EVIDENCE.md) · [Release gates](ROADMAP.md#release-gates)

### Compare Blackout and paired fixture runs

Use a dedicated and independently qualified zero-NIC lab and a dedicated paired Ghost Internet lab. Enroll images built from the same reviewed `network-smoke` fixture digest. The v2 fixture also exercises a temporary file. Start each run from the enrolled clean snapshot and keep the collector flags fixed within each cohort. [Zero-NIC network fixture](INSTALL.md#zero-nic-network-fixture) · [Paired operations](INSTALL.md#paired-connected-worlds)

```sh
chameleon network-smoke run --lab "$BLACKOUT_LAB" --state "$BLACKOUT_STATE" \
  --world examples/blackout.v1.json --operator-authorized
chameleon paired run --lab "$GHOST_LAB" --state "$GHOST_STATE" \
  --qualification "$PAUSED_RUN_ID" "$REPORT_SHA256" --ruleset "$RULESET" \
  --link-controls "$BEFORE" "$BEFORE_SHA256" "$AFTER" "$AFTER_SHA256" \
  --capture-dns --capture-http --capture-resources
```

Run the Blackout command three times with the same enrollment and world. Record the returned `record.run_id` values after each controller operation completes with verified cleanup. Use the paired run ID with the three Blackout IDs in the report.

```sh
chameleon compare "$BLACKOUT_STATE/evidence" --fixture-profiles \
  --baseline "$BLACKOUT_ID_1" "$BLACKOUT_ID_2" "$BLACKOUT_ID_3" \
  --candidate "$GHOST_ID" --candidate-root "$GHOST_STATE/evidence"
```

Check for unavailable DNS and HTTP receipts in Blackout and DNS `NOERROR` and HTTP `200` receipts in Ghost Internet. Open the original receipt and trace byte ranges from the report, then compare the Ghost receipts with its independently collected DNS and HTTP observations. For Broken Internet, the expected receipts are DNS `NXDOMAIN` and HTTP `503`. For Slow Internet and Custom World, use the reviewed fixture's deadline and that deployment's enrolled policy to interpret availability. Record results and measured conditions for each cohort. The [original nine-run study](CASE_STUDY.md#observations) matched the expected Blackout, Ghost, Broken and Custom outcomes. Both Slow Internet runs returned HTTP 200 and recorded a DNS timeout. The separate permanent-neighbor control study met the Slow DNS requirement on both the source and replay. [Fixture expectations](../fixtures/README.md#network-smoke) · [Repeatability and containment gates](ROADMAP.md#release-gates)

### Corroborate one network smoke run

If `dns.independent.status` is `interrupted`, the packet collector retained a [diagnostic prefix](COLLECTION.md#interrupted-packet-collection). Even if the raw bytes contain a complete DNS exchange, the verifier reports no matching pairs, DNS interval or TCP handshake from that prefix. A separately verified simulator access log can still corroborate an HTTP receipt.

Record the per-run `manifest_sha256` from the fixture profile report when accepting the sealed bundle. The verifier uses the analysis TAP scope from a verified sealed paired admission record when available. For earlier paired bundles that lack the sealed scope, supply the host boot ID, namespace device and inode, and analysis TAP ifindex from the original enrollment. If you supply a scope for a modern bundle, it must match the sealed scope. Omit `--dns-scope` for Blackout or runs without retained DNS capture.

```sh
chameleon evidence corroborate-network-smoke "$EVIDENCE_ROOT" "$RUN_ID" \
  --manifest-sha256 "$MANIFEST_SHA256" \
  --dns-scope "$BOOT_UUID" "$NETNS_DEVICE" "$NETNS_INODE" "$ANALYSIS_IFINDEX"
```

For paired runs, collect the independent DNS PCAP and HTTP access log with `--capture-dns --capture-http` where those collectors apply. The corroboration report distinguishes matching observations, conflicting results, ambiguous sets of observations, and missing or unusable sources. The DNS verdict compares the fixture's RCODE with the linked reply's code. Each linked DNS pair also shows the A answers parsed from its original packet. Each matching observation retains its exact raw byte locator. A successful report command means the sealed bundle and selected manifest were readable and verified. Use the separate protocol results to assess the run. Assess coverage of unobserved traffic and external network isolation through their separate qualification controls. Keep the run, report, and independent scope together in private research storage. [Paired collectors](COLLECTION.md#paired-network-smoke-startup) · [Evidence contract](EVIDENCE.md)

Add `--capture-tcp` to a paired DNS capture to retain the HTTP endpoint's TCP setup packets. When `tcp_tap` links a handshake, use `evidence inspect` with the `syn.event_id` and `ack.event_id` values. The SYN-ACK has no normalized event. Retrieve the intermediate record from a bundle with a retained analysis TAP scope using its exact manifest digest.

```sh
chameleon evidence inspect-tcp-syn-ack "$EVIDENCE_ROOT" "$RUN_ID" \
  --manifest-sha256 "$MANIFEST_SHA256"
```

The command verifies the sealed capture and derives the byte range again. Its base64 payload includes the 16-byte PCAP record header. Compare `raw_ref` with `tcp_tap.syn_ack.raw_ref`. A capture gap can leave an inspectable packet with no reported interval. An ambiguous handshake has no selectable SYN-ACK. [TCP observation scope](COLLECTION.md#paired-network-smoke-startup)

To examine the original packet sequence even when several handshakes are possible, [inspect paired packets](COLLECTION.md#inspect-paired-packets). That command selects by PCAP record number and leaves handshake attribution to the corroboration report.

The DNS `tap_observation` reports `clock` as `host-realtime`. Available `request` and `response` records include their original PCAP locators and `timestamp_ns` as an exact decimal string of Unix epoch nanoseconds. A unique, strictly increasing pair can supply a positive integer `timestamp_delta_ns` with status `paired-timestamps`. The `capture-gaps` status covers socket drops, a capture limit, or an unaccounted socket packet count. The report can retain attributable records while withholding the interval. `query-observed` identifies a retained request without a linked reply. `ambiguous`, `timestamps-not-increasing`, and `unavailable` mark other cases where the interval is withheld.

The interval describes two software timestamps on the analysis TAP and includes simulator turnaround. Clock stability remains unverified, so host clock adjustments can affect even an increasing pair. Establish receipt at the analysis guest through guest observations. A missing reply, fixture timeout, or capture socket drop leaves packet loss undetermined. Measuring loss requires identified attempts, receiver observations, and a defined waiting threshold. [Linux timestamping](https://docs.kernel.org/networking/timestamping.html#so-timestampns-also-so-timestampns-old-and-so-timestampns-new) · [IPPM round-trip delay](https://www.rfc-editor.org/rfc/rfc2681.html#section-2.7) · [IPPM round-trip loss](https://www.rfc-editor.org/rfc/rfc6673.html#section-4.3)

### Verify a paired DNS measurement

Use a sealed run from a paired DNS measurement image and verify it against its recorded manifest digest. [Build and enroll the measurement image](INSTALL.md#paired-dns-measurements)

```sh
chameleon evidence verify-paired-dns-measurement "$EVIDENCE_ROOT" "$RUN_ID" \
  --manifest-sha256 "$MANIFEST_SHA256"
```

The verifier rechecks the original supervisor frames, exact analysis exit and process coverage, enrollment, simulator qdisc readback, and sealed analysis TAP scope. Every scheduled query must appear in the captured packets. Replies must match the enrolled DNS response and the original guest bytes when a datagram reached userspace. The measurement verifier checks the IPv4 header and UDP checksum form for each query and reply, including TAP replies after a cutoff. It rejects malformed lengths, excessive padding, a zero TTL, an invalid IP header checksum or an unrecognized nonzero UDP checksum. For IPv4, a zero UDP field indicates an omitted checksum. A partial checksum can reflect the pseudo-header sum before completion. Neither form covers the observed payload. The verifier checks the original DNS data independently against the schedule and receipts. [UDP checksum definition](https://www.rfc-editor.org/rfc/rfc768.html) · [Linux checksum offloads](https://docs.kernel.org/networking/checksum-offloads.html)

The fixture finishes each receive before it sends the next query. A guest-reported datagram, including a late receive, must precede the next query in the TAP record order. This also applies to the terminal query. A cutoff without a reported datagram can still have a later TAP reply. This check uses capture order and does not compare guest and host clocks. Missing queries, conflicting records, or capture drops prevent a verified measurement report.

The report links each guest receipt to its original TAP records and separates datagrams observed before the cutoff, elapsed receive cutoffs, and late datagrams. Guest elapsed bounds include endpoint processing and scheduling. Use separate controls to establish device-specific loss or a shaping effect. Replay and strict comparison verify the same retained analysis and capture scope. Replay can reproduce the reviewed inputs even when the recorded measurements were inconclusive. [Collection scope](COLLECTION.md#paired-network-smoke-startup)

To inspect both directions of a paired DNS measurement, use the version 4 report.

```sh
chameleon evidence verify-paired-dns-measurement "$EVIDENCE_ROOT" "$RUN_ID" \
  --manifest-sha256 "$MANIFEST_SHA256" --include-checksums
```

The `checksums.attempts` rows link each TAP query and any retained reply to the exact PCAP record. A `tap_response` can appear alongside a guest cutoff. Each available `simulator_ingress` points to the simulator console record that contains the query frame. The report gives each frame digest and checksum form. A missing observation appears as `null`. The separate `checksums.terminal` entry is present for the queue profile and null for a measurement without a terminal query. The extended queue checks require full or partial query checksums.

For a DNS queue run, add `--include-query-checksums` to the verification command to request a version 3 report. The `query_checksums` section lists the eight scheduled queries and the terminal query separately. It checks every original TAP query, including attempts with no retained simulator ingress observation. Each observation gives the SHA-256 of the complete frame and a reference to the containing PCAP or simulator queue record. A missing simulator observation appears as `null`.

The verifier accepts a valid full checksum or the exact partial sum for the enrolled UDP pseudo-header. It checks the rest of the frame against the enrolled query. An invalid checksum prevents the extended report. The recorded form alone cannot identify which component performed checksum completion or prove delivery. This check excludes replies and does not change the default study report.

For a queue run using [100% simulator egress loss](../examples/dns-full-loss.v1.json), the full-loss report checks permanent neighbors, eight receive cutoffs, eight matched simulator ingress observations, zero DNS replies recorded at the TAP, and a positive aggregate queue drop count. It distinguishes a partial ingress record from a legacy run for which per-attempt ingress is unavailable. Attributing a particular dropped reply also requires evidence that the simulator offered it to the queue.

### Compare paired DNS measurement cohorts

Select unshaped reference runs and shaped runs with the same effective services, timeout, DNS neighbor mode, and remaining world settings. Each cohort uses one exact paired enrollment and collector configuration. The version 1 plan has `reference` and `shaped` objects. Each pins a `world_sha256` and a list of one to eight `runs` with distinct `experiment_id` and `manifest_sha256` pairs. The evidence roots are supplied separately, so the same plan can be reopened after moving the bundles.

Prepare the plan from the sealed run IDs. Repeat `--reference-run` or `--shaped-run` for each additional observation. Preparation pins the manifests and verifies the complete comparison before writing canonical JSON to standard output. A failure returns a nonzero exit status without a plan. Choose a new private output path and retain the plan with the original bundles.

```sh
(umask 077; set -C; chameleon evidence prepare-paired-dns-measurements \
  --reference-root "$REFERENCE_EVIDENCE" --shaped-root "$SHAPED_EVIDENCE" \
  --reference-run "$REFERENCE_ID" --shaped-run "$SHAPED_ID" > "$PLAN") &&
chameleon evidence compare-paired-dns-measurements "$PLAN" \
  --reference-root "$REFERENCE_EVIDENCE" --shaped-root "$SHAPED_EVIDENCE"
```

The study verifies every selected run before comparing guest observations. Each timing summary pools the datagrams observed before the cutoff within that cohort. The difference between cohort medians is an interval derived from the send brackets, and is unavailable when either cohort has no timely datagrams. The report gives exact attempt and cutoff counts, the original evidence ranges, and the software pins that matched, differed, or were unavailable. Save the report with the plan and sealed evidence. A comparison across deployments describes the selected runs under their recorded conditions. [Paired measurement evidence](COLLECTION.md#paired-network-smoke-startup)

The simulator’s version 1 common archive digest omits the simulator boot record, simulator peer record and optional netem module. It includes the analysis peer record used by the queue profile. Independently enrolled links can therefore have different common digests even when all program bytes match. Verify both archive pins before comparing member names, modes and content hashes. [Archive member selection](../tools/build_simulator_image.py) · [Native study](CASE_STUDY.md)

### Verify recorded repeatability across worlds

Use the same reviewed `network-smoke` v2 fixture and configured execution timeout for all runs. In each connected run with verified startup, `paired_readiness.enrolled_neighbor_mode` identifies the dynamic or permanent policy from the sealed image receipts. It describes the configured policy. The transport capture excludes ARP and cannot confirm an address-resolution exchange. Compare distinct neighbor policies in separate studies and retain both sets of outcomes. Select at least three distinct Blackout runs and at least one run in each of Ghost Internet, Broken Internet, Slow Internet, and Custom. Runs within each world must share their effective world, lab and snapshot, collector versions, and required collection policy. Retain the manifest digests and any independent DNS scopes needed to verify earlier captures.

For a Slow Internet neighbor control, build a separate pair with `--fixture-version v2 --permanent-neighbors` and the same Slow preset. Run the same capture policy and replay from the completed source manifest. Prepare a second plan using that pair for Slow Internet, retaining the other worlds' original runs and pins. Check the two plans for identical fixture, timeout and world hashes. Use separate output files and compare both sets of Slow runs with [fixture profiles](#fixture-profile-reports). Differences in lab and snapshot identity limit causal interpretation.

Build the zero-NIC analysis image with `--fixture-version v2` and use `network-smoke run` for the Blackout baselines. Use `paired run` with `--capture-dns --capture-http` for the checked-in Ghost, Broken, and Slow worlds, and with `--capture-http` for the checked-in Custom world. [Operator procedures](INSTALL.md#live-linux-operations)

Once each cohort has sealed evidence, prepare the portable plan from the returned run IDs. Preparation pins the opened manifests and checks cohort identity, fixture, timeout, and the study verification budget. Keep the resulting JSON with the evidence. The verifier uses the original roots or relocated copies of the pinned bundles.

```sh
chameleon evidence prepare-world-repeatability \
  --root blackout "$BLACKOUT_EVIDENCE" \
  --root ghost-internet "$GHOST_EVIDENCE" \
  --root broken-internet "$BROKEN_EVIDENCE" \
  --root slow-internet "$SLOW_EVIDENCE" \
  --root custom "$CUSTOM_EVIDENCE" \
  --run blackout "$BLACKOUT_RUN_1" \
  --run blackout "$BLACKOUT_RUN_2" \
  --run blackout "$BLACKOUT_RUN_3" \
  --run ghost-internet "$GHOST_RUN" \
  --run broken-internet "$BROKEN_RUN" \
  --run slow-internet "$SLOW_RUN" \
  --run custom "$CUSTOM_RUN" > "$PLAN"
```

The preparation command emits canonical compact JSON with one trailing LF. When you first review the selection, run `sha256sum "$PLAN"` on Linux and save the digest in a trusted record separate from the evidence. Recomputing it from a replacement file at verification time would accept the replacement.

For a legacy capture with independently recorded scope, supply `--dns-scope RUN_ID BOOT_UUID DEVICE NAMESPACE_INODE ANALYSIS_IFINDEX` during preparation. A scope omitted at preparation is read from the sealed paired admission when the verifier checks the run.

The plan is a version 1 JSON object with `version` and `worlds`. The `worlds` object has exactly the keys `blackout`, `ghost-internet`, `broken-internet`, `slow-internet`, and `custom`. Each entry has `world_sha256` and a `runs` array. Each run has `experiment_id`, `manifest_sha256`, and `dns_scope`. Use `null` to read the scope from the sealed paired admission or for a run without DNS capture. For an independently retained DNS scope, use the enrolled `boot_id`, `device`, `inode`, and `analysis_ifindex` in the `dns_scope` object. The plan supports up to eight runs per world and sixteen across the study. The command reads the evidence roots separately, so the plan carries no local paths.

```sh
chameleon evidence verify-world-repeatability "$PLAN" \
  --plan-sha256 "$PLAN_SHA256" \
  --root blackout "$BLACKOUT_EVIDENCE" \
  --root ghost-internet "$GHOST_EVIDENCE" \
  --root broken-internet "$BROKEN_EVIDENCE" \
  --root slow-internet "$SLOW_EVIDENCE" \
  --root custom "$CUSTOM_EVIDENCE"
```

Set `PLAN_SHA256` to the independently saved lowercase digest. The optional `--plan-sha256` check compares the canonical selection before opening any run. Reformatting JSON and reordering the same runs preserve the digest. A different world, run, manifest pin or DNS scope changes it. Without this option, the plan itself defines which runs to trust.

Use `--canonical` to save the report as compact, sorted JSON with one trailing line feed. This gives reproducible file digests across platforms and preserves the same outcome and exit status. The default output remains indented. Hash the report file separately from the plan.

The report checks the recorded run completion, cleanup, fixture receipts, and independently retained protocol results. It replays the reviewed process and filesystem trace and checks the original console frames that supplied the fixture stdout, trace, and supervisor wait. Enabled services require at least one corroborated response with the enrolled code in each world. In DNS address mode, that response must contain exactly one A answer for the enrolled simulator address `192.0.2.2`. The report can keep an explicit fixture timeout in a shaped world with independently verified collection. Any linked reply in that capture must agree with the enrolled code and, in DNS address mode, the enrolled A answer. The report distinguishes those timeouts from matched replies and retains the original locators. By default the study exits 0 when `recorded_outcomes_met` is true. [Requiring sequential commands](#check-for-overlap-through-publication) and [requiring QEMU sample intervals](#include-resource-observations-in-a-repeatability-study) add independent decisions. All requested criteria must pass for exit 0. Unmet observations produce a report on standard output and exit 1. An invalid plan, manifest mismatch, or unverifiable retained artifact produces an error on standard error and exit 1. Keep the plan with the report and sealed bundles to reproduce it.

Runs within one connected world must agree on the sealed paired enrollment, including both role bindings, kernel and image receipts, and simulator and peer configuration. The per-run `paired_enrollment_artifact_sha256` identifies the original sealed enrollment bytes when available. A conflicting enrollment rejects the cohort. Missing simulator readiness remains an explicit incomplete observation. Worlds can use separate enrollments.

Each world's `dns_tap` summary draws from `completed_fixture_runs` with verified cleanup and matching fixture exit evidence. It counts corroborated `timestamp_pairs` and reports `minimum_timestamp_delta_ns` and `maximum_timestamp_delta_ns`, with `null` extrema when no pair qualifies. `fixture_timeouts`, `timeouts_with_retained_query`, and `timeouts_with_retained_reply` distinguish the fixture outcome from positive packet observations. The reply count is a subset of the query count. Repeatability acceptance continues to use the recorded outcomes and corroboration rules. Measuring a loss percentage requires a separate study.

The report version reflects the selected checks. When combining options, the highest applicable version wins. The portable plan stays at version 1.

| Version | Additional evidence |
| --- | --- |
| 1 | Sealed runs and recorded protocol observations |
| 2 | QEMU resource samples |
| 3 | Sealed bundle storage |
| 4 | Idle guest storage |
| 5 | Retained recovery inputs |
| 6 | Controller UTC windows |
| 7 | Controller process measurements without clock identities |
| 8 | At least one controller measurement with clock identity |
| 9 | Managed journal storage before and after the selected runs |

### Measure recorded study duration

Add `--include-timing` to `chameleon evidence verify-world-repeatability`. The version 6 report keeps the same protocol decisions and exit codes. It includes every selected run, including timeouts and interruptions. Without the flag, the existing report versions are unchanged.

Each run's `timing` preserves the manifest's `started_at` and `ended_at` and gives their difference as `recorded_wall_duration_us`. These are controller UTC readings from reservation to the first recorded finish. They include preparation, exclude subsequent publication and may omit later recovery work. Use the fixture evidence to study application timeouts.

Read `timing_summary` at study or world level. The run list keeps its canonical order. `chronological_experiment_ids` orders starts by time and breaks ties by experiment ID.

| Field | Meaning |
| --- | --- |
| `sum_duration_us` | Sum of individual durations, including any overlap. |
| `span_us` | Earliest selected start to latest selected end. |
| `covered_us` and `uncovered_us` | Time inside the span with at least one selected interval and time with none. |
| `concurrent_us` and `peak_active` | Time with two or more active intervals, counted once, and the highest number active together. |
| `overlapping_pairs` and `touching_pairs` | IDs of intersecting positive intervals with their overlap in microseconds, or IDs with an exactly shared endpoint. `same_deployment` compares the recorded lab binding digests. |
| `strictly_separated` | True only when every interval has positive duration and successive intervals have a positive gap. `zero_duration_ids` lists indeterminate windows. |

Intervals include the start and exclude the end. An empty window contributes no active time. A gap can include other work or unselected runs. Clock adjustments or skew between deployments can change ordering. Use the controller journal and independent exclusion checks to establish exclusive operation.

With `--include-resources` or an option that implies it, `paired_sample_overlap_ns` measures the intersection of two first-to-last QEMU sample intervals within one run on the host monotonic clock. Follow each role's first and last sample references to the original bytes. A zero means the intervals touch or are disjoint. A null means the run lacks two admission-bound roles with at least two samples each. The reads occur separately. Their overlap cannot establish a simultaneous memory peak, a common CPU delta or continuous observation. Keep these nanoseconds separate from the UTC intervals. [Recorded example](CASE_STUDY.md#how-long-did-the-studies-take)

### Include resource observations in a repeatability study

Add `--include-resources` to `chameleon evidence verify-world-repeatability` with the same plan and roots. The default report remains version 1. The option selects a version 2 report with the same outcome rules. A failed protocol observation remains in the report. Both report modes verify the collector roster and retained resource artifacts. An unselected resource artifact, a collector for the wrong deployment type or samples that disagree with their original bytes prevent a report.

For each paired run, `qemu_resources` contains the [verified QEMU samples](COLLECTION.md#verify-retained-resource-samples), including each role's first, last and highest sampled RSS references. Check `paired_generation_verification` for the strength of the process identity check. For Blackout, select `network-smoke run --capture-resources` on every baseline to measure the analysis process. Runs with retained samples include `zero_nic_generation_verification`. A run that finished before the first sample reports an unavailable analysis role. Controls recorded without this option keep the original `unpaired-network-smoke` entry with logical byte counts and an empty role map. A single cohort must have one consistent collector selection.

For a measured study, add `--require-resource-intervals` to the verification command. This includes the resource report and checks every selected run. Blackout needs an analysis interval. Connected runs need both analysis and simulator intervals. Each interval requires at least two observations of the process generation verified at admission, strictly increasing sample times and a measured CPU counter delta. A measured zero delta is valid. The two roles can have disjoint windows.

The report sets `resource_intervals_required: true` and gives the decision in `resource_intervals_met`. Each entry in `resource_interval_issues` identifies the experiment, role and reason. A role can be missing from the report, unselected, unavailable, unbound to admission or missing a second sample. An unmet requirement keeps the full report, sets `ok: false` and exits 1 even when the recorded protocol outcomes passed. Use `--include-resources` alone for descriptive review. Neither mode treats discrete samples as continuous coverage.

Each world's `resource_summary` covers all selected runs, including those with unmet outcomes. It separates analysis and simulator samples and lists every run tied for the highest sampled RSS. `interval_runs` counts runs with enough samples to measure a CPU counter change. A single sample can contribute an RSS observation without a CPU interval. Compare CPU deltas with their individual sample windows. Avoid adding the two roles' RSS values because shared pages can appear in both.

The byte totals cover the raw artifacts and normalized event streams. The resource view does not measure complete deployment usage. Use [sealed storage measurement](COLLECTION.md#measure-sealed-evidence-storage) for filesystem allocation of a single run.

The result covers the selected recordings. Establish timing, loss, external isolation, and recovery by exercising the intended lab and its independent qualification controls. [Repeatability and containment gates](ROADMAP.md#release-gates)

### Compare controller usage across worlds

Save [controller measurements](COLLECTION.md#measure-the-controller-process) during each managed run and replay. For the seven-run selection above, keep the original JSON reports and record each file's SHA-256 separately. Pass the ID, path and digest together for each selected experiment. An additional run needs its own entry. Report order is immaterial.

```sh
chameleon evidence verify-world-repeatability "$PLAN" --plan-sha256 "$PLAN_SHA256" \
  --root blackout "$BLACKOUT_EVIDENCE" \
  --root ghost-internet "$GHOST_EVIDENCE" \
  --root broken-internet "$BROKEN_EVIDENCE" \
  --root slow-internet "$SLOW_EVIDENCE" \
  --root custom "$CUSTOM_EVIDENCE" \
  --controller-report "$BLACKOUT_RUN_1" "$REPORT_1" "$SHA256_1" \
  --controller-report "$BLACKOUT_RUN_2" "$REPORT_2" "$SHA256_2" \
  --controller-report "$BLACKOUT_RUN_3" "$REPORT_3" "$SHA256_3" \
  --controller-report "$GHOST_RUN" "$GHOST_REPORT" "$GHOST_SHA256" \
  --controller-report "$BROKEN_RUN" "$BROKEN_REPORT" "$BROKEN_SHA256" \
  --controller-report "$SLOW_RUN" "$SLOW_REPORT" "$SLOW_SHA256" \
  --controller-report "$CUSTOM_RUN" "$CUSTOM_REPORT" "$CUSTOM_SHA256"
```

With controller reports alone, a selection containing any version 2 or 3 measurement produces a version 8 study. A selection of only version 1 measurements still produces version 7. The portable study plan remains unchanged. Every run's `controller_usage` includes the original readings, the recomputed summary, the report digest and the sealed manifest digest. A missing, duplicate, extra, unbound or mismatched report prevents a result. For earlier studies without these files, omit all `--controller-report` arguments. The verifier cannot reconstruct past controller counters from a bundle.

The study and each world have a `controller_usage_summary` covering all selected commands, including unmet protocol outcomes. `sum_cpu_delta_ns` adds their CPU usage. `sum_elapsed_ns` adds the measured durations through publication. Concurrent operations can contribute the same wall time more than once. `max_lifetime_peak_rss_bytes` is the largest process high-water mark and `peak_rss_runs` lists all runs tied for it. A high-water mark may predate the measured command. Guest memory, child processes and external providers are outside this scope.

The study checks each retained QEMU sample window against its [controller command interval](COLLECTION.md#verify-a-controller-measurement) even when resource totals are omitted. A contradiction prevents publication of the entire study report. Use `--include-timing` for the separate controller UTC intervals and `--include-resources` for QEMU observations. On Linux, `--include-spool` keeps the selected evidence and recovery files under inspection while the verifier checks the controller reports. The same protocol checks and exit codes apply with any combination.

#### Check for overlap through publication

To verify a sequential study, add `--require-separated-commands` to the [controller report command](#compare-controller-usage-across-worlds). Supply the original report and digest for every selected experiment. The CLI then requires both `recorded_outcomes_met` and `command_separation_met` to be true for exit 0. To require QEMU sampling as well, combine it with `--require-resource-intervals`. The report records `command_separation_required: true`.

A confirmed overlap yields `command_separation_met: false`. If there is no confirmed overlap but separation cannot be established, the value is `null`. Both cases preserve the report on standard output with `ok: false` and exit 1. Missing or invalid report inputs are errors on standard error. A complete set of legacy reports without clock identities still yields a report, with separation unknown. Omitting the option preserves the original output and exit behavior.

Combining both requirements produces a version 10 study, including when journal reports are supplied. Exit 0 now also requires `resource_intervals_met` and `guest_generations_met`. Collect version 3 controller measurements for every command on the same Linux boot and in the same time and PID namespaces. Each guest role must provide samples bound to a distinct admitted process. The verifier compares PID and process start ticks across all worlds and roles. Reusing a PID with a different start time is allowed.

Inspect `guest_generation_summary` if the combined check fails. Each group in `reused_generations` lists the experiments and roles sharing an identity within a comparable scope. Follow their `qemu_resources.resources` entries to the first and last samples. For commands separated by a positive gap in that scope, `reversed_starts` lists each pair of roles where the later command's guest started before the earlier command's guest. The first entry names the earlier command. Equal process start ticks are possible for different PIDs. A collision or reversed start sets `guest_generations_met` to `false`, even if other runs lack measurements. Otherwise the decision is `null` when `scope_groups` contains multiple groups, `missing_scope_ids` lists older controller reports or `unverified_roles` lists roles without admission-bound samples. Neither result changes the individual protocol, interval or separation decisions.

In a version 8, 9 or 10 study with clocked controller measurements, inspect the top-level `controller_usage_summary.command_windows`. Its `clock_groups` match the Linux boot ID and both time namespace identifiers. Within each group, `chronological_experiment_ids` orders the start of the first reading, breaking ties by experiment ID. Overlapping first readings can leave dispatch order uncertain.

| Pair result | Interpretation |
| --- | --- |
| `separated_pairs` | A positive `gap_ns` separates the end of one final reading from the beginning of the next command's first reading. |
| `overlapping_pairs` | Both inner command intervals were active together for at least `overlap_ns`. |
| `inconclusive_pairs` | The bounds touch, the time spent reading counters obscures the order, or a command has zero measured duration. |
| `incomparable_pair_count` | The two commands use different clocks or at least one lacks a recorded clock. |

Require `strictly_separated` to be `true` for evidence of sequential execution through publication across the selection. A proven overlap sets it to `false`. Otherwise any uncertainty leaves it `null`. Review `missing_clock_ids` and `zero_duration_ids` for affected commands. This check is independent of the recorded world outcomes. It cannot account for unselected runs or demonstrate that a scheduler prevented concurrency.

### Measure storage across a repeatability study

On Linux, add `--include-storage` to `chameleon evidence verify-world-repeatability` with the same plan and roots. This selects a version 3 report and includes the version 2 resource checks. Keep the evidence roots and all selected bundles stable for the duration of the command.

Each run's `storage` records its canonical manifest pin, the digest of the original manifest file, the observation time and [allocation by component](COLLECTION.md#measure-sealed-evidence-storage). The verifier checks the measured raw and normalized file lengths against the resource report. It keeps the root and run directories open, then checks the selected paths, directory inventories and file metadata again before returning totals. A changed measurement or unrecognized file prevents a report.

Each world's `storage_summary` and the top-level summary count the selected bundles, including those with unmet protocol outcomes. `logical_bytes` sums file lengths. `allocated_bytes` includes filesystem-reported file allocation plus `directory_allocated_bytes` for the bundle directories. `components` breaks out manifests, run metadata, normalized events, raw artifacts and any retained artifact indexes. Files outside the selected bundles are excluded.

Allocation can change when bundles move or when the filesystem shares extents. These observations describe the inspected copies. The version 3 totals exclude spools, logs, journals, VM disks and peak usage. If two study plans share control runs, adding their totals counts those controls twice.

### Include recovery inputs across a study

On Linux, add `--include-spool` to `chameleon evidence verify-world-repeatability` with the same plan and roots. This selects version 5 and includes the resource and sealed storage checks. Each selected run must still have its [original recovery inputs](COLLECTION.md#measure-retained-controller-inputs) under the corresponding evidence root. The command also accepts `--include-storage` alongside this flag.

Each run's `storage.spool` identifies the retained input files and their SHA-256 digests. In the world and study summaries, `components.spool` counts the staged files and `directory_allocated_bytes` includes the separate spool directories. These bytes are included in `allocated_bytes`. The report counts only the selected runs and includes those with unmet protocol outcomes. If verification of any selected spool fails, the command returns an error without partial totals.

The verifier holds four directory descriptors per selected run until it completes the study. A maximum-size plan of 16 recorded runs needs 64 of these descriptors plus transient file reads and the process's other open descriptors. This limit applies to the offline selection of experiments. It does not set the number of guests in a network.

### Verify idle guest storage around a study

Save the [idle preflight output](COLLECTION.md#measure-idle-guest-storage) for each deployment before its first selected run and after its last. Keep the SHA-256 digest of each original file independently, including the final newline. Use the zero-NIC `network-smoke` preflight for Blackout and the paired preflight for each connected world. Keep the resulting ten files outside the evidence bundles.

Add one `--idle-storage WORLD BEFORE BEFORE_SHA256 AFTER AFTER_SHA256` argument per world. For example, in Bash, prepare the evidence paths and independently recorded digests in arrays indexed by world name.

```bash
# Define evidence, before, before_pin, after and after_pin as associative arrays.
args=()
for world in blackout ghost-internet broken-internet slow-internet custom
do
  args+=(--root "$world" "${evidence[$world]}")
  args+=(--idle-storage "$world" "${before[$world]}" "${before_pin[$world]}" \
         "${after[$world]}" "${after_pin[$world]}")
done
chameleon evidence verify-world-repeatability "$PLAN" "${args[@]}"
```

The idle option alone selects version 4. Each world's `idle_storage` holds its [pinned allocation comparison](COLLECTION.md#compare-idle-guest-storage). The verifier checks that every role's first disk observation precedes `run_window_utc.earliest_start` and every final observation follows `run_window_utc.latest_end`. Equal timestamps fail. The verifier matches the deployment digest and fixture for Blackout. For each connected run it also checks the world digest, both role bindings and both initrd lengths against sealed enrollment. Missing or inconsistent records prevent a report.

Add `--include-resources` for sampled QEMU usage or `--include-storage` on Linux for both resources and sealed file allocation. The idle comparison itself works offline on Windows and Linux. Guest disk changes remain separate from both bundle and spool storage totals. UTC checks rely on the original clocks and cannot establish which operation caused a change or how much space was used at peak.

### Verify journal storage across a study

Use the [managed journal observer](COLLECTION.md#measure-managed-journal-storage) twice on each deployment, once before the first selected run and once after final publication. Keep the paired and zero-NIC journals in their original local filesystems. Record the ten report digests independently. Do not schedule unrelated experiments between readings on that deployment. Each pair must use version 2 observations taken during one Linux boot. Different deployments can run on different hosts.

Add one `--journal-storage WORLD BEFORE BEFORE_SHA256 AFTER AFTER_SHA256` per world. For example, use Bash associative arrays indexed by world name.

```bash
# Set evidence, journal_before, before_pin, journal_after and after_pin for each world.
args=()
for world in blackout ghost-internet broken-internet slow-internet custom
do
  args+=(--root "$world" "${evidence[$world]}")
  args+=(--journal-storage "$world" "${journal_before[$world]}" "${before_pin[$world]}" \
         "${journal_after[$world]}" "${after_pin[$world]}")
done
chameleon evidence verify-world-repeatability "$PLAN" --plan-sha256 "$PLAN_SHA256" "${args[@]}"
```

The version 9 or 10 report keeps each pinned comparison in `worlds[].journal_storage`. The first read must finish before the earliest selected start and the second must begin after the latest selected end. Check `run_window_utc` for those bounds. The verifier matches each deployment binding and profile. It checks the recorded boot against any supplied DNS scope, sealed paired admission and version 2 or 3 controller measurement.

The change in run count must equal the number of selected experiments. The verifier extends the first reservation digest with the selected IDs in order of UTC start and requires the final digest to match. Tied starts within one deployment prevent a result. When [controller measurements](#compare-controller-usage-across-worlds) prove a different order on the same clock, the verifier rejects the study. Overlapping or incomparable readings cannot establish a reversal.

`journal_storage_summary` counts each deployment once. It reports before, after and signed changes for controller runs, lifecycle events, logical bytes and allocated bytes. Repeated deployments or a shared journal file or state directory on the same boot prevent a total. Totals include runs with unmet protocol checks. They stay separate from idle guest storage, evidence bundles and spools. A matching sequence cannot identify the writer responsible for every byte or establish peak usage. [Trust assumptions](THREAT_MODEL.md#journal-allocation)

### Compare two studies with one replaced cohort

Prepare two [repeatability plans](#verify-recorded-repeatability-across-worlds) that keep the same five effective world hashes. Replace all runs in one world with distinct runs. Keep the IDs, manifest pins and DNS scopes in the other four worlds unchanged. The command identifies the replaced world from the two selections. Supply the five original roots and one root containing its replacement runs. Set `BASELINE_SHA256` and `CANDIDATE_SHA256` to the independently saved digests from preparation. Here the optional `--plan-sha256` flag takes both digests in the same order as the plans. Neither study is opened for evidence verification until both plans match.

```sh
chameleon evidence compare-world-repeatability "$BASELINE_PLAN" "$CANDIDATE_PLAN" \
  --plan-sha256 "$BASELINE_SHA256" "$CANDIDATE_SHA256" \
  --root blackout "$BLACKOUT_EVIDENCE" \
  --root ghost-internet "$GHOST_EVIDENCE" \
  --root broken-internet "$BROKEN_EVIDENCE" \
  --root slow-internet "$SLOW_EVIDENCE" \
  --root custom "$CUSTOM_EVIDENCE" \
  --candidate-root "$REPLACEMENT_EVIDENCE"
```

The verifier opens the original sealed runs and checks the combined event, log and artifact budgets across the distinct selection. It verifies the shared controls once, including resource records. The `controls` array contains these results. Each side's `cohort` contains the observations, original evidence references and outcome checks for the replaced world. `run_count` is that cohort's denominator. `shared_run_count` counts reused controls and `distinct_run_count` counts every experiment once.

The `observations` rows group values by field and list the contributing experiment IDs on each side. `fraction_changed` compares the counts divided by their respective denominators. Incomplete runs contribute to the denominator. Null values represent missing or inapplicable observations. A zero count describes the supplied records and cannot establish absence of activity. Compare the enrollment digests and neighbor modes alongside `configuration_differences` before interpreting outcomes.

Exit zero and `ok: true` mean the comparison verified. Check `baseline.recorded_outcomes_met` and `candidate.recorded_outcomes_met` separately. An unmet shared control makes both false. A changed pin, incompatible selection, malformed artifact or exceeded budget prevents a comparison. Preserve the private plans and sealed bundles to reproduce the result.

## Verifying a saved report

The standalone verifier and the research workspace use the same [evidence directory and manifest checks](../chameleon/research_evidence.py). The standalone command opens the runs selected by the report directly, without loading the workspace inventory or its network study handlers. To measure fresh-process verification time with a fixed synthetic report, use the [installed performance check](INSTALL.md#measure-offline-report-verification).

Verify a workspace export or a successful CLI comparison with per-run manifest digests. Supply the original baseline evidence directory and the candidate evidence directory if they differ.

```sh
chameleon verify-report report.json /path/to/baseline/evidence --candidate-root /path/to/candidate/evidence
```

The command reads the cohort IDs and manifest digests from the saved report, then opens those runs under the supplied local roots. It verifies their manifests and retained evidence, recomputes the selected comparison, and checks every report field against the recomputed result. JSON formatting can vary. The verification output includes the SHA-256 of the actual saved file, the comparison kind, and the verified run identities. A missing, changed, or incompatible report or bundle produces an error and exit status 1.

The workspace's **Open saved report** action performs the same verification with the evidence roots enrolled at service startup. Choose the original candidate source when it differs from the report kind's default. A verified report can be explored down to the original raw bytes or exported again byte for byte. [Research workspace](RESEARCH.md#browser-workspace)

## Export a verified HTML comparison

The v0.2 CLI can turn a saved strict comparison into one offline HTML file on Linux. After the [synthetic example](#try-a-comparison-without-a-vm), run the following command from the same private working directory.

```sh
python -m chameleon export-html comparison-demo/comparison.json comparison-demo/evidence comparison-demo/report.html
```

For separate candidate evidence, append `--candidate-root /path/to/candidate/evidence`. Choose a new `.html` name in an operator-owned mode 0700 directory outside both evidence roots. Use simple Linux path components with letters, digits, dots, hyphens and underscores. Existing files and linked paths are refused.

The exporter checks the saved report against sealed evidence before publishing the mode 0600 file. It returns the saved JSON digest, HTML digest and HTML byte count. Keep the digests separately. Open the HTML locally to read the limitations, retained findings and counts of omitted records. Expand a finding to see each run's coverage and event references. The file has no scripts or remote assets. It can contain sensitive paths, world settings and run identifiers.

Opening an offline copy does not recheck the original evidence. Retain the JSON and bundles for [independent verification](#verifying-a-saved-report). The exporter rejects descriptive fixture profiles and fails if the rendered file would exceed 16 MiB.

## Preparing a replay

```sh
python -m chameleon replay prepare runs SOURCE_ID
```

Replay preparation verifies a completed source with complete observations and verified cleanup. The plan preserves its fixture digest, effective world and timeout, baseline identity, required coverage, and collector versions. It identifies the source with `source_experiment_id` and `source_manifest_sha256`. To prepare from an independently recorded revision, pass its digest as `--manifest-sha256`.

When the source retains a verified broker inventory, replay preparation also records each logical environment instance and its effective topology digest in `network_environments`. Version 2 plans include each distinct canonical topology once in `network_plans`, preserving its per-machine worlds, addresses, services, and directed permissions. Use the workspace's topology export or save a standalone topology for `chameleon network validate` and the topology editor.

```sh
chameleon replay export-topology "$EVIDENCE_ROOT" "$SOURCE_ID" "$INSTANCE_ID" \
  --manifest-sha256 "$SOURCE_MANIFEST_SHA256" > recorded-topology.json
```

The file contains the exact canonical topology bytes. Its SHA-256 is the selected instance's `plan_sha256`. Use the normal provider enrollment and qualification workflow for a live deployment. [Network environment schema](WORLDS.md#network-environments)

For reviewed paired network smoke runs, preparation also reconstructs the analysis evidence from the original framed console. The derived stdout, trace, supervisor wait, exit status, normalized events, and coverage must match the sealed records before the plan is issued.

## Executing a Blackout replay

```sh
python -m chameleon replay execute "$SOURCE_ID" --lab "$LAB" --state "$STATE" \
  --manifest-sha256 "$SOURCE_MANIFEST_SHA256"
```

Set `SOURCE_MANIFEST_SHA256` to the plan's `source_manifest_sha256`. A supplied pin must match the opened source before artifact verification and provider admission. The command reconstructs managed Blackout observations and checks the recorded fixture, VM, snapshot, baseline digest, collector versions, and required coverage. Execution uses the recorded effective world and timeout. The controller allocates a fresh run ID and verifies paused admission. New evidence records both `replay_of` and `replay_source_manifest_sha256`. Run-ID-only replay remains available and records the digest of the source it verifies. Keep the deployment and private state root enrolled through cleanup. [Blackout operations](INSTALL.md#blackout)

For an enrolled zero-NIC network smoke source, use the same ID and manifest digest with `chameleon network-smoke replay`, its original `--lab` and `--state`, and `--operator-authorized`. [Zero-NIC operations](INSTALL.md#zero-nic-network-fixture)

Before opening controller state, the zero-NIC replay command reconstructs the analysis from the original framed console. The derived stdout, trace, supervisor wait, exit status, normalized events, and coverage must match the selected sealed run.

### Execute a paired replay

Use the original paired enrollment and state directory on the authorized lab. Supply its [paused qualification and control pins](INSTALL.md#run-recover-and-replay) and the same optional collector flags used for the source run.

```sh
python3 -m chameleon paired replay "$SOURCE_ID" --lab "$LAB" --state "$STATE" \
  --qualification "$PAUSED_RUN_ID" "$REPORT_SHA256" --ruleset "$RULESET" \
  --link-controls "$BEFORE" "$BEFORE_SHA256" "$AFTER" "$AFTER_SHA256" \
  --manifest-sha256 "$SOURCE_MANIFEST_SHA256"
```

Replay checks the source manifest, paired deployment, world digest, timeout, and collector policy before executing. It also reparses the sealed simulator readiness and any selected packet, HTTP, and QEMU resource artifacts. If the selected HTTP collector did not retain an export, replay verifies the source's unavailable HTTP coverage and keeps the collector enabled for the new run. Paired resource observations retain separate analysis and simulator series. A successful replay seals a new bundle linked to the source ID and manifest digest. [Paired operations](INSTALL.md#paired-connected-worlds) · [Host resource observations](COLLECTION.md#host-qemu-resource-observations)

## Verifying a completed replay

Verify both retained bundles using the completed replay's recorded source ID and manifest SHA-256. The optional `--manifest-sha256` identifies a previously reviewed replay bundle. Use `--source-root` when the original lives in another private evidence directory.

```sh
chameleon replay verify "$EVIDENCE_ROOT" "$REPLAY_ID" \
  --manifest-sha256 "$REPLAY_MANIFEST_SHA256"
```

The read-only report checks both sealed bundles and their matching fixture, world, timeout, lab and baseline, collector versions, and required coverage. For paired runs it also reconstructs both analysis captures, checks the same typed pair enrollment, and reparses both original readiness receipts. It identifies each manifest and reports the two exit codes independently. Use a comparison report to analyze behavioral differences. [Comparison reports](#research-comparisons-and-replay)

For sources with broker inventories, version 2 lineage verifies the exact effective topology for each recorded environment instance. A changed instance roster or a plan assigned to a different instance stops lineage verification. The report lists the matched instance and plan digests.

Both bundles need complete evidence, verified cleanup, and a recorded exit code. Replay bundles without a recorded source digest cannot establish an exact revision through this check. Keep the original and replay bundles under trusted custody. Live replay admission and containment remain separate qualification steps.

To share just the world, run `python -m chameleon world export examples/ghost-internet.v1.json`. Its output is a standalone effective world document and can be loaded by `world validate` or `world compile`.
