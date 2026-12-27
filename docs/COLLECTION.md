# Bounded capture ingestion

The collection adapters accept bytes already collected for a known run. They keep the original artifact and check its declared collector against the experiment before writing to the evidence bundle. A collector supplies its own capture readiness, clock alignment, loss, and observation window. Ingestion never sets a run outcome or marks a collection scope complete. [Evidence bundles](EVIDENCE.md)

| Entry point in `chameleon.collection` | Accepted input | Evidence written |
| --- | --- | --- |
| `ingest_dns_pcap` | Classic PCAP 2.4 containing untagged Ethernet and IPv4 UDP traffic on the fixed `fixture.test` simulator DNS path | The raw capture and eligible DNS query/response events. Locators span the original record header and captured frame. |
| `ingest_http_log` | Bounded JSON Lines output from the enrolled NGINX simulator for the reviewed network fixture | The original server log and linked request and response events for eligible lines. Both event locators point to the same line. |
| `ingest_fixture_stdout` | The selected reviewed fixture's JSON Lines stdout | The original stdout artifact. A typed report points to each statement's exact byte range and identifies it as fixture-origin. |
| `ingest_blackout_smoke_console` | Bounded serial log for the reviewed Blackout smoke guest supervisor | The original serial log. A typed report identifies each decoded stream and its exact byte range in the console. |
| `ingest_blackout_smoke_trace` | The pinned, merged strace format for the Blackout smoke fixture | Original strace bytes and attributable positive process and filesystem observations. |
| `ingest_blackout_smoke_wait` | The guest supervisor's bounded, structured strace wait receipt | Original receipt bytes, observed wrapper outcome and status, independent diagnostic stderr, and available setup failure codes. |
| `ingest_qemu_resource_capture` | A run-bound capture from the enrolled host QEMU resource reader | The original capture and one resource event per sample. Each locator includes the sample metadata and unmodified stat record. |

The DNS decoder checks packet and wire-format boundaries and matches responses against earlier questions using the transaction, question, and observed endpoint pair. Its current profile supports direct IPv4 A answers and the authorized NXDOMAIN response. Capture completeness remains unknown, even for an empty or wholly decoded file. Malformed or unsupported records, ambiguous transactions, and truncated captures remain identifiable. The decoder does not validate packet checksums or cover IPv6, VLAN tags, reassembly, EDNS, TCP, or HTTP. Timestamp submicroseconds are recorded in health and preserved in the original bytes. [Classic PCAP specification](https://www.ietf.org/archive/id/draft-ietf-opsawg-pcap-09.html) · [DNS format](https://www.rfc-editor.org/rfc/rfc1035.html)

The HTTP adapter checks the observed method, host, target, local simulator address and port, and status against the fixed fixture profile. The NGINX JSON line supplies one server-side timestamp for the response status and the corresponding request. Client delivery and round-trip timing require separate observations. The offline reader bounds the capture to 4 MiB, 4,096 records, and 8,192 bytes per line. Log parse health records omissions and limits, while capture completeness stays unknown. [NGINX log format](https://nginx.org/en/docs/http/ngx_http_log_module.html)

The generated simulator access log records only requests whose TCP peer is the enrolled analysis guest address, `192.0.2.1`. Simulator-local startup checks use the simulator address as their source and retain their wire replies in a separate startup record. A trusted producer must establish that the enrolled NGINX configuration was active and that the host policy bound the analysis address to its own TAP. The version 1 log rows keep their existing schema. [NGINX address matching](https://nginx.org/en/docs/http/ngx_http_map_module.html) · [Conditional access logging](https://nginx.org/en/docs/http/ngx_http_log_module.html#access_log)

The fixture decoder validates ordering, framing, the selected fixture identity, and bounded field values. A complete receipt stream can describe an unavailable probe. The inspection result retains valid earlier receipts when later bytes are invalid. Fixture exit statements remain self-reports. Process, filesystem, network and controller exit observations must come from independently attributable collectors or the launcher.

## Blackout smoke console

Read the enrolled console after independently confirming guest shutdown. Set the reader limit to 256 KiB and declare collector `blackout-smoke-console` version `1`. The console log retains the guest supervisor frames in their original order and preserves other boot and shutdown output. Each frame is a line with prefix `CHAMELEON_BLACKOUT_SMOKE_V1 `. After `BEGIN`, the supervisor sends `STDOUT`, `TRACE` and `WAIT` in order followed by `END`. Each stream line has two space-separated fields after the name. A payload uses a lowercase SHA-256 digest followed by canonical Base64. An omitted stream uses `OMITTED` followed by `limit` or `unavailable`. The respective payload limits are 3,584 bytes, 128 KiB and 4 KiB.

The decoder retains earlier validated frames when later framing fails and reports an incomplete or overflowing console explicitly. The digest checks transport consistency. The console report records framing and stream presence independently of coverage, containment, or experiment outcome. Interpret stdout, trace observations and launcher status under their respective source and clock limitations.

If a supervisor read fails, it keeps the bounded stdout and trace prefixes it already received. An unread stream is unavailable. An overflowing stream is omitted in full with the reason `limit`. The unavailable wait record carries a bounded failure stage, kind and optional error number. The version 1 record has room for one failure. A later error stopping the tracer or closing its streams leaves the earlier read error intact. Even a retained terminal trace line cannot establish the fixture exit or complete coverage without a valid wait record. The same rule applies to network smoke captures. Existing guest images retain their original supervisor. Rebuild and enroll a new image to use the updated receiver.

The trace parser supports the fixed launch paths and arguments and the reviewed `activity.txt` scratch path. It requires successful calls for file effects, terminal wait markers for process exits, and matching fork and exec records for parent links. It leaves unsupported and ambiguous observations explicit. Event locators refer to the retained strace bytes, including the original fork and exec span for an attributed child. Wait receipts describe the supervisor's direct child, strace. Observed tracee exit and fixture self-report are recorded separately. [Fixture contract](../fixtures/README.md)

### Verify retained Blackout observations

Use the previously recorded sealed manifest SHA-256 to check a managed `blackout-smoke` bundle. The verifier replays the supported observations from the retained evidence and checks them against the stored events and coverage. Use the original bundle for this offline check. [Evidence bundles](EVIDENCE.md)

```sh
chameleon evidence verify-blackout-observations "$EVIDENCE_ROOT" "$RUN_ID" \
  --manifest-sha256 "$MANIFEST_SHA256"
```

The `retained-blackout-observations` report gives the recorded evidence status and exit code, counts for observed event types, coverage records, and each retained source's byte length and SHA-256. A verified report can contain partial or unavailable coverage and a `null` exit code. Retained positive observations stay visible in partial evidence. Missing event types or unavailable scopes leave absence indeterminate. The command checks recorded observations and leaves current deployment containment and live execution to separate qualification. [Blackout operations](INSTALL.md#blackout)

Add `--include-collection` for the version 2 report. It includes the fixture identity, execution and cleanup outcomes, and the manifest's prefix and interruption flags. The `collection` field is null when the console was never retained. Otherwise it records framing problems, each decoded frame's byte range in the console and the corresponding stream artifact or omission reason. The fixture receipts and trace each report their first parsing issue and total issue count. The wait record reports the tracer's status, stderr length or omission, and any bounded failure stage, kind and error number. The report excludes raw guest messages. A malformed wait sets `invalid_wait`. An omitted wait has an omission reason in its frame.

Read the top-level `exit_code` and coverage for the experiment result. A successful tracee exit or a fixture's own completion message can survive a later collector failure. The interruption flag records the manifest limitation and cannot establish which operation failed. The default command retains the version 1 format.

### Quiet Blackout control

The `blackout-quiet` fixture prints one completion receipt. Its trace collector verifies a single reviewed process lifetime, the exact stdout pipe write, read-only opens, and normal exit. Complete coverage requires the original supervisor framing, matching receipt and exit evidence, and uninterrupted capture. An unexpected traced syscall, extra process, malformed trace, or incomplete capture keeps any verified positive observations and withholds file absence. [Enrolling the quiet control](INSTALL.md#enroll-the-quiet-control) · [Trace profile](../chameleon/blackout_profile.py)

For a complete quiet run, `verify-blackout-observations` returns three `observed_absence` coverage records for file creation, modification, and deletion in the retained guest trace. Each record gives the guest-clock window and supporting trace artifact. Partial and unavailable quiet runs return an empty `observed_absence` list. The research timeline verifies quiet observations before showing their coverage. Strict cross-run comparison retains its controller-clock and fixture-identity requirements. [Comparison policy](COMPARISON.md)

#### Exercise the quiet collector on Linux

Run the opt-in test in an isolated unprivileged worker with only loopback, `NoNewPrivileges`, private temporary storage and permission to trace its own child. Provide the root-owned, read-only [quiet fixture](../fixtures/blackout_quiet.py) at `/fixture/blackout_quiet.py` inside the worker and the reviewed programs at `/usr/bin/python3.14` and `/usr/bin/strace`. From the repository root run

```sh
CHAMELEON_NATIVE_QUIET_TRACE=1 /usr/bin/python3.14 -B -m unittest discover \
  -s tests -p 'test_quiet_blackout_linux.py' -v
```

The test runs the original tracer command and FIFO receiver. The positive case verifies both process events and all three scoped file absences. A second case injects a read error at trace EOF and checks the original trace bytes. A third lowers the receiver's trace budget to one byte to exercise overflow. Both fault cases must withhold absence, exit confirmation and replay. The private test store uses synthetic deployment metadata. Guest boot, credential changes and snapshot recovery require separate VM qualification.

### Controller lifecycle records

New managed Blackout runs enroll `controller-lifecycle` version 1. After verified cleanup, the controller exports up to 256 records from SQLite through the finish that opened publication. Each retained JSON line records the original run ID, journal sequence, UTC timestamp, phase, and error identifier. A normalized `lifecycle` event links to that exact line. Journal sequence preserves record order through wall-clock adjustments.

A pending run reserves the journal from its first event through publication and recovery. Before exporting a lifecycle, the controller checks this whole interval for another run's events, including entries after the export's finish boundary. A conflict leaves publication pending. Unused sequence numbers are allowed. The exported lines alone cannot show which other runs occupied the journal. Keep the protected journal for [history checks](RESEARCH.md#managed-run-status).

The export describes discrete phase entries and recorded controller errors. Use the separate mutation journal and provider observations to establish when libvirt operations took effect. An export that exceeds its bounds is unavailable in full. Publication and acknowledgement retries reuse the same finish boundary. The pinned Blackout verifier replays the lifecycle events alongside the guest observations and any QEMU samples. Replays keep the collector roster from their original experiment. [Evidence bundles](EVIDENCE.md) · [Lifecycle codec](../chameleon/controller_lifecycle_evidence.py)

## Private Ethernet broker

The host-side Ethernet supervisor returns a capture for each enrolled port in one admitted batch. Pass the original bindings and results to `chameleon.ethernet_broker_evidence.ingest_ethernet_broker_capture` with a pending writer that declares collector `ethernet-broker` version `1.0.0`. Include the returned coverage record when sealing the run. The caller owns workload lifecycle, VM shutdown verification, and the run outcome. [Broker evidence ingestion](../chameleon/ethernet_broker_evidence.py)

The collector records a broker write, simulated loss before any write, or an ingress frame consumed without output. The latter also covers successful protocol processing that requires no reply. An incomplete read or failed write yields no completed exchange. Event timestamps mark completed broker observations on the host monotonic clock. Independent workers may report the same timestamp and their relative order is indistinguishable at that clock resolution.

The inventory retains the effective plans and hashes, exact port generations and MACs, exchange counts, and the retirement reason for each environment. Each raw event locator spans a binary row with a `CHE1` marker and three big-endian 16-bit lengths. The lengths describe canonical JSON metadata, the unchanged ingress frame, and any selected output frame, stored in that order. A loss row's second frame is the intended output. A write row records a completed broker-channel write. Guest receipt requires an independent observation. [Frame row encoding](../chameleon/ethernet_broker_format.py)

The writer and verified readers check completed UDP and TCP peer writes against the enrolled ports and reproduce the Ethernet and IPv4 rewrite from the original ingress frame. They reconstruct the exact same-port reply for UDP DNS and proxy ARP. A written TCP service reply must match the enrolled DNS or HTTP frontend and the reversed endpoint tuple in the original ingress frame. For a [simulated HTTP proxy](WORLDS.md#simulated-http-proxy) or [scheduled outage](WORLDS.md#scheduled-http-outages), readers replay the retained TCP exchange from the SYN through each selected response. A retry can carry only the remaining bytes at the acknowledged sequence number. Even a silent ACK can affect this check. The ARP target must match an eligible UDP or TCP peer or a configured DNS or HTTP frontend for that port. The evidence CLI, research API, comparison, and replay use the same readback checks. [Ethernet row verification](../chameleon/ethernet_broker_verify.py)

Simulated-loss records retain the intended egress bytes. The writer and verified readers check their eligibility and rewrite against the enrolled policy before accepting the recorded seeded draw. Broker completion timestamps must fall inside the retained monotonic collection window. A recorded impairment wait must fit between the start of that window and the corresponding completion. [Broker inventory verification](../chameleon/ethernet_broker_inventory.py)

Coverage is partial when rows were retained and unavailable when none were retained. Inventory version 1 records configured policy and enrolled ports. For each retained shaping attempt, the writer and readers recompute the loss draw from the ingress machine's enrolled seed and attempt number. The attempt and broker wait remain in the event and raw row and are excluded from comparison identity. Live TCP state, capture completeness, absence, and guest delivery require independent evidence. Bundle and cohort limits also apply to Ethernet rows. [Evidence limits](EVIDENCE.md#integrity-and-limits)

## Paired network smoke startup

Paired evidence records the two domain and disk enrollments, image digests, simulator boot enrollment, and enrolled peers. The simulator readiness collector retains the first accepted console prefix and an index of the exact link and service records. Reopening startup evidence checks the collector and both artifacts, decodes the prefix against the sealed boot and peer enrollment, and recomputes the digest and byte ranges. [Paired evidence verifier](../chameleon/paired_network_smoke_evidence.py)

Version 2 of the startup index also seals the controller's before-start provider and host link policy digests, its two admitted role identity digests, and the durable readiness digest. Reopening ties them to the exact experiment, deployment, world, boot, peer, and decoded frame ranges. The original version 1 index remains readable and records the guest-local prefix and its locators. Treat the host observation as private evidence. [Host admission receipt](../chameleon/paired_host_admission.py)

Version 4 of the host admission records the paused run and both transfer run IDs, their report digests, the ruleset digest, the final transfer clock sample and the first prestart link observation. The link observation must follow the transfer on the same clock. The controller commits the record with the prestart checks before starting either guest. Recovery uses that record and the original collector reservation, including packet scope and resource identities when enabled. A replay records its own checks. The startup index retains its 4 KiB limit. Earlier admissions remain readable without a qualification record.

For a qualified launch, the initial socket inspection must occur at or after the first link observation on the admitted analysis TAP. The check applies to both closed captures and interrupted prefixes during staging, publication and sealed verification.

For a newly admitted packet capture, the nested host receipt also records the boot ID, namespace device and inode, and analysis TAP ifindex from the verified host topology. This scope is recorded during admission, separately from the packet socket receipt. Strict comparison and corroboration check agreement when both records are available. Corroboration requires an independently supplied scope for earlier captures without the sealed scope. [Strict comparison](COMPARISON.md) · [Corroboration](COMPARISON.md#corroborate-one-network-smoke-run)

The raw simulator console records describe simulator-local checks. The analysis console uses the network smoke trace and wait receipts to establish process coverage and the observed fixture exit.

The paired operator session can opt into `capture_dns=True` for the fixed fixture in any enrolled connected world. It reserves the analysis TAP scope, verifies the locked socket before analysis resumes, and seals the original IPv4 UDP DNS PCAP and the socket receipt after closing the collector. The receipt records the namespace, interface and inode, monotonic observation brackets, kernel drop counters, and any capacity limit. Replay verifies both artifacts, the exact enrolled peer frames, and the DNS records and scopes derived from them. In worlds with a disabled service, packet capture can still provide positive evidence of the fixture's attempts. An unobserved outcome remains unknown. [Paired DNS capture](../chameleon/paired_dns_capture.py) · [Evidence store](../chameleon/network_smoke_store.py)

New captures also retain the original 20 bytes of Linux x86-64 `PACKET_AUXDATA` received with each frame. Receipt schema 3 records the protocol scope and concatenates these records as lowercase `packet_auxdata_hex` in **PCAP order**, including frames with no normalized event. Each record occupies 40 hex characters. At most 512 records fit in the 22,528-byte receipt bound. An empty capture has an empty string. Older schema 1 and 2 receipts remain readable with auxiliary data unavailable. The receipt schema is independent of the `host-pcap` event collector version. [Linux packet layout and flags](https://github.com/torvalds/linux/blob/v7.0/include/uapi/linux/if_packet.h#L92-L111) · [Capture reader](../chameleon/paired_dns_capture_evidence.py)

The kernel can flag a checksum as pending completion (`TP_STATUS_CSUMNOTREADY`) or report validation (`TP_STATUS_CSUM_VALID`). Neither flag is required. Interpret each at the observation point, separately from the checksum calculated over the retained bytes. These flags cannot establish device settings, later checksum completion or delivery to a guest. [Linux receive path](https://github.com/torvalds/linux/blob/v7.0/net/packet/af_packet.c#L3316-L3356)

For a completed managed run, the interval from the first socket inspection through the post-close check must fit the enrolled world's execution limit. A longer interval blocks packet verification, replay and repeatability acceptance. The raw files remain available. Interrupted runs can close the socket under a separate cleanup budget. [Interruption qualification](INSTALL.md#qualify-interrupted-packet-collection) checks the triggering checkpoint within the original execution window.

The PCAP records the original host-realtime `SO_TIMESTAMPNS_NEW` values at nanosecond resolution. The receipt's monotonic brackets describe the capture socket lifecycle. DNS corroboration computes any reported TAP interval from the original PCAP records because normalized UTC events retain only microsecond precision. The socket drop counters describe collection at the observation point. Capture completeness remains unknown even when those counters show zero drops. [Linux socket timestamps](https://docs.kernel.org/networking/timestamping.html#so-timestampns-also-so-timestampns-old-and-so-timestampns-new) · [Linux packet statistics](https://github.com/torvalds/linux/blob/v7.0/net/packet/af_packet.c#L3839-L3856) · [DNS corroboration](COMPARISON.md#corroborate-one-network-smoke-run)

The paired DNS workload starts each receive before its cutoff. If a socket times out early and the cutoff passes before it can wait again, the workload checks the queue once without blocking. It retains any queued datagram as late. An empty queue at that point records a deadline. A missed first receive or a socket error invalidates the attempt. Both the standalone measurement and the queue discipline wrapper use the updated workload. Rebuild and enroll new images with their own pins. Earlier images and receipts retain their original digests.

The paired DNS measurement workload records eight queries with distinct source ports and transaction IDs. Each attempt keeps its guest-monotonic send bracket, a 650 ms cutoff, and the time and bytes of a returned datagram or the elapsed receive cutoff. Managed execution selects the DNS-only TAP collector. The retained measurement verifier requires every original query, validates the enrolled DNS response, and links the guest receipt and exact TAP records. It preserves a guest deadline even when the TAP saw a reply. Userspace observation intervals use the guest clock and include scheduling. Device-specific loss requires additional evidence. Live paired qualification remains pending. [Measurement workload](../fixtures/paired_dns_measurement.py) · [Measurement verification](COMPARISON.md#verify-a-paired-dns-measurement)

The `dns-qdisc` profile takes an initial simulator egress sample before service readiness. After recording all eight attempt receipts, the analysis workload sends one fixed DNS query to the same service. The simulator observes that query at ingress, retires its service processes, and takes the final sample with an empty queue. Readback checks the scheduler settings, seed, namespace, and guest-monotonic brackets. It matches the terminal frame in the simulator console to the original analysis TAP record and checks the full or exact partial UDP checksum form at each point. The interval covers aggregate counters for the selected egress queue, including any control reply and other traffic in the brackets. If the simulator stops before the final record, inspect its original private serial output for `CHAMELEON_SIMULATOR_INIT_V1 QDISC_FAILURE`. PID 1 makes one nonblocking write with up to three source locations from the reviewed queue modules. Match the line numbers to the exact image source. An unknown location, incomplete diagnostic or missing terminal sample cannot verify a queue measurement. The retained KVM controls verified all 48 scheduled queries and six terminal queries at both collection points. [Measurement verification](COMPARISON.md#verify-a-paired-dns-measurement) · [Counter verification](../chameleon/qdisc_statistics.py)

New queue-profile images enroll reciprocal permanent IPv4 neighbors. This keeps the traffic offered by the analysis guest independent of ARP replies, which are subject to the same simulator egress policy as DNS replies. Both guests check the exact neighbor entry and proxy table during setup. The simulator repeats those checks before both queue samples. After service shutdown it also accepts a single exact loopback entry created by local readiness traffic, as described in the [threat model](THREAT_MODEL.md). Earlier dynamic-neighbor runs remain readable with their original mode. [Image enrollment](INSTALL.md#paired-dns-measurements)

The current queue profile also retains up to eight original scheduled queries seen on the simulator ingress socket. Readback matches each retained frame to the corresponding analysis TAP record, applying the same checksum verification as for the terminal query. Each observation reports its position in the schedule and the simulator's guest-monotonic read time. When fewer frames are retained, the report gives the observed subset and leaves the other deliveries undetermined. Older queue records provide their original terminal observation with per-attempt ingress unavailable. [DNS measurement verifier](../chameleon/paired_dns_measurement_evidence.py)

Set `capture_tcp=True` together with `capture_dns=True` to collect TCP setup for the same fixture. The locked filter adds payload-free IPv4 TCP controls between the enrolled analysis peer and the simulator's port 8080. A client SYN provides an attempt locator. A linked outcome requires the matching SYN, SYN/ACK and ACK, or a consistent direct simulator reset. The original PCAP retains the intermediate SYN/ACK. The fixture corroboration and repeatability reports include a `tcp_tap` observation for verified transport captures. A single correlated setup with increasing timestamps and no known capture gaps yields `syn_to_syn_ack_ns`. The interval uses host realtime timestamps on the analysis TAP. It includes endpoint processing and scheduling, and does not measure application response time. Each of `syn`, `syn_ack` and `ack` cites the original PCAP record. Only the SYN and final ACK have normalized event IDs. Repeated setup packets can leave the interval ambiguous even when the connection outcome is known. An incomplete or ambiguous sequence leaves the outcome unknown. [TCP control reader](../chameleon/tcp_control_observation.py) · [TCP connection establishment](https://www.rfc-editor.org/rfc/rfc9293.html#section-3.5)

The combined profile records `host-pcap` version 2 and seals its own transport PCAP and capture metadata. Replay requires the original profile and verifies the reconstructed observations from the retained frames. Positive DNS and TCP observations carry partial coverage over their recorded timestamp extent. The [Ghost Internet run and replay](CASE_STUDY.md#observations) recorded both parts of this profile on KVM.

### Interrupted packet collection

If the socket fails after analysis resumes, the controller can retain the sequence of batches for which the namespace and exclusive socket checks succeeded before and after each batch. An interrupted batch contributes no frames. Failure of the final namespace check also withholds the completed capture. The [diagnostic prefix](EVIDENCE.md#integrity-and-limits) supplies no packet events, timing results, corroboration or replay eligibility. The analysis trace and simulator HTTP log are collected independently.

For an existing paired deployment, a controller test can observe the last verified packet batch after analysis shutdown and before the collector reads final kernel statistics. The observer runs under the execution deadline after the controller checks the run identity, admitted TAP and enrolled peers. Cancellation here retains only the diagnostic prefix. An observer that returns normally leaves the final statistics and namespace checks in force. Cleanup and replay never call the observer.

The prefix stays in memory during normal collection. On a handled failure, the controller attempts to stage it under the run's original admission before reset. If stop fails, the run remains pending and the prefix can be published only after verified recovery. Process death before the staging commit, an exhausted cleanup deadline or a failed write can leave no prefix.

### Inspect paired packets

Use the original manifest digest to inspect all retained analysis TAP packets, or choose one by its one-based PCAP record number. The second command also returns the original 16-byte record header and frame as `raw_base64`. Keep the output private if it includes sensitive packet contents.

```sh
chameleon evidence inspect-paired-packets "$EVIDENCE_ROOT" "$RUN_ID" \
  --manifest-sha256 "$MANIFEST_SHA256"
chameleon evidence inspect-paired-packets "$EVIDENCE_ROOT" "$RUN_ID" \
  --manifest-sha256 "$MANIFEST_SHA256" --record 1 --include-raw
```

The command verifies the whole bundle, capture scope, paired endpoints, normalized packet events and coverage before selecting a record. For earlier admissions without a sealed TAP scope, supply the independently recorded `--dns-scope` values described under [corroboration](COMPARISON.md#corroborate-one-network-smoke-run). The result includes every retained record in capture order, even a SYN/ACK with no event of its own. Use the packet's `raw_ref` for the header and frame, and `frame_sha256` for the frame alone. Timestamps are decimal strings in host realtime nanoseconds.

Check `scope` before interpreting the result. A closed capture reports `retained-paired-packets` and includes the kernel counters. A [diagnostic prefix](#interrupted-packet-collection) reports `retained-paired-packet-prefix` with `capture_completeness` set to `incomplete`. Both `kernel_packets` and `kernel_drops` are `null`. The prefix always requires the sealed TAP admission, even when you supply an independent scope.

| Field | Interpretation |
| --- | --- |
| `udp_checksum_form` | `full` verifies over the datagram, `partial` matches the folded pseudo-header sum, `omitted` means a zero field and `unverified` means the byte checks failed. TCP records have `null`. |
| `kernel.checksum_status` | `not-ready`, `valid` or `unreported` reflects the checksum flags in the original status word. Older receipts have `kernel: null`. |
| `kernel.raw_ref` | The exact 40 ASCII bytes of the auxiliary record in the receipt. Compare this range with `kernel.raw_hex`. |
| `packet_records` | Total records in the capture, even when selecting one. An empty capture yields zero records. A missing capture fails inspection. |

Keep capture limits and kernel drops with the report. Completeness remains unknown even when the counters agree. Use [DNS measurement verification](COMPARISON.md#verify-a-paired-dns-measurement) for matching to independent observations.

### Inspect the retained analysis console

A timed-out run can retain boot output even when no fixture events were recorded. Use the original manifest digest to inspect the sealed analysis console from a paired or zero-NIC network smoke run.

```sh
chameleon evidence inspect-network-smoke-console "$EVIDENCE_ROOT" "$RUN_ID" \
  --manifest-sha256 "$MANIFEST_SHA256" --offset 0 --limit 4096
```

The command verifies the bundle and decodes framing across the retained console (up to 256 KiB). It returns the requested bytes as Base64, their byte range, and the artifact digest. Pass `next_offset` as `--offset` until it is null. Each response includes up to 32 KiB of raw data. An empty console has a null byte range. A missing artifact fails inspection. Treat decoded bytes as untrusted and keep them private. Guest messages and framing alone cannot establish the cause of a timeout, fixture exit, or coverage. The `recorded` fields come from the sealed manifest.

## Network smoke filesystem control

Images built with `--fixture-version v2` enroll `network-smoke-strace` version 2. Alongside the reviewed process start and exit, this collector records successful creation, modification, and deletion of the fixture's one scratch file. It attributes writes to the descriptor returned by the reviewed create call and requires a verified close before attributing deletion. Each event retains the exact syscall byte range. The v2 profile requires all three filesystem observations for complete required evidence. Interrupted or incomplete traces can retain independently attributable positive events. [Trace parser](../chameleon/network_smoke_trace.py) · [Fixture build](../fixtures/README.md#network-smoke)

The fixture digest selects the trace version and required coverage in the reservation and replay checks. Version 1 uses its original process-only profile. The v2 trace covers the reviewed file under the guest strace clock. The [Ghost Internet run and replay](CASE_STUDY.md#observations) verified all three file operations in the v2 trace.

For either version, a completed managed analysis requires the original console. The research API, comparisons, corroboration, repeatability reports and replay preparation check the extracted stdout, trace and wait records against its frames. A failed wait can leave verified process observations, including a process exit, while the fixture exit remains unconfirmed. A partial standalone import without a console can still expose its retained observations. [Analysis verification](../chameleon/network_smoke_analysis_evidence.py)

## Paired simulator HTTP access rows

A relay-capable simulator image exports bounded NGINX access rows over its existing output-only serial console. The supervisor pins the private log inode before launch and verifies an empty source at startup. The configured NGINX access log uses unbuffered writes and includes requests from the enrolled analysis address. [Guest relay](../chameleon/simulator_guest.py) · [NGINX access logging](https://nginx.org/en/docs/http/ngx_http_log_module.html#access_log)

Set `capture_http=True` in the paired operator session for an HTTP-enabled world to seal the exported rows. Admission requires the boot-bound source marker in the first retained startup prefix before analysis runs. After analysis stops, the controller allows the relay a bounded interval before stopping the simulator. It reads the stopped simulator's enrolled console, retains the original access-log bytes, and records both byte ranges for each row. The host selection controls evidence publication. The relay-capable image emits bounded console markers whenever HTTP is enabled. [Paired host workflow](../chameleon/paired_network_smoke_backend.py) · [HTTP evidence index](../chameleon/paired_http_evidence.py)

Each eligible access row contributes linked server-side request and response observations with partial coverage. An empty or interrupted export leaves unobserved scopes unavailable. A malformed stopped export records an HTTP collection diagnostic and preserves independently established analysis evidence. Replay checks the exact selected collector, console, source marker, original log, and reconstructed events. Compare the server record with the fixture receipt to check whether their status codes agree. The [paired KVM study](CASE_STUDY.md#observations) verified this agreement. Capture completeness remains unknown.

## Measure the controller process

For a managed Linux experiment, append `--measure-controller` to `blackout run`, `replay execute`, `network-smoke run`, `network-smoke replay`, `paired run` or `paired replay`. This option is independent of the guest collector selection. Use a fresh CLI process for each operation. Save the entire standard output in a new private file outside the evidence and state directories. Keep its SHA-256 and the published manifest digest independently.

The measurement brackets dispatch through enrollment, any replay source checks, execution, cleanup, publication and the controller's journal acknowledgement. It excludes argument parsing and final JSON output. A controller error can end the operation earlier. A run and its replay each need their own report and manifest pin.

Version 3 of `controller_usage` records the Linux boot ID and the device and inode of the calling thread's time and PID namespaces in both samples. The controller needs access to its own process directories on procfs, both namespace descriptors and the kernel boot ID. An unreadable initial identity prevents dispatch. A changed or unreadable final identity leaves the measurement unavailable. Treat these host identifiers and the report as private lab data.

Read `controller_usage.status` alongside the normal command exit code, `status` and `record`.

| Value | Meaning |
| --- | --- |
| `recorded` | The controller acknowledged one matching published manifest. Failed experiments with verified cleanup can also have valid measurements. |
| `unbound` | The counters could not be linked to a single acknowledged publication. Check for pending recovery or QEMU observations outside the command interval. |
| `unavailable` | The final sample was unavailable or inconsistent. The original command result is preserved. |

An unavailable initial reading stops the command before dispatch. A failed command can also return a diagnostic without a run record. Never retry an experiment solely because the measurement is missing. Check [controller status](RESEARCH.md#managed-run-status) first.

### Verify a controller measurement

Use the sealed experiment ID and the original report file. For a replay, select the successor's manifest. The verifier accepts a regular single-link report of up to 32 KiB. It checks the exact report bytes before decoding them, matches the settled record and lineage to the pinned bundle, recomputes the counter summary and verifies the retained evidence. Only recorded measurements qualify. Verification runs offline on Linux and Windows. You can also [verify all selected reports together](COMPARISON.md#compare-controller-usage-across-worlds).

```sh
chameleon evidence verify-controller-usage "$EVIDENCE_ROOT" "$RUN_ID" \
  --manifest-sha256 "$MANIFEST_SHA256" \
  --report "$REPORT" --report-sha256 "$REPORT_SHA256"
```

The verifier checks that both readings identify the same clock and PID namespace. A sealed paired host admission and any DNS scope pinned in a study must agree with the controller boot. The time, PID and network namespaces must have distinct identities. For a qualified paired launch, the controller must share the recorded time namespace and the first link observation must fall within the measured interval, including its endpoints. Version 2 measurements lack the PID namespace but still support clock comparisons. Version 1 measurements can verify their own counters only.

Each sample keeps the two host monotonic timestamps surrounding the reads. `elapsed_ns` runs from the end of the first sample to the start of the second. `cpu_delta_ns` subtracts the two [process CPU clock](https://man7.org/linux/man-pages/man3/clock_gettime.3.html) readings across all controller threads. Its interval includes some sampling overhead. CPU time can exceed elapsed time with concurrent threads.

Both the single-guest and paired pollers timestamp QEMU observations inside the controller command. The first and last observations for each sampled role must fit between `start.after_ns` and `end.before_ns`, inclusive. The stored coverage end is one nanosecond past the final observation. The verifier checks the coverage against the original QEMU capture before accepting the measurement. An unavailable role contributes no interval. Guest clocks and UTC timestamps cannot supply a missing bound.

A contradiction at publication leaves the counters unbound and preserves the original experiment result. An offline check refuses a contradictory report even if the caller supplies a matching digest for the altered bytes.

The [Linux resource usage](https://man7.org/linux/man-pages/man2/getrusage.2.html) readings retain each `RUSAGE_SELF` maximum resident set size in KiB. `lifetime_peak_rss_bytes` converts the last reading to bytes. An earlier allocation can set this high-water mark before dispatch. It excludes child processes and separate VM and provider processes. Keep it separate from [QEMU samples](#host-qemu-resource-observations) and workload cgroup measurements. Adding individual peaks cannot establish a deployment peak.

## Host QEMU resource observations

The Linux stat reader takes the enrolled QEMU leader PID and start ticks. It reads bounded records from one pinned process directory, verifies the leader and generation, and retains the final raw stat record with byte ranges for CPU counters and RSS. Keep raw stat private because privileged reads can include host process addresses. The caller establishes the observation window and checks the provider generation under its lease in the same boot and PID/time namespace.

The user and system counters report cumulative host thread-group CPU in clock ticks. User time includes time running the guest, so adding guest ticks again would double count it. RSS is an approximate point sample of resident pages, including shared pages. The `host-qemu-stat` collector converts CPU and RSS using the recorded units and records samples on the collector's host monotonic clock. Comparisons report sample counts and observed extrema with raw references. These measurements describe one QEMU process. [Linux process stat implementation](https://raw.githubusercontent.com/torvalds/linux/v7.0/fs/proc/array.c#L535)

For managed Blackout smoke and quiet runs, the sampler requires the active domain ID, PID and process start ticks observed at paused admission. Each running poll must match, even between scheduled samples. A mismatch rejects execution and preserves previously committed samples. These two fixture profiles have no separate sealed admission record for an offline identity check.

New managed Blackout runs attempt the first sample when libvirt confirms the enrolled process is running after the acknowledged resume. The controller attempts at most one sample per second and retains at most 64. Each accepted addition is committed to the private evidence spool before the controller waits again. Successfully retained samples provide partial coverage. When none are retained, the resource scope is unavailable. A short run can finish before the first sample, and optional resource collection can end early after a spool write error. The original guest trace still determines required coverage. Recovery uses the validated staged bytes.

Managed replay reproduces the exact collector profile in the source bundle. Use runs with the same collector profile in comparison cohorts. Pre-resource bundles and pending reservations preserve their original collector list.

For the zero-NIC network fixture, use `network-smoke run --capture-resources` or `NetworkSmokeSession.run(world, capture_resources=True)`. Both reviewed fixture versions support the same single-process limits and coverage rules. The controller commits the paused VM identity before resume. It checks the process against the mutation journal when it stages samples and again at publication, including after a restart. Each new capture must preserve every earlier sample byte. With no guest console, retained samples still provide partial host evidence. They cannot establish the fixture exit or the absence of guest activity. [Single-guest sampling](../chameleon/smoke_resource_sampling.py) · [Admission and readback](../chameleon/network_smoke_resources.py)

For paired network smoke, select `--capture-resources` or set `capture_resources=True` in the Python session. After the acknowledged analysis resume, the controller samples the original analysis and simulator QEMU generations during verified running polls. The collectors `host-qemu-stat-analysis` and `host-qemu-stat-simulator` each retain up to 64 samples, with at most one sampling attempt per role per second. The simulator starts earlier, so its samples cover only the joint observation window. CPU counters include work performed before the first sample. RSS can include shared pages across roles, so report each process separately.

The controller commits each accepted addition to the private spool. Before publication, it verifies both QEMU generation pins against the durable readiness journal. Each sealed role artifact binds the run, deployment, and both process generations, and contains that role's original records. New resource-bearing runs also retain the two original role identities in the host admission receipt. The verifier recomputes their readiness digests and matches each sampled PID and start time to the admitted generation. For a qualified launch, both generation pins are required and neither role may supply a sample earlier than the recorded link observation. These checks apply during staging, recovery and sealed readback. Coverage is partial for a sampled role and unavailable when it has no samples. Replay rechecks the selected profile, artifact role, generation pins, and exact normalized events. A valid run may finish before resources can be sampled, and recovery uses any committed prefix. [Paired collector](../chameleon/paired_network_smoke_backend.py) · [Paired resource format](../chameleon/paired_resource_evidence.py)

### Verify retained resource samples

Use a previously recorded sealed manifest SHA-256 to verify a managed Blackout bundle, a paired network run or a zero-NIC network run that selected resource capture.

```sh
chameleon evidence verify-qemu-resources "$EVIDENCE_ROOT" "$RUN_ID" --manifest-sha256 "$MANIFEST_SHA256"
```

For the zero-NIC network fixture the report contains only the analysis role. When samples exist, `zero_nic_generation_verification` is `admission-bound`. The verifier matches the run, deployment and guest UUID in the sealed admission record, checks each sample against its PID and start ticks, and rebuilds the events and coverage. A selected collector with no samples reports `unavailable`. A zero-NIC network run without this collector has no standalone resource report.

The report rechecks original resource records against their normalized events and reports `sampled`, `unavailable`, or `not-selected` per role. A successful verification can include unavailable or unselected roles. Invalid manifest pins, changed evidence, and unsupported fixture profiles produce an error. Blackout reports the analysis role. Paired runs report analysis and simulator separately. When samples exist, `paired_generation_verification` is `admission-bound` if both process generation pins match the sealed role identities. Earlier readable captures without those identities report `legacy-unbound`.

`sample_interval_ns` is the elapsed host-monotonic time from the first sample to the last. `cpu_counter_delta_ns` is the increase in the observed cumulative CPU counter over that interval. Both are `null` when fewer than two samples exist. `peak_sampled_rss_bytes` is the largest retained RSS sample for the role. The first, last, and peak RSS samples include event IDs and raw byte locators. Use `chameleon evidence inspect` with the corresponding event ID to open its original bytes.

`retained_bytes` reports the logical lengths of all sealed raw artifacts and the full normalized event stream. Use the storage command below to measure the recognized sealed bundle on its current filesystem.

For standalone imports, each artifact attributed to `host-qemu-stat` must have the samples reconstructed from that capture. Comparison rejects a retained capture with no corresponding events even when other captures in the same run have valid samples. A managed run with no retained sample artifact can still report unavailable coverage.

### Inspect the calling cgroup

On Linux, run the following command from the scope you want to observe.

```sh
chameleon evidence inspect-cgroup
```

The command observes the cgroup of the calling process. It requires the full unified cgroup v2 hierarchy at `/sys/fs/cgroup`, verifies the kernel mount and the caller's membership during the read, and accepts a non-root domain cgroup. It returns the original counter file contents alongside the normalized values and descendant counts, with an opaque scope digest for equality checks and a host-monotonic read window. The report omits local cgroup paths and process IDs.

The CPU usage counters are cumulative microseconds for the cgroup and its descendants. Current memory and lifetime peak are kernel memory charges in bytes for that hierarchy. The command reads the peak since cgroup creation without resetting it. The read window dates the observations. A run-wide peak or attribution to an individual QEMU guest, the controller, or libvirt requires a separately enrolled workload and verified membership. [Linux cgroup CPU counters](https://docs.kernel.org/admin-guide/cgroup-v2.html#cpu-interface-files) · [Linux cgroup memory counters](https://docs.kernel.org/admin-guide/cgroup-v2.html#memory-interface-files) · [Resource budget](ROADMAP.md#resource-budgets)

### Measure the native UDP workload

Use a fresh, dedicated, non-root cgroup v2 domain leaf for each measured direct-QEMU batch. Before invoking the command, provision the leaf on the enrolled host with readable CPU and memory counters, start the controller inside it, and keep the launcher and unrelated processes outside. Ensure workloads stay in their inherited cgroup throughout the run. Chameleon reads the existing hierarchy and leaves placement and lifetime under operator control. [Concurrent UDP qualification](WORLDS.md#qualify-concurrent-native-udp-environments)

For a qualification with a fixed memory budget, set `LEAF_BYTES` to the approved finite `memory.max` in bytes. Use the value from the reviewed deployment policy. Supply one positive decimal integer with no sign, separators or leading zeros. Both commands below require the exact value before reserving output or starting a guest. A higher limit, a lower limit or the kernel setting `max` causes refusal. This check never writes the limit. Omit `--require-leaf-memory-bytes` for an observation without an expected value. The flag requires `--measure-workload-cgroup`.

```sh
chameleon network qualify-udp-probe-batch --lab "$BATCH_LAB" \
  --output "$BATCH_EVIDENCE_ROOT" --measure-workload-cgroup \
  --require-leaf-memory-bytes "$LEAF_BYTES" --operator-authorized
chameleon network verify-udp-probe-batch-packet "$BATCH_EVIDENCE_ROOT/$RUN_ID" \
  --manifest-sha256 "$MANIFEST_SHA256"
```

Use the same dedicated cgroup procedure for the six-guest isolation study. Start the controller inside the leaf. Use the run ID and manifest digest from the qualification output.

```sh
chameleon network qualify-isolation-study --lab "$LAB" --output "$EVIDENCE_ROOT" \
  --measure-workload-cgroup --require-leaf-memory-bytes "$LEAF_BYTES" --operator-authorized
chameleon network verify-isolation-study "$EVIDENCE_ROOT/$RUN_ID" --manifest-sha256 "$MANIFEST_SHA256"
```

The controller pins one cgroup and checks its process roster before output reservation, after the entire guest roster passes paused admission, and after verified retirement. It keeps the exact `cgroup.procs` text read immediately before and after each set of counters. The expected roster is the controller alone at the first and last samples, and the controller and exact admitted guests at the paused sample. The operator keeps the leaf exclusive between observations.

At each phase the controller checks the raw counters against the reported values. Each observation must finish after it starts, and successive windows must not overlap. Total, user and system CPU time and the lifetime memory peak can stay constant or increase. Current memory use can fall. If a check fails while the guests are paused, the controller blocks resume and starts cleanup. A failure after retirement prevents publication of a successful measurement.

Native UDP, isolation and DNS verification checks the guest start ticks across the entire run. The controller launches paused guests sequentially in journal order, sorting first by environment instance ID and then by machine ID. Kernel ticks may tie. A decrease in this order contradicts the recorded launch sequence. Exit rows and resume acknowledgments can follow different orders. These ticks do not establish the time of the first packet or application activity.

Measured UDP batch packets use version 2. New isolation packets use version 3 and also retain the listener startup samples. Both include `workload-resources.json` when measured. The verifier recomputes its reported values from the original kernel counter text and matches the guest generations to the batch's exit records. The `workload_resources` summary includes the cumulative CPU usage difference in microseconds across the observations, the lifetime memory peak before and after the workload, and whether the peak increased. Memory is reported in bytes and can include file cache and kernel charges. The final peak remains the cgroup's lifetime maximum, so an unchanged value cannot identify the maximum reached during the run. These totals cover the controller and its admitted direct-QEMU guests together. System libvirt and other provider services require their own verified measurements. [Linux cgroup CPU counters](https://docs.kernel.org/admin-guide/cgroup-v2.html#cpu-interface-files) · [Linux cgroup memory counters](https://docs.kernel.org/admin-guide/cgroup-v2.html#memory-interface-files)

The verifier compares both membership reads at each sample against the expected PIDs. The `membership_verification` field reports `exact-pid-set` for new workload artifacts and `count-only` for earlier UDP batch artifacts. Keep measured packets private because the raw workload artifact contains local process identifiers. The top-level host-monotonic window measures the broker stage. The window in `workload_resources` brackets launch through retirement, before publication. Subtract the start timestamp from the end timestamp in the chosen window to obtain its duration in nanoseconds.

New measurements use version 5 of `workload-resources.json`. Versions 3 through 5 retain the `launch_profile` with the QEMU version, executable and firmware digests, serial limit and aggregate CPU and memory ceilings. Each domain UUID maps to its vCPU count, memory in MiB, PCI slot and digests of the kernel, initrd and kernel command line. Verification matches the domains to the recorded exits and checks the command line for the selected fixture. Isolation studies also bind each initrd digest to its independently retained image receipt. [Launch inputs](../chameleon/native_workload_profile.py)

Version 5 stores three version 4 samples. Each sample records the controller thread's `observer_namespaces.pid` and `observer_namespaces.time` as separate device and inode pairs. The observer pins both namespace descriptors alongside the mount and cgroup namespaces, includes them in the scope digest and checks the current thread against those pins around every observation. All three samples must agree. The verified summary exposes the two pairs once. Earlier artifacts omit these identities. The standalone counter inspection still uses the original counter format.

Version 4 artifacts use version 3 samples. Both version 4 and version 5 artifacts retain memory controls. The observer pins the leaf's `memory.max` and `memory.events.local` files alongside its accounting files. In each sample, `raw` holds two readings of the limit around the counters and one local event record. All six limit readings must agree. Event names must stay the same, and no counter can decrease, including additional counters exposed by the kernel. A discrepancy at paused admission blocks resume. A discrepancy after retirement prevents publication of a successful measurement. Offline verification applies the same checks.

Read `workload_resources.memory_control.limit_bytes` as the sampled leaf setting in bytes. A value of `null` means the kernel reported `max`. An older artifact omits `memory_control` entirely. Neither a finite value nor `max` establishes the effective limit imposed by ancestors. The observer cannot detect a change reversed between samples.

The `events_delta` fields give changes from the first to the last local event reading. The kernel counts reclaim below the low boundary (`low`), throttling above the high boundary (`high`), attempts to exceed the hard limit (`max`), potential allocation failures (`oom`) and processes killed by an out-of-memory killer (`oom_kill`). Inspect the raw samples for the middle reading and any additional fields. These counts apply to the leaf as a whole. They cannot identify a particular guest or establish a cause for a behavioral difference. [Linux memory interface](https://docs.kernel.org/admin-guide/cgroup-v2.html#memory-interface-files)

Open a UDP batch packet in the browser workspace's UDP probes view to follow the resource summary to the original kernel counter record. Both the API and the workspace pin the displayed manifest before inspection. [Browser workspace](RESEARCH.md#browser-workspace)

### Compare repeated native workloads

Choose two to eight completed measurements of the same workload. Record the manifest SHA-256 separately at each publication. Use a fresh dedicated leaf with a unique cgroup path for each run on the same host boot and in the same time and PID namespaces. Keep the command output with the private evidence.

Before repeating a UDP batch, verify its sealed packet, confirm retirement of every guest and check that the journal has no pending run. Keep the original lab file and console logs with that run. The [batch enrollment](WORLDS.md#qualify-concurrent-native-udp-environments) binds each console file by identity. Reusing a populated console fails admission. Under exclusive control, archive the retired files, prepare a fresh empty private console for every member and enroll again using the same journal, guest UUIDs, images and workload settings. Keep the new lab file separately. Run `check-udp-probe-batch` before starting the next measurement. Never truncate a pending run's consoles.

```sh
chameleon network compare-workloads --kind udp-batch \
  --packet "$FIRST_DIRECTORY" "$FIRST_MANIFEST_SHA256" \
  --packet "$SECOND_DIRECTORY" "$SECOND_MANIFEST_SHA256"
```

For qualification, add `--require-observer-namespaces --require-leaf-memory-bytes "$LEAF_BYTES"` to the comparison. With `--require-observer-namespaces`, the version 4 comparison report includes `observer_namespaces_required: true` and requires a recorded PID and time namespace pair in every packet. The flag works with both packet kinds and optional Linux storage measurement.

When present, the two pairs in `workload_inputs.observer_namespaces` contribute to the shared input digest. A change to either device or inode, or a mixture of missing and present identities, always prevents comparison. A series of older packets with no namespace evidence remains readable without the flag and reports the missing checks. Matching identifiers cannot exclude namespace reuse between runs.

Use `--kind isolation-study` for a series of measured isolation packets. The command runs offline and verifies each full packet, including its broker observations, exit records and kernel counter text. It requires exact sampled PID sets, distinct run IDs, pins, cgroup scope digests, launches and process generations. The observation windows must be disjoint. The limit of eight applies to the number of packets read per comparison.

All packets must agree on the recorded boot, packet version and ordered guest assignments. UDP batches also require one common broker version and matching per-environment topology and port digests. Isolation studies require the same enrollment digest, including the recorded image receipts. The `workload_inputs_sha256` field hashes the canonical JSON of `workload_inputs`. Guest command digests are recorded separately per domain because the arguments include a fresh launch ID and runtime file descriptors.

When the first measurement has a launch profile, every other measurement must carry the same profile. The report includes it once in `workload_inputs`. This catches changes such as moving memory from one guest to another while preserving the same total. For each profiled packet the verifier checks every retained guest console against the recorded per-file serial limit. The comparison rejects a mix of profiled and older packets. A series of version 2 workload artifacts remains comparable with a warning about missing launch settings.

For qualification against a reviewed finite limit, add `--require-leaf-memory-bytes "$LEAF_BYTES"` using the same independent byte count selected at launch. Both packet kinds support this option with or without `--include-storage`. Comparison reports from version 3 onward record the required value separately in `required_leaf_memory_bytes`. It refuses the whole series if any packet lacks the reading, reports `max` or differs from the requirement. Without this flag the comparison remains descriptive and can include a series with no recorded limit.

A matching setting does not establish freedom from memory pressure. Inspect each run's local event deltas, including `oom` and `oom_kill`. The comparison preserves those observations even when the sampled limits match. Check ancestor limits and exclusive use separately.

For version 4 and 5 workload artifacts the input digest also covers `workload_inputs.leaf_memory_limit_bytes`. A series can contain one common finite setting or all `null` values for the kernel's `max` setting. A changed setting or a mix of recorded and missing limits prevents comparison. Older series report that the limit is unavailable. Compare `runs[].memory_control.events_delta` across runs to see how often each event occurred under the shared setting. Different event counts are valid observations.

The publication journal and packet readers require distinct argument digests across the entire roster, including guests on separate networks. This check applies to native UDP pairs, UDP batches, isolation studies and shared DNS studies even without resource measurements. A duplicate contradicts the unique launch ID in each QEMU command. Distinct digests alone cannot establish which commands ran. [Launch arguments](../chameleon/qemu_native_launcher.py) · [Publication journal](../chameleon/qemu_batch_journal.py)

The comparison also rejects repeated argument digests across runs and compares guest process start ticks in observation order. The earliest guest in each later run must start at or after the last guest start in the preceding run. Distinct PIDs can share a clock tick. This check keeps kernel start ticks separate from the host monotonic timestamps used for the measurement windows. [Workload checks](../chameleon/native_workload_study.py)

The report sorts runs by the start of observation and names every run tied for each minimum and maximum. CPU deltas are in microseconds. The two durations in nanoseconds distinguish launch through retirement from the broker window. Check `peak_increased_during_observation` before interpreting a lifetime memory peak. The logical packet size counts the original marker and all inventoried artifact bytes. Use [native packet storage measurement](#measure-native-network-packet-storage) for one packet's current filesystem allocation.

On Linux, add `--include-storage` to measure the files used for the whole comparison. For example, to check a pair of measured UDP batches, run

```sh
chameleon network compare-workloads --kind udp-batch --include-storage \
  --packet "$FIRST_DIRECTORY" "$FIRST_MANIFEST_SHA256" \
  --packet "$SECOND_DIRECTORY" "$SECOND_MANIFEST_SHA256"
```

The version 2 report includes each file's logical and allocated bytes in `runs[].storage.files`, including `complete.json`. Each `allocated_packet_bytes` value also counts the packet directory. The top-level `storage` totals cover all packets, and `extrema.allocated_packet_bytes` identifies the smallest and largest allocations with ties. The measurement uses the same verified packets as the CPU, memory and timing comparison. The default version 1 report remains portable.

Keep all selected packets idle for the entire check. The timestamps in `runs[].storage.checked_at_utc` identify when the filesystem was inspected. Copying a packet can change its allocation. A sum can count shared blocks more than once, and it excludes transient files, parent directories, provider storage and journals. Measure peak disk use and quota consumption separately.

Check the controller build, host load, namespaces, cgroup placement and kernel-enforced limits separately. The profile describes enrolled settings. UDP batch packets retain initrd digests without separate image receipts. Scope digests and membership samples alone cannot establish exclusive use throughout a run. The reported ranges describe the selected runs and cannot establish a cause or a deployment capacity limit.

### Measure idle guest storage

Use the enrolled Linux controller account while every guest in the selected deployment is off. Exclude concurrent writers and lifecycle operations for the full check. Choose the command for that enrollment.

| Enrollment | Read-only command |
| --- | --- |
| Blackout smoke or quiet | `chameleon blackout measure-storage --lab "$LAB"` |
| Zero-NIC network fixture | `chameleon network-smoke preflight --lab "$LAB" --operator-authorized --include-storage` |
| Paired connected world | `chameleon paired preflight --lab "$LAB" --include-storage` |

The Blackout command checks the enrolled domain, current snapshot, disk and both boot files using read-only provider requests. It opens no controller journal. The other commands retain all checks and permission requirements of their usual idle preflight. Each returns a `storage` object with scope `idle-guest-storage` only after the final checks succeed. [Blackout reader](../chameleon/blackout_storage.py) · [Zero-NIC preflight](../chameleon/network_smoke_idle_preflight.py) · [Paired preflight](../chameleon/paired_idle_preflight.py)

Read `storage.roles.analysis` and, for paired worlds, `storage.roles.simulator`. Each role gives the first disk inspection time in UTC, the domain binding digest and the following quantities.

| Field | Interpretation |
| --- | --- |
| `disk_virtual_bytes` | Guest-visible QCOW2 capacity |
| `disk.logical_bytes`, `kernel.logical_bytes`, `initrd.logical_bytes` | Host file lengths |
| `allocated_bytes` on each file | Host filesystem allocation calculated as `st_blocks * 512` bytes |
| `total_allocated_bytes` | Sum of those three allocations for the role, or the sum across roles at the top of `storage` |

In the Blackout smoke measurement, a 64 MiB virtual disk occupied 228 KiB on the host. Only the allocated host blocks contribute to the total. The [reader](../chameleon/idle_storage.py) rejects repeated file identities and missing counters. It checks both boot files on the open descriptors and requires matching observations across the preflight. An observed zero allocation is a valid measurement.

### Compare idle guest storage

Run the same [idle measurement](#measure-idle-guest-storage) before the study and after verified cleanup. Save each successful command's entire stdout to a new private file. Use `sha256sum` on each file when collected and record the two lowercase SHA-256 values independently. Retain the original bytes including the final newline. Use a separate pair of reports for each deployment.

The [comparison](../chameleon/idle_storage_comparison.py) runs offline on either Linux or Windows. Supply the original files and the recorded digests.

```sh
chameleon evidence compare-idle-storage \
  --before "$BEFORE" --before-sha256 "$BEFORE_PIN" \
  --after "$AFTER" --after-sha256 "$AFTER_PIN"
```

Require exit zero, `ok: true` and scope `idle-guest-storage-comparison`. The reader checks each digest, the original command scope, profile, deployment and per-role binding identities. It recomputes both levels of allocation totals. Every first-report disk timestamp must precede every second-report disk timestamp. A changed virtual capacity or a different kernel or initrd length makes the reports incompatible. The command rejects missing reports, links, unknown fields and files above 16 KiB.

Each role lists `disk`, `kernel` and `initrd` with separate `logical_bytes` and `allocated_bytes`. Each counter gives `before`, `after` and signed `delta` in bytes. For example, a disk can grow by 4,096 logical bytes while its allocation stays constant. Check the file and role changes even when `total_allocated_bytes.delta` is zero. Growth on one role can cancel a decrease on another.

The standalone comparison orders disk reads only. For a five-world study, [verify both reads against the selected run windows](COMPARISON.md#verify-idle-guest-storage-around-a-study). The timestamps cannot attribute growth to a particular run or prove that either preflight was free from concurrent writes. Filesystem compression, sparse regions and shared extents can affect the figures. Measure evidence, [journals](#measure-managed-journal-storage), spools, provider logs, directory overhead, quota charges and peak usage separately. [Resource budgets](ROADMAP.md#resource-budgets)

### Measure managed journal storage

Use the original Linux state directory of a managed Blackout, zero-NIC network or paired deployment. Keep the deployment quiescent for the entire read. Set `DEPLOYMENT_SHA256` to its independently retained **controller binding**. This is `run.lab.binding_sha256` in a verified manifest. The operator's initial enrollment anchor and an individual domain's XML digest serve different purposes.

Run this command before the first selected experiment. Save the output outside the state directory. Repeat after the last publication, writing to `"$AFTER"`.

```sh
chameleon evidence measure-journal-storage "$STATE" \
  --deployment-sha256 "$DEPLOYMENT_SHA256" > "$BEFORE"
sha256sum "$BEFORE"
```

Retain each digest independently. Require exit zero and `ok` true. A single-domain observation counts the controller and analysis mutation databases. A paired observation also includes the paired startup journal and simulator mutation database. Each report counts the lease file once if present. It can be absent before the first run. The observer requires an initialized, operator-owned 0700 directory, no outstanding work or SQLite sidecars, and protected regular files up to 64 MiB each. It never initializes a journal, starts a guest or performs recovery.

The `managed-journal-storage` report gives file lengths and allocated bytes from Linux block counts in 512-byte units. It also records the controller's run count, lifecycle event count and insertion-order experiment ID digest. A journal is shared by runs, so measure it once per deployment. The values exclude directories, domain registrations, evidence, VM disks and provider logs. They cannot establish peak usage or quota charges.

Version 2 records the SHA-256 digest of the canonical Linux boot UUID as ASCII without a trailing newline. Keep both readings on the same boot. The observer checks the boot before and after inspecting the files. The standalone comparison still accepts two version 1 reports without boot information. It refuses mixed versions.

Compare the original files offline on Linux or Windows.

```sh
chameleon evidence compare-journal-storage \
  --before "$BEFORE" --before-sha256 "$BEFORE_SHA256" \
  --after "$AFTER" --after-sha256 "$AFTER_SHA256"
```

The verifier requires strictly ordered UTC windows and the same deployment, layout, state directory and existing file identities. It checks the totals and reports signed changes per file. A lease first seen after the baseline is marked `created`. Counts can stay unchanged as file allocation changes. Each settled run adds at least its finish event. The verifier rejects fewer events than runs, events in a journal with no runs and increases too small to account for newly settled runs. For a study, [match the change in reservations to the selected experiment IDs](COMPARISON.md#verify-journal-storage-across-a-study). The comparison cannot attribute growth to one operation or establish that no other writers were present. [Observation limits](THREAT_MODEL.md#journal-allocation)

### Measure sealed evidence storage

On Linux, use the previously recorded canonical manifest SHA-256 to measure one retained bundle in its private evidence root.

```sh
chameleon evidence measure-storage "$EVIDENCE_ROOT" "$RUN_ID" --manifest-sha256 "$MANIFEST_SHA256"
```

The read-only command verifies the direct sealed layout. It covers `manifest.json`, `run.json`, `events.jsonl`, every raw artifact listed in the manifest, and any matching artifact index ledgers present. It refuses unexpected entries, linked files, files on another device, changes detected during inspection, and a mismatched manifest pin. The report gives the logical file bytes and filesystem-reported allocation by component, plus the directory allocation and total. It gives the SHA-256 of the original `manifest.json` file separately from the canonical digest used for the pin.

Allocation is a point-in-time measurement calculated from `st_blocks` in 512-byte units. Sparse files, compression, and shared extents can affect these figures. The sum describes what the filesystem reports for the selected inodes. The default report excludes the controller spool. Measure quota charges, peak storage, journals, VM disks and provider logs separately. Host and cgroup peaks and controller costs also require the dedicated release workload measurements. [Linux inode metadata](https://man7.org/linux/man-pages/man7/inode.7.html#DESCRIPTION) · [Resource budget](ROADMAP.md#resource-budgets)

Use [study storage measurement](COMPARISON.md#measure-storage-across-a-repeatability-study) to include these counters across a portable five-world selection and compare the retained file sizes with the verified resource records.

### Measure retained controller inputs

Managed runs keep their original recovery inputs after publication. On the Linux controller, stop writes to the selected evidence root and use the original canonical manifest digest.

```sh
chameleon evidence measure-storage "$EVIDENCE_ROOT" "$RUN_ID" \
  --manifest-sha256 "$MANIFEST_SHA256" --include-spool
```

This selects a version 2 report. `components.spool` gives the number of staged files and their logical and allocated bytes. `directory_allocated_bytes` covers the bundle and the per-run spool directory. `total_allocated_bytes` includes both directories and both sets of files. The `spool` object lists the spool directory allocation and each input's length, allocation and SHA-256. Those numbers are already in the totals. Shared parent directories and other experiments are excluded.

The Blackout smoke and quiet fixtures use `.blackout-smoke/RUN_ID`. The network fixture uses `.network-smoke/RUN_ID` in every world, including Blackout. The reader requires the original private directories (0700) and stage files (0600) on the evidence filesystem. It verifies the reservation and reconstructs the published observations from the retained inputs. The optional Blackout lifecycle export comes from the sealed bundle. The reader never opens a controller journal or runs recovery. [Verification limits](THREAT_MODEL.md#retained-recovery-inputs)

A missing spool, an unfinished publication for the same run or an unexpected stage prevents a combined report. A run interrupted before console capture can still have a valid reservation and independently recorded observations. Use the default measurement for a portable copy that contains only sealed evidence.

### Measure native network packet storage

Use the `manifest_sha256` recorded by the original qualification or a trusted packet verification. It pins the exact `complete.json` bytes. On Linux, run the read-only storage measurement against the completed packet directory.

```sh
chameleon network measure-packet-storage "$BATCH_EVIDENCE_ROOT/$RUN_ID" \
  --kind udp-batch --manifest-sha256 "$MANIFEST_SHA256"
```

Select `udp-probe` for a native UDP pair, `dns-study` for a managed shared DNS packet, or `isolation-study` for a six-guest isolation packet. The command replays the selected packet using the same descriptors it uses to read the file sizes and allocation counters. It includes `complete.json`, all retained packet files, and the packet directory. Missing or extra files, links, different filesystem devices, unrecognized packet formats, and changes detected during measurement cause refusal.

The JSON report lists logical and allocated bytes per file, total logical file bytes, and allocated bytes for the entire packet, including the directory. Measured UDP batches and isolation studies include their replay-verified `recorded_workload` summary. `checked_at_utc` timestamps the current storage observation. The CPU and memory figures retain their original recorded study window. Use separate measurements for storage peaks, shared extent ownership, quota charges, and deployment resources outside this packet. [Native UDP workload](#measure-the-native-udp-workload) · [Resource budget](ROADMAP.md#resource-budgets)
