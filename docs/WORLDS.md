# Offline worlds

A world is a versioned JSON object. Chameleon validates input, resolves defaults, serializes the result with sorted keys and compact UTF-8 JSON, and hashes those exact bytes with SHA-256. Record the resolved object and digest with each experiment. Input key order and insignificant whitespace do not affect its digest.

`python -m chameleon world export examples/ghost-internet.v1.json` prints the effective world as a standalone JSON document ready to share and pass back to `world validate` or `world compile`.

## Schema version 1

| Preset | DNS | HTTP | Impairment |
| --- | --- | --- | --- |
| [Blackout](../examples/blackout.v1.json) | Disabled | Disabled | Zero guest NICs, no shaping settings |
| [Ghost Internet](../examples/ghost-internet.v1.json) | Fixed IPv4 A record for `fixture.test` | 200 with fixed body | None |
| [Broken Internet](../examples/broken-internet.v1.json) | NXDOMAIN for `fixture.test` | 503 at the fixed simulator endpoint | None |
| [Slow Internet](../examples/slow-internet.v1.json) | Same as Ghost | Same as Ghost | Positive delay or packet loss |
| [Custom](../examples/custom.v1.json) | Disabled, fixed address, or NXDOMAIN | Disabled, 200, or 503 | Bounded delay and loss, with at least one service enabled |

- Required network settings are `external_access: false`, a `dns` object, and an `http` object. DNS accepts `mode: "disabled"` or `mode: "simulated"` with `response: "address"` or `"nxdomain"`. HTTP accepts `enabled: false` or `enabled: true` with `status_code: 200` or `503`.
- Connected worlds accept integer `latency_ms` from 0 to 2000 and integer `packet_loss_percent` from 0 to 100. Both default to zero. `loss_seed` is an integer from 1 to 4294967295, applies only with nonzero loss, and defaults to 1 in that case. The paired Linux simulator uses netem. The private Ethernet adapter uses its per-machine seeded sequence. Wire timings and packet delivery still require measurement. [Ethernet impairment](../chameleon/network_ethernet_shaping.py)
- `experiment.restore_snapshot` must be `true`. Execution `timeout_seconds` defaults to 60 and supports integers from 1 to 300. DNS and HTTP call deadlines belong to the reviewed fixture and form part of that fixture's reproducibility contract.

The [DNS full-loss control](../examples/dns-full-loss.v1.json) is a custom world with the same services and timeout as Ghost Internet. It applies 100% loss to simulator egress with zero added delay. Use the [paired DNS queue profile](INSTALL.md#paired-dns-measurements) so the analysis guest can send each query without waiting for an ARP reply. Verify the guest deadlines, simulator ingress, DNS capture and queue counters together. [Control interpretation](COMPARISON.md#verify-a-paired-dns-measurement)

## Recorded schema version 2

The [shared HTTP outage](APPLICATIONS.md#schedule-a-temporary-http-outage) is a recorded Custom world. The HTTP settings include `"enabled": true`, `"status_code": 200` and `"outage": {"first": 2, "count": 1}` for one 503 response on the second accepted plain HTTP request. The schedule participates in the world digest. DNS resolves to the simulated address. External access is disabled, both shaping values are zero, the timeout is three seconds and snapshot restoration is required.

Only a shared response trace can attest to this schema. The workspace displays the recorded settings read-only and exports their exact JSON. Use the group enrollment for execution. The general world editor, compiler and topology inputs still require version 1.

## Network environments

An environment combines per-machine world profiles with named segments, shared simulated services, and explicit inter-machine permissions. Validate and share the example plan using the output's `environment` object and `environment_sha256`.

```sh
chameleon network validate examples/enterprise-network.v1.json
```

The [enterprise example](../examples/enterprise-network.v1.json) models staff and application segments with four machines. Two workstations share DNS and HTTP frontends while requesting different responses. One directional rule permits a workstation to reach the application server on TCP port 8443. The server has a Slow Internet profile, and the Blackout control has no network attachment.

Open **Topology editor** in the research workspace to load the enterprise example, configure a draft, or import a topology. Validation returns the canonical plan and the same SHA-256 as the CLI. The downloaded file can be used with `chameleon network validate` and the appropriate adapter workflow. [Topology editor](RESEARCH.md#topology-editor)

The validator checks a closed topology document with up to 32 segments, 128 machines, 64 services, and 512 directed permissions within its 64 KiB configuration limit. The declared services have one address per selected segment. The effective world for each machine keeps its own timeout, simulated replies, and shaping. Live execution of these plans requires a separately qualified network adapter. [Network environment validator](../chameleon/network_environment.py) · [Adapter scope](../chameleon/qemu_network_scope.py)

### Check a network adapter

```sh
chameleon network check-adapter examples/enterprise-network.v1.json --adapter qemu-ethernet
chameleon network check-adapter examples/enterprise-network.v1.json --adapter qemu-dns
```

Both commands report the canonical `environment_sha256` and the selected adapter. Each entry in `missing` identifies a `machine_id` and `capability`, with `service_id`, `peer_id` and `destination_port` set where applicable. The first example expects exit 0 and an empty list. The second expects exit 1. The DNS-only adapter can answer UDP DNS but lacks `dns-tcp`, HTTP, peer routing and shaping. Full simulated DNS requires both transports.

The check compares declared capabilities without opening a guest. The fixed UDP and TCP peer qualification scopes exercise only their reviewed protocols, disable TCP services and shaping, and refuse unsupported link or HTTP controls on participants. A pass in either scope does not qualify a complete topology. Verify the [provider contract](ARCHITECTURE.md#network-provider-contract), host admission, endpoint observations and retirement separately.

The complete Ethernet scope serves one reviewed `fixture.test` DNS question, direct `GET /fixture` or [proxy request](#simulated-http-proxy) per TCP connection. Multiple machines can share the same service address and receive the response selected by their own worlds, with their own delay and packet loss settings. [TCP simulator services](../chameleon/network_tcp_service.py) · [Per-machine shaping](../chameleon/network_ethernet_shaping.py)

The Ethernet shaper serializes one authorized output at a time per ingress machine. Its internal rate model adds the frame size in bits divided by the configured bits per second to the fixed delay, rounding up to the next nanosecond. It counts the exact Ethernet frame passed to the writer, excluding transport framing. A simulated drop consumes its attempt number with no serialization wait. This models a maximum rate. Scheduling and writer delays can lower measured throughput. Version 1 topologies configure only delay and loss.

Use `chameleon network check-unix-diag` on the Linux operator host to check the current namespace's socket diagnostic prerequisites. The command reads pinned kernel metadata and reports the available handler source. Exact reciprocal peer observation and the QEMU attachment checks run during admission. [Linux socket diagnostic checks](../chameleon/unix_diag_capability.py)

The simulator's ingress policy resolves a shared service using the enrolled source attachment and verifies its claimed IPv4 address. A DNS address reply selects the machine's local HTTP frontend when enrolled, or its DNS frontend when HTTP is disabled. The bounded worker sends only the reviewed DNS or HTTP fixture response on a supplied private channel. [Ingress policy](../chameleon/network_policy.py)

The Ethernet qualification worker answers ARP and unshaped UDP DNS for the enrolled frontend on a private QEMU-format stream. Native guest attachment and provider verification are a separate qualification step. [QEMU DNS session](../chameleon/qemu_dns_session.py)

### Per-machine bandwidth limits

In the topology editor, enter a bandwidth cap for a connected machine. Use a whole number from 8,000 to 1,000,000,000 bits per second. Leave it blank to remove the cap. With a cap and no proxy or outage the editor exports a version 2 topology. Each machine then requires `rate_bps`, set to `null` on uncapped and detached machines. Removing the last cap from version 2 restores version 1 and its original format. Individual world profiles stay at version 1. Recheck the topology digest after any rate change.

The [rate-limited example](../examples/networks/rate-limited.v2.json) gives the sender a 32,000 bit/s cap across its approved outputs. The receiver remains uncapped. The forward data and reverse control rules grant separate UDP destination ports.

```sh
chameleon network validate examples/networks/rate-limited.v2.json
chameleon network check-adapter examples/networks/rate-limited.v2.json --adapter qemu-ethernet
```

Only the complete Ethernet adapter path supports this cap. The fixed DNS and UDP guest probes require unshaped participants. A rate limit grants no additional access. Broker evidence binds the cap to the environment and ingress machine. Verification checks each retained output length against its recorded wait and rejects overlapping waits on one ingress. Two independent ports may wait concurrently. A completed write records the broker's action. Check receiver evidence separately for delivery.

### Simulated HTTP proxy

Select **Simulated HTTP proxy** on a connected machine with an HTTP frontend. For that machine the same frontend now accepts proxy requests on TCP 3128 and refuses direct HTTP on TCP 8080. Other machines keep their own selections. The topology editor selects version 3 when a machine uses a proxy and none has a scheduled outage. Each machine in version 3 requires a boolean `http_proxy` and a `rate_bps` value or `null`. Keep `http_proxy` false on machines without HTTP. The complete Ethernet path supports this mode.

The simulated proxy accepts one exact HTTP/1.1 message. Each line ends with CRLF and a final empty line terminates the request.

```http
GET http://fixture.test/fixture HTTP/1.1
Host: fixture.test
Connection: close

```

The fixture returns the source machine's configured 200 or 503 status with `Via: 1.1 chameleon`. It never resolves a URL or opens an upstream connection. Tunnels, authentication, alternate hosts, other paths, additional headers and request bodies are unsupported. Flow inspection checks the enrolled port before the request is read. Check the retained frames for the actual request and response.

### Scheduled HTTP outages

Select **Schedule HTTP outage** on a machine with a healthy HTTP frontend. Set **First failed request** and **Failed request count** to positive integers with a sum of at most eight. For example, the [scheduled outage topology](../examples/networks/http-outage.v4.json) returns HTTP 200, 503, then 200 on the sender's first three valid requests. Its receiver continues to receive HTTP 200. The sender's 32,000 bit/s cap still applies.

```sh
chameleon network validate examples/networks/http-outage.v4.json
chameleon network check-adapter examples/networks/http-outage.v4.json --adapter qemu-ethernet
```

Version 4 requires `rate_bps`, `http_proxy` and `http_outage` on every machine. Set `http_outage` to `null` except on scheduled machines, where it holds the one-based `first` and the `count`. At least one schedule is required. Direct and proxy services both support outages. Flow inspection shows the baseline and window, without advancing the schedule.

The full Ethernet service counts the first response to each valid request in the order selected on that attachment. A simulated drop counts once. Retries reuse the same bytes, including after a window ends. DNS, rejected messages and incomplete requests never advance the counter. Each environment and port starts independently at one. Starting a new broker resets the counts. The single-exchange enterprise demo, stateless channels and fixed guest probes cannot run this schedule.

### Local broker demonstration

Run this Linux demonstration from the repository root using Python 3.12 or later. The same commands work with the installed `chameleon` executable. It runs 2–32 independent copies of the same reviewed two-machine UDP topology. The copies use the same logical addresses, MACs, ports, and directed rules. Each has its own traffic tag and two real anonymous Unix socketpairs. Run it as an ordinary user. [Fixture topology](../examples/networks/udp-peer.json)

```sh
umask 077
demo_dir=$(mktemp -d)
python -m chameleon network demo-broker examples/networks/udp-peer.json \
  --instances 3 > "$demo_dir/packet.json"
python -m chameleon network verify-broker-demo "$demo_dir/packet.json"
python -m chameleon network verify-broker-demo "$demo_dir/packet.json" \
  --instance instance-03 --outcome reply-denied
```

The two-instance default retains the version 1 packet with `alpha` and `beta`. Passing `--instances 2` has the same behavior. A larger run writes a version 2 packet with the exact `instance_count` and adds `instance-03` through the requested count, up to `instance-32`. The same verification command accepts both packet versions.

All senders submit their probe before the driver reads the receiver streams. In each instance, the forward probe and reverse control reach their respective peer streams. The broker retains the reverse reply as a denied ingress. The driver reads to clean stream closure to check for extra deliveries. Verification replays every instance's policy before returning any selected raw row. The report includes the packet digest, per-instance trace digests, and byte offsets and lengths into the UTF-8 `broker_jsonl` strings. Repeating the demo with the same topology and instance count reproduces the raw traces, peer frames, and dispositions. The measured monotonic timestamps vary between runs.

The packet is scoped to these local broker and peer-stream observations. Its digest identifies the bytes supplied to the verifier and the report checks their consistency. Use the managed procedure below for guest execution, containment and cleanup evidence. [Concurrent native qualification](#qualify-concurrent-native-udp-environments)

### Local enterprise network demonstration

Run the enterprise example on Linux as an ordinary user. It starts 2 to 32 independent instances over private Unix socketpairs, with the same IP and MAC addresses in each instance. Each instance has two workstations on a staff network and an application server on a separate network. [Enterprise topology](../examples/enterprise-network.v1.json)

```sh
umask 077
demo_dir=$(mktemp -d)
python -m chameleon network demo-enterprise examples/enterprise-network.v1.json \
  --instances 3 > "$demo_dir/enterprise.json"
python -m chameleon network verify-enterprise-demo "$demo_dir/enterprise.json"
```

Both workstations use the same enrolled DNS and HTTP services. Workstation A receives an address and HTTP 200. Workstation B receives NXDOMAIN and HTTP 503. The broker routes A's TCP SYN to the application server in the same instance and consumes B's ungranted SYN without a write. The application server's shaping profile is configured in the example. Its role in this demonstration is to receive the permitted SYN.

To compare both HTTP routes on the same frontend, run the [mixed proxy example](../examples/networks/enterprise-proxy.v3.json) in the same shell.

```sh
python -m chameleon network demo-enterprise examples/networks/enterprise-proxy.v3.json \
  --instances 3 > "$demo_dir/proxy.json"
python -m chameleon network verify-enterprise-demo "$demo_dir/proxy.json"
```

Workstation A sends the exact [proxy request](#simulated-http-proxy) to port 3128 and receives HTTP 200 with a `Via` header. B continues to use direct HTTP on 8080 and receives 503. This fixture uses the enrolled frontend IP for each HTTP exchange, independently of the DNS outcome. A proxy selection on either or both workstations produces a version 2 packet. Verification reports `http_proxy` and `http_port` for each workstation after reconstructing the exchanges. Direct-only packets retain version 1. The demo requires unshaped workstation links and rejects a proxy selection on the server because it never originates an HTTP exchange.

The packet records the exact ingress and egress frames under each instance and machine ID, with separate endpoint reads. The command checks for extra output through clean EOF. The offline verifier checks the fixed transactions, service responses, directed rule, and byte attribution, and reports the packet's SHA-256. Supply that digest as `--packet-sha256` to pin later verification. Each run retains its original TCP sequence numbers and monotonic timestamps. Each exchange must finish before the end of its broker window and less than ten seconds after the shared window opened. The window can extend beyond the last exchange while the workers shut down. Native VM delivery and containment use the managed qualification procedures below.

Open the saved packet in the workspace's **Enterprise demo** view to compare the workstations and inspect the original frame hex for a selected exchange. [Research workspace](RESEARCH.md#browser-workspace)

### Local broker isolation study

Run the fixed study as an ordinary user on Linux. It uses two environments, `alpha` and `beta`, over owned anonymous Unix socketpairs. The sender and receiver reuse their respective IP and MAC addresses across instances. Each instance also has a witness on the sender's segment with an address unique to that instance.

```sh
umask 077
demo_dir=$(mktemp -d)
python -m chameleon network demo-broker-isolation > "$demo_dir/isolation.json"
python -m chameleon network verify-broker-isolation "$demo_dir/isolation.json"
```

Save the returned `packet_sha256` separately. For later verification, set `PIN` to that trusted digest and run the command below. It checks the exact saved bytes, including whitespace, before replaying the controls. Without a pin, the verifier still checks the controls and reports the current digest.

```sh
python -m chameleon network verify-broker-isolation "$demo_dir/isolation.json" --packet-sha256 "$PIN"
```

Each sender sends an allowed datagram to its receiver before and after three denied attempts. The denied destinations are the ungranted local witness, the other instance's witness, and a TEST-NET address outside both plans. The receiver also sends allowed control datagrams to the sender and to the local witness. The study reads every output stream through clean EOF and checks that it carries only its expected frames.

Before writing the packet, the broker capture verifier checks that each denied datagram reached the exact enrolled ingress as valid UDP, and that it produced no recorded write. It replays the original bytes to verify each positive write and requires a complete capture of every enrolled port. The verifier binds the fixed topology and cases to the adapter's current ports. [Capture verification](../chameleon/broker_isolation_capture.py)

The `local-udp-broker-isolation` version 1 packet retains exact ingress frames, any completed writes, attributed ports, per-port completion times, and the bytes read independently from the peer streams. The verifier checks each port's fixed sequence and returns byte locators for the recorded cases. The TEST-NET address exists only in the fixture frame. These observations cover the local broker and its owned streams. Live guest delivery and containment on the native deployment require separate qualification. [Native qualification](#run-the-managed-udp-isolation-study)

Open `isolation.json` under **Local broker isolation study** in the workspace's **UDP probes** view to verify the same packet and inspect the original trace rows for either environment. [Browser workspace](RESEARCH.md#browser-workspace)

### Guest images for the UDP isolation study

Build the six images offline from the same fixed `alpha` and `beta` plans. Supply the manifest-pinned BusyBox and Python 3.14 runtime with `usr/sbin/ip` and its libraries. The builder reads one shared copy of the guest init script and embedded project modules before writing the canonical topologies, role images, and completion manifest. Keep the exact `complete.json` bytes and record their SHA-256 alongside the original runtime pins. The output directory must be new. [Image builder](../tools/build_isolation_probe_images.py)

```sh
python -m tools.build_isolation_probe_images \
  --busybox "$BUSYBOX" --busybox-sha256 "$BUSYBOX_SHA256" \
  --runtime-root "$RUNTIME_ROOT" --runtime-manifest "$RUNTIME_MANIFEST" \
  --runtime-manifest-sha256 "$RUNTIME_MANIFEST_SHA256" --output "$IMAGES"
```

The isolation boot profile verifies the fixed role, its `/32` targets, and each permanent neighbor address against the image enrollment. All targets use the role's private broker MAC, so the broker can observe a valid datagram even for a denied destination. The witness has no outbound target and requires the stock kernel's route-free receive behavior. Both witnesses and receivers must report their sockets bound before either sender resumes. The workers then check the exact allowed payloads and observe their receive sockets for a bounded quiet interval. [Guest network setup](../chameleon/guest_scoped_network.py) · [Linux reverse-path filtering](https://docs.kernel.org/networking/ip-sysctl.html#ip-variables)

### Run the managed UDP isolation study

Use the dedicated unprivileged KVM account and an enrolled loopback-only host namespace. Initialize one native state journal with six `--member` entries, one for each of `sender`, `receiver`, and `witness` in both `alpha` and `beta`. Assign every role a distinct dedicated domain UUID. Keep each environment's adapter segments and port identities independent. [Native state initialization](#initialize-a-native-udp-deployment) · [Native host prerequisites](INSTALL.md#native-udp-peer-probe)

Before initializing a new deployment, check the total vCPUs and memory of all six guests against the enrolled limits and the available host capacity. Use six different dedicated UUIDs and a new state path. For an existing deployment, keep the original enrollment and journal.

```sh
chameleon network init-native-state "$STATE_ROOT" \
  --deployment-sha256 "$DEPLOYMENT_SHA256" \
  --member alpha sender "$ALPHA_SENDER_UUID" \
  --member alpha receiver "$ALPHA_RECEIVER_UUID" \
  --member alpha witness "$ALPHA_WITNESS_UUID" \
  --member beta sender "$BETA_SENDER_UUID" \
  --member beta receiver "$BETA_RECEIVER_UUID" \
  --member beta witness "$BETA_WITNESS_UUID" \
  --operator-authorized
```

The protected `RECIPE` JSON uses `version: 1`, `state`, `policy`, `images_manifest`, `images_manifest_sha256`, and `guests`. Use the returned state enrollment and the native launch policy with pinned firmware. Set `images_manifest` to the canonical absolute path of the reviewed `complete.json` and supply its independently recorded SHA-256. Each of the six `guests` entries contains `port`, `domain_uuid`, `boot_artifacts`, `console_path`, `vcpus`, `memory_mib`, and `pci_slot`. Use the same port and boot file formats as the native UDP lab. Match each port's instance, role, and two MAC addresses to the manifest. The installed initrd must keep its recorded filename, bytes, and extent. Its SHA-256 may come from the pinned manifest. Supply six existing empty private console files. [Native lab record fields](#run-and-retain-a-managed-udp-probe) · [Isolation enrollment](../chameleon/qemu_isolation_lab.py)

In the operator's enrolled scope, observe the namespace, boot files, and console identities and write the checked `LAB` JSON to a new private path. Enrollment checks host launch prerequisites and the existing idle journal without starting guests or reserving a run.

```sh
(umask 077; set -C; chameleon network enroll-isolation-study --recipe "$RECIPE" --operator-authorized > "$LAB") &&
(umask 077; set -C; chameleon network check-isolation-study --lab "$LAB" --operator-authorized > "$ISOLATION_READINESS") &&
ISOLATION_ENROLLMENT_SHA256=$(python -c 'import json, sys; print(json.load(sys.stdin)["enrollment_sha256"])' < "$ISOLATION_READINESS") &&
chameleon network qualify-isolation-study-paused --lab "$LAB" \
  --enrollment-sha256 "$ISOLATION_ENROLLMENT_SHA256" --operator-authorized
```

Use a new filename for `ISOLATION_READINESS`. The paused step checks the exact six guests and their attachments, retires all six, and stores the admission report in the journal. Reopen it with `chameleon network show-isolation-study-paused "$PAUSED_RUN_ID" --lab "$LAB" --operator-authorized`, using the ID from the paused report. Readback verifies the host boot, namespace, firmware, image receipts, and console identities. Keep the original `LAB` and report digest with the qualification evidence. Run the full study to observe guest traffic.

```sh
chameleon network qualify-isolation-study --lab "$LAB" --enrollment-sha256 "$ISOLATION_ENROLLMENT_SHA256" \
  --output "$EVIDENCE_ROOT" --operator-authorized
chameleon network verify-isolation-study "$EVIDENCE_ROOT/$RUN_ID" --manifest-sha256 "$MANIFEST_SHA256"
```

Use an existing private `0700` evidence root owned by the controller account. Read `RUN_ID` and `MANIFEST_SHA256` from the successful qualification report. The packet retains original broker frames, the stopped consoles, and the controller's recorded exit receipts and host monotonic timing. The verifier replays all 14 controls and reports the original broker row and console byte ranges. Require eight forwards, six denied ingresses, clean exits of all six admitted guest generations, verified retirement and no active run. The fixed `udp-qualification-v1` scope checks UDP peer isolation. It cannot qualify TCP services, shaping, proxies or HTTP outages. The three denied destinations per environment must appear on the enrolled ingress as valid UDP and produce no write. Each witness must also report receiving its permitted control. Use the run's independent host and lifecycle observations when assessing the deployment's containment. [Broker capture checks](../chameleon/broker_isolation_capture.py)

Version 3 packets record the four exact console samples the controller accepted before releasing the senders. Each record pins the prefix length, SHA-256, and monotonic read time. The verifier replays those bytes from offset zero of the stopped console, checks that the enrolled listener was ready, and checks that the read fell between the last listener resume and the sender barrier. Versions 1 and 2 remain readable with their stopped-console records and original resume timing.

Use `--measure-workload-cgroup` inside the dedicated cgroup to retain CPU, memory, and exact process membership for the controller and all six guests. Use `measure-packet-storage --kind isolation-study` with the recorded manifest digest to measure the retained packet on Linux. [Native workload measurement](COLLECTION.md#measure-the-native-udp-workload) · [Native packet storage](COLLECTION.md#measure-native-network-packet-storage)

To read the original bytes for one reported control or console phase, supply the values from the verified packet report. For a measured packet, use `--kind workload` with the manifest digest alone. Each response gives the byte range relative to the original artifact, the base64 data, and the SHA-256 of the selected bytes.

```sh
chameleon network inspect-isolation-study "$EVIDENCE_ROOT/$RUN_ID" \
  --manifest-sha256 "$MANIFEST_SHA256" --kind broker --instance beta --case "$CASE"
chameleon network inspect-isolation-study "$EVIDENCE_ROOT/$RUN_ID" \
  --manifest-sha256 "$MANIFEST_SHA256" --kind console --instance alpha --role witness --phase startup-prefix
chameleon research serve "$BUNDLE_ROOT" --workspace --isolation-study-root "$EVIDENCE_ROOT"
```

The workspace uses the same verifier for the selected run and its original bytes. Open **Startup sample** beside a listener to see the exact prefix and its recorded timestamp. Use **Started** to inspect the single readiness record in the stopped console. Keep the evidence root and recorded digests under trusted custody. Use the packet alongside the original deployment checks when reporting qualification results. [Research workspace](RESEARCH.md#browser-workspace)

If the original run requires retirement, use `chameleon network recover-isolation-study RUN_ID --lab "$LAB" --operator-authorized` in its enrolled namespace. After verified retirement the controller binds the packet manifest and output directory to the original guest generations and deployment in the journal. A failure with `publication_receipt_recorded` confirms that binding. Use its `attempt_id` to retry a fully staged packet in the original evidence root.

```sh
chameleon network resume-isolation-study-publication "$RUN_ID" \
  --lab "$LAB" --output "$EVIDENCE_ROOT" --operator-authorized
```

The retry checks the original enrollment and private packet files before installing the completion marker. It also verifies a packet whose completion marker was already installed. Partial files or a replaced directory fail verification. The command uses the original journal lease and accesses the evidence directory for verification and marker completion. The study still requires live qualification on the intended dedicated KVM deployment.

### Scoped guest route probe

`python -m tools.build_scoped_route_probe` derives one guest's exact host routes from a version 1 environment. Supply the environment JSON with `--environment`, the connected machine ID with `--machine-id`, and its enrolled locally administered unicast MAC with `--guest-mac`. Pass the pinned BusyBox, private runtime root and manifest, their digests, and an unused output path. Run the tool with `--help` for the full options. [Probe builder](../tools/build_scoped_route_probe.py)

The manifest uses `schema_version` and `files`, with each file pinned by SHA-256. Include the reviewed Python 3.14 interpreter and runtime, loader, and `usr/sbin/ip` with their shared libraries. The image embeds the canonical route sidecar and prints a receipt with the expected kernel command line and image and enrollment digests. [Route enrollment](../chameleon/guest_route_enrollment.py)

Use `--tcp-peer-returns` for TCP peer route qualification. It adds on-link host routes to machines that can initiate TCP to this guest. Admission still checks the exact directed grant before forwarding a SYN, and return traffic needs matching flow state. The UDP peer workload uses its existing route scope. [TCP peer routing](../chameleon/network_tcp_peer.py)

After forwarding the acknowledgment that completes both FIN exchanges, the broker allows matching FIN and final ACK retries to the original peers for up to ten seconds. A fresh SYN for the same tuple goes through normal admission after the window expires. The guests manage their own TCP close timers. [TCP connection closing](https://www.rfc-editor.org/rfc/rfc9293.html#section-3.6) · [Broker flow state](../chameleon/network_tcp_flow.py)

In a separately confined guest with its approved virtio NIC, the probe checks and applies the enrolled IPv4 address and routes, emits one `CHAMELEON_SCOPED_ROUTES READY` record on its output-only serial console, and powers off. The record contains the environment digest, machine ID, route enrollment digest and destination count. Verify the stopped console with `verify_scoped_route_probe_console`. The verifier records the original byte range and the capture digest, and requires one complete readiness line matching the enrollment. A controlled connected run is required to verify packet delivery and host isolation. [Console verification](../chameleon/scoped_route_probe_console.py)

### Shared DNS frontend fixture

Each client sends one `fixture.test` IN A query. The address profile expects an A record containing its enrolled frontend address. The other profile expects NXDOMAIN. The single-segment example gives both clients the same frontend. The two-segment example gives `staff` the frontend `192.0.2.53` and `applications` the frontend `198.51.100.53` for the same logical `shared-dns` service. Each client has a route only to its own segment's DNS frontend. [Single-segment topology](../examples/networks/shared-dns.json) · [Two-segment topology](../examples/networks/shared-dns-segments.json)

Build one image per client with `tools.build_scoped_route_probe`. Pass the same topology with `--environment`, the client's `--machine-id` and `--guest-mac`, and set `--dns-instance-id` to its enrolled environment instance. Use the same instance ID for all clients in one environment and a distinct ID for each independent environment. [Scoped image builder](../tools/build_scoped_route_probe.py)

The DNS image carries its own boot marker and read-only sidecar. Its reviewed worker binds to the enrolled IPv4 address and an unprivileged source port and sends only the fixed query to the selected frontend. It checks the exact source and response bytes before reporting the exchange on the output-only console. Each client uses an unshaped DNS-only profile with one explicit frontend route. [DNS probe enrollment](../chameleon/dns_frontend_probe_enrollment.py) · [Console verifier](../chameleon/dns_frontend_probe_console.py)

The native Python study accepts the full client roster and one or more independently enrolled environments. Every client in an environment selects the same logical DNS service, and the roster covers both response profiles. The controller opens the exact blank consoles, resumes the original roster under one lease, and releases the broker only after all resumes are acknowledged. It matches each stopped guest's response to the corresponding broker write on its enrolled port. The result contains the original consoles, broker trace, byte locators, and clean exit receipts. The controller returns the result after verified retirement. The separate check and recovery entry points use the same enrollment. Recovery uses the original run ID. [Native DNS study](../chameleon/qemu_dns_frontend_study.py)

### Build a DNS study image set

Build the whole roster offline when independent environments use a common topology and machine-to-MAC mapping. Give each environment its own instance ID. Repeat `--client` for every machine in the topology. The builder supports up to 32 instances and up to 128 clients across the whole study.

```sh
python -m tools.build_dns_frontend_study \
  --environment examples/networks/shared-dns-segments.json \
  --instance north --instance south \
  --client address-client=02:00:00:00:00:01 \
  --client nxdomain-client=02:00:00:00:00:02 \
  --busybox "$BUSYBOX" --busybox-sha256 "$BUSYBOX_SHA256" \
  --runtime-root "$RUNTIME_ROOT" --runtime-manifest "$RUNTIME_MANIFEST" \
  --runtime-manifest-sha256 "$RUNTIME_MANIFEST_SHA256" --output "$DNS_IMAGES"
```

Use a fresh output directory under a protected parent with a trusted directory chain. The output contains `topology.json` in canonical form and one `dns-<instance>.<machine>.cpio.gz` archive per client. Each archive uses the same copy of the guest init script and embedded project modules. When all archives match their receipts, the builder writes `complete.json` and prints the same bytes to standard output. A failed build can leave partial files, so use only an image set with a verified completion manifest. Review the manifest and record its exact SHA-256, including the final line feed. [DNS image builder](../tools/build_dns_frontend_study.py)

### Run and retain a shared DNS study

Use the enrolled unprivileged account in its original loopback-only namespace. Initialize one native state directory with every client enrolled as a `--member`. The protected version 1 DNS recipe contains `version`, `state`, `policy`, and `environments`. Use the `state` object from initialization and the [native launch policy](INSTALL.md#native-udp-peer-probe). Each environment contains the canonical absolute `topology` path and a `clients` array. Each client supplies `domain_uuid`, `port`, `boot_artifacts`, the DNS builder's `image` receipt, an existing empty private `console_path`, `vcpus`, `memory_mib`, and `pci_slot`. Use the scoped DNS images from the preceding section. [Native state initialization](#initialize-a-native-udp-deployment)

The port object names `instance_id`, `attachment`, `guest_mac`, and `frontend_mac`. Its attachment gives `machine_id`, `network_id`, `adapter_id`, `segment_id`, `port_id`, and `generation`. As in the native UDP enrollment, MAC addresses in this JSON are twelve lowercase hexadecimal digits. Pin each participating logical network to a distinct adapter segment. Allocate a separate instance ID and separate adapter segments for each independent environment, including environments that reuse an address plan. The boot pins give `directory`, `directory_owner_uid`, and a `kernel` and `initrd` with `path`, `owner_uid`, and `sha256`.

To enroll from a reviewed image set, supply its protected `complete.json` as `DNS_IMAGE_MANIFEST` and its separately recorded digest as `DNS_IMAGE_MANIFEST_SHA256`. With both options, the recipe may omit `image` and `boot_artifacts.initrd.sha256` for each client. If supplied, those fields must agree with the pinned manifest. Enrollment checks the full roster, topology, guest MACs, route digests, and instance-specific local DNS probes before opening the state lease. The recipe supplies the installed initrd path and owner, kernel pins, and the other deployment inputs. Enrollment verifies the installed initrd's exact byte count and SHA-256. For individual receipts, supply the two recipe fields directly and omit both image manifest options. [Image manifest verifier](../chameleon/dns_frontend_study_images.py)

```sh
(
  umask 077
  set -C
  chameleon network enroll-dns-frontend-study --recipe "$DNS_RECIPE" \
    --images "$DNS_IMAGE_MANIFEST" --images-sha256 "$DNS_IMAGE_MANIFEST_SHA256" \
    --operator-authorized > "$DNS_LAB"
) &&
(umask 077; set -C; chameleon network check-dns-frontend-study --lab "$DNS_LAB" --operator-authorized > "$DNS_READINESS") &&
DNS_ENROLLMENT_SHA256=$(python -c 'import json, sys; print(json.load(sys.stdin)["enrollment_sha256"])' < "$DNS_READINESS") &&
chameleon network qualify-dns-frontend-study-paused --lab "$DNS_LAB" \
  --enrollment-sha256 "$DNS_ENROLLMENT_SHA256" --operator-authorized
```

Use new filenames for `DNS_LAB` and `DNS_READINESS`. The readiness digest binds the qualification to that exact enrollment. The paused command verifies the complete DNS roster and its private channels under one lease. It retires every guest before any resume and returns the journaled `paused_observation` and `paused_report_sha256` after retirement. The `--timeout` flag sets the admission deadline and `--cleanup-timeout` sets the independent retirement deadline. This step exercises host-side admission only.

```sh
chameleon network show-dns-frontend-study-paused "$PAUSED_RUN_ID" --lab "$DNS_LAB" --operator-authorized
```

Use the paused qualification's run ID and the original protected enrollment to read the same report from the journal. Readback checks the retained digest and recomputes the version 2 report's enrollment SHA-256 from the selected configuration. This binds the registered state, host namespace, launch policy and firmware pins, topology, and each client's boot files, image, attached port, console and launch resources. A configuration change blocks retrieval of that version 2 receipt. Run the full fixture separately when authorized for guest execution. [Receipt verification levels](#verify-a-retained-native-paused-receipt)

```sh
chameleon network qualify-dns-frontend-study --lab "$DNS_LAB" \
  --enrollment-sha256 "$DNS_ENROLLMENT_SHA256" --output "$DNS_EVIDENCE_ROOT" --operator-authorized
```

Use an existing private 0700 directory for `DNS_EVIDENCE_ROOT`. After retirement, the full qualification writes one packet under the reported run ID. It preserves the original console files, binary broker rows, topology, ordered resumes, and exit receipts. The completion marker is installed last. The offline verifier checks every file and replays the entire study before returning the report or any selected bytes. The report identifies the shared `dns_service_id` for each environment and the `network_id` and `frontend_address` for each exchange, including retained single-segment studies. Its manifest digest pins raw inspection to the verified packet. [DNS packet format](../chameleon/dns_frontend_study_packet.py)

```sh
chameleon network verify-dns-frontend-study "$DNS_EVIDENCE_ROOT/$RUN_ID"
chameleon network inspect-dns-frontend-study "$DNS_EVIDENCE_ROOT/$RUN_ID" \
  --instance "$INSTANCE" --machine "$MACHINE" --kind broker \
  --manifest-sha256 "$MANIFEST_SHA256"
```

Inspection returns the exact original broker row or console receipt in base64, along with its source file, offset and length. After a failed qualification, use the readiness check to identify any pending run. Retire it with `chameleon network recover-dns-frontend-study "$RUN_ID" --lab "$DNS_LAB" --operator-authorized`, using the durable run ID reported by the check. Native guest delivery and containment still require lab qualification.

### Resume DNS study evidence publication

After verified retirement, the controller records the exact enrollment, guest generations, manifest digest, and reserved directory identity in the original journal. Publication has a fresh deadline of `--timeout` seconds. If publication stops after all artifacts and `complete.pending` reach disk, use the reported `attempt_id` as `RUN_ID` with the original enrollment and output root. Run this while the enrolled deployment is idle.

```sh
chameleon network resume-dns-frontend-study-publication "$RUN_ID" \
  --lab "$DNS_LAB" --output "$DNS_EVIDENCE_ROOT" --operator-authorized
```

The command verifies the enrollment and retired generations before opening the output packet. It checks the private directory, manifest, and complete evidence replay before atomically installing `complete.json`. If a previous command lost its acknowledgment, the same checks verify the already published packet. Success returns `enrollment_verification: "exact-enrollment"`. Preserve incomplete evidence for diagnosis if the staging marker is missing, any required file is partial, or the journal has no original publication receipt. [Publication verifier](../chameleon/dns_frontend_study_packet.py)

For a legacy receipt, pass `--legacy-manifest-sha256` with the original manifest digest from trusted custody. Recovery still verifies the retired generations, directory identity, and all retained bytes, and reports `enrollment_verification: "legacy-generations-only"`. Published packets remain available through `verify-dns-frontend-study`.

### UDP peer qualification fixture

Build one scoped image per participant with `--udp-role sender` or `--udp-role receiver`, `--peer-machine-id`, and `--peer-mac`. The two machines must occupy different segments and have unshaped profiles. The plan must grant sender-to-receiver UDP port 40532 and receiver-to-sender UDP port 40533. Receiver-to-sender UDP port 40531 must be denied. Each image contains its own exact route and UDP probe enrollments under the `scoped-udp-v1` boot marker. [Two-guest example](../examples/networks/udp-peer.json) · [Probe enrollment](../chameleon/udp_peer_probe_enrollment.py)

To distinguish environments with overlapping addresses and MACs, build both role images with `--udp-instance-id` set to the exact `port.instance_id` in the private enrollment. Each independently qualified environment uses its own instance ID. The version 2 sidecar binds a traffic tag to the topology digest and instance, and both guests check the expected tagged datagrams. The operator's image receipts select the fixture version before launch. Version 2 port enrollment and the offline verifier carry the same binding into retained packets. The builder uses the original version 1 wire profile when no instance is supplied.

After verifying the private channels and route setup, start the receiver before the sender and wait for its bound-socket record. The sender sends one fixed probe. The receiver checks its source and payload, then sends the fixed denied-port datagram and the allowed control. The sender checks the allowed control and observes its denied port for a bounded quiet period. Retain the broker's decision for all three datagrams and both guests' stopped consoles. A successful quiet observation requires a positive record that the denied datagram reached the selected policy boundary. Verify the ordered route readiness, started, and success records with `verify_udp_peer_probe_console`. [Guest fixture](../chameleon/udp_peer_probe.py) · [Console verification](../chameleon/udp_peer_probe_console.py)

The native Python entry point `run_native_udp_peer_probe` accepts the original deployment enrollment, the exact environment and ports, and both reviewed image receipts. Give it an enrolled Linux namespace and two fresh, private 0600 console files in protected directories. It holds the deployment lease through cleanup, reads the receiver's route and bound-socket records before releasing the sender, then verifies the zero exit status of both original QEMU children. It returns the accepted startup prefix, the stopped consoles, the complete broker capture, and the verified projection after retirement. Keep that material with the exact topology and port enrollment. [Managed probe](../chameleon/qemu_udp_peer_qualification.py) · [Native deployment prerequisites](INSTALL.md#live-linux-operations)

Each projected record has the original ingress bytes and any completed write. The projection follows the probe's protocol order and preserves the receiver's reply order within its port. Cross-port worker completion times remain in the complete broker capture. New version 2 capture records use the unshaped UDP qualification scope, which disables TCP peer forwarding and TCP services for these probes. The packet verifier replays each captured frame against its enrolled port and policy. It checks the role, kind and exact bytes of each expected write, including neighbor replies, and requires no write for frames the adapter declines. It then checks the three probe datagrams and returns the raw locators for both forwarded packets and the denied ingress. For version 1 captures, it also checks ARP allowed by TCP peer grants and service settings. It refuses version 1 packets containing TCP segments because the retained per-port completion order cannot reproduce stateful forwarding. [Broker trace format](../chameleon/udp_peer_probe_trace.py) · [Evidence verification](../chameleon/udp_peer_probe_packet.py)

### Initialize a native UDP deployment

Use the dedicated unprivileged Linux controller account. Set `STATE_ROOT` to a new absolute directory path under an existing parent owned by that account and writable only by its owner. Set `DEPLOYMENT_SHA256` to the stable physical deployment digest. The command atomically publishes a private state directory with an idle journal for the exact roster. It refuses an existing state root. Use the original configuration for existing deployments and runs.

Use the topology's `sender` and `receiver` machine IDs. The command below uses one instance ID, `udp-peer-qualification`, for both roles. Supply two distinct enrolled domain UUIDs. [Two-guest topology](../examples/networks/udp-peer.json)

```sh
chameleon network init-native-state "$STATE_ROOT" \
  --deployment-sha256 "$DEPLOYMENT_SHA256" \
  --member udp-peer-qualification sender "$SENDER_DOMAIN_UUID" \
  --member udp-peer-qualification receiver "$RECEIVER_DOMAIN_UUID" \
  --operator-authorized
```

Copy the returned `state` object into the enrollment recipe. In each role, use the same `port.instance_id`, `port.attachment.machine_id`, and `domain_uuid` that you supplied to `--member`.

Use a local filesystem that supports directory sync and atomic no-replace rename. An interrupted initialization can leave a private `.chameleon-qemu-*` staging directory. If the tool reports that the destination may already be installed, preserve that directory and verify its identity and journal before using it.

### Enroll a native UDP probe

Prepare a protected recipe with exactly `version`, `state`, `policy`, `sender`, and `receiver`. Set `version` to `1` and use the `state` object from initialization. Use the same `policy` and role fields as the lab configuration below, replacing each role's `console` with `console_path`. Supply canonical absolute paths to two existing empty, private `0600` console files in protected directories. Provide the independently enrolled port metadata and boot pins, and the reviewed image receipt for each role.

Run enrollment as the dedicated controller account in the intended loopback-only namespace. The command observes the namespace and console identities, checks the original idle journal, and verifies the boot inputs and QEMU executable against the supplied pins. Its standard output is the complete version 1 lab configuration. Use `--timeout N` to set the inspection budget in seconds.

Set `RECIPE` to the protected recipe file and `LAB_CONFIG` to a new filename in a private directory. The shell block creates the output with private permissions and refuses to overwrite an existing file.

```sh
(
  umask 077
  set -C
  chameleon network enroll-udp-probe examples/networks/udp-peer.json \
    --recipe "$RECIPE" --operator-authorized > "$LAB_CONFIG"
)
```

Use the generated lab configuration only after a successful exit. A failed command can leave an empty or incomplete file. Use `check-udp-probe` to verify launch readiness and `qualify-udp-probe` to measure the live fixture.

### Run and retain a managed UDP probe

Run these commands from the operator-enrolled namespace using the enrolled unprivileged account. `LAB_CONFIG` is the protected operator file. `EVIDENCE_ROOT` is an existing private 0700 directory owned by that account. Reuse the topology and deployment pins for repeated probes, and enroll two fresh console files for each new run.

```sh
chameleon network check-udp-probe examples/networks/udp-peer.json \
  --lab "$LAB_CONFIG" --operator-authorized
chameleon network qualify-udp-probe examples/networks/udp-peer.json \
  --lab "$LAB_CONFIG" --output "$EVIDENCE_ROOT" --operator-authorized
chameleon network verify-udp-probe-packet "$EVIDENCE_ROOT/$RUN_ID"
```

The readiness command checks the enrolled topology, idle journal, two empty consoles, resident KVM API, namespace and confinement prerequisites, and pinned boot inputs. It opens the existing files for inspection and reserves no run or output. A reported run ID identifies existing state that requires retirement. A successful check covers those inputs at the time of observation. QMP admission, packet delivery, and retirement are measured by the qualification run, which prints its new run ID and stores evidence under that ID.

The version 1 operator file has exactly `version`, `topology_sha256`, `state`, `policy`, `namespace`, `sender`, and `receiver`. The reader checks the topology digest before opening the deployment. Keep this file private and outside the tracked example data. [Enrollment fields](../chameleon/qemu_udp_probe_config.py)

| Field | Contents |
| --- | --- |
| `state` | The state root, owner UID, device, directory and journal inodes, and stable physical deployment digest. Use the object returned when you [initialize a new deployment](#initialize-a-native-udp-deployment), or preserve the existing enrollment. |
| `policy` | The exact emulator hash, approved QEMU version array, enforcing AppArmor profile, owner UID, serial limit, aggregate CPU and memory bounds, and [firmware pins](INSTALL.md#enroll-qemu-firmware). |
| `namespace` | The enrolled Linux boot ID, device, and network namespace inode. |
| `sender` and `receiver` | Each row supplies the complete enrolled `port`, the dedicated `domain_uuid`, `boot_artifacts`, the builder's `image` receipt, the anchored `console`, and `vcpus`, `memory_mib`, and `pci_slot`. |

The evidence directory contains the topology, port enrollment, stopped consoles, exact receiver startup prefix, projected trace, complete broker observations, and exit receipts. `complete.json` records their sizes and digests and is published last. The offline packet verifier rechecks the stored observations and reports their locators. The research workspace can open the same packet and show the original broker records for the three dispositions. A packet without the completion record represents an interrupted attempt. [Packet format](../chameleon/udp_peer_probe_packet.py) · [Browser inspection](RESEARCH.md#browser-workspace)

If execution stops with a pending run, use the same topology and deployment file with its original run ID. Recovery holds the existing deployment lease and verifies retirement.

```sh
chameleon network recover-udp-probe examples/networks/udp-peer.json "$RUN_ID" \
  --lab "$LAB_CONFIG" --operator-authorized
```

#### Resume staged pair publication

The controller records the manifest digest, directory identity, reviewed enrollment, and original guest generations under the state lease after verified retirement. Publication gets a fresh `--timeout` budget. If the qualification reports `publication_receipt_recorded` and the original directory has a complete staged packet, use its `run_id` with the original inputs while the lab is idle.

```sh
chameleon network resume-udp-probe-publication examples/networks/udp-peer.json "$RUN_ID" \
  --lab "$LAB_CONFIG" --output "$EVIDENCE_ROOT" --operator-authorized
```

The retry reads the original journal and verifies the retained packet before finishing its marker. It also verifies a packet whose marker was already installed. Missing or changed staged artifacts fail verification.

### Qualify concurrent native UDP environments

#### Build the tagged images offline

From a reviewed source checkout on Linux or Windows, use the exact scoped runtime inputs, including independently reviewed BusyBox and runtime manifest digests. Supply 2–32 unique instance IDs. The builder sorts the IDs and uses the same copy of the guest init script and embedded project modules to build a sender and receiver archive for each one. Set `IMAGES` to an unused output path under an existing protected, operator-owned directory. [Scoped runtime inputs](#scoped-guest-route-probe)

```sh
python -m tools.build_udp_probe_batch --environment examples/networks/udp-peer.json \
  --sender sender --receiver receiver \
  --sender-mac 02:00:00:00:00:01 --receiver-mac 02:00:00:00:00:02 \
  --instance alpha --instance beta \
  --busybox "$BUSYBOX" --busybox-sha256 "$BUSYBOX_SHA256" \
  --runtime-root "$RUNTIME_ROOT" --runtime-manifest "$RUNTIME_MANIFEST" \
  --runtime-manifest-sha256 "$RUNTIME_MANIFEST_SHA256" --output "$IMAGES"
```

The output contains the exact canonical `topology.json` and `udp-<instance>-<role>.cpio.gz` archives. The builder writes `complete.json` after all images succeed and prints the same canonical manifest to standard output. The manifest lists relative archive names and the existing scoped image receipts, including each archive's SHA-256 and byte count. POSIX builds set archive mode `0444`. Use a fresh output directory under a protected parent with a trusted directory chain. A failed build can leave a directory with partial candidates. Use a completed output from a successful build and retain its manifest with the archives. [Batch image builder](../tools/build_udp_probe_batch.py)

For the existing version 1 batch recipe, use the retained topology at its canonical absolute Linux path. During transfer or installation, verify each destination archive against the receipt's `archive_sha256` and `archive_bytes`. Enroll the installed kernel and initrd as distinct single-link `0444` files directly under the same protected boot directory, using their canonical absolute paths and actual owners. Verify the kernel against its independently reviewed pin. At early boot the guest requires the enrolled Ethernet interface as `eth0` with the `virtio_net` driver already bound. Review the guest kernel for that support independently of the image build. [Boot artifact checks](../chameleon/boot_artifacts.py) · [Guest init](../fixtures/network_smoke_init.sh) · [Guest interface checks](../chameleon/simulator_peer.py)

Keep each recipe port's `instance_id` and machine ID aligned with the image. Encode `guest_mac` as twelve lowercase hexadecimal digits without colons in the recipe. Supply the independently enrolled port and adapter identities, domain UUIDs, console paths, journal state, and launch policy through the existing enrollment process.

#### Enroll and qualify the roster

Initialize one native state directory for the full roster. Repeat `--member` for both roles of every environment. Distinct environments may use the same topology and guest addresses, MACs, and UDP ports. Give each its own adapter segment and port identities, guest UUIDs, and fresh consoles.

Prepare a protected batch recipe with exactly `version`, `state`, `policy`, and `pairs` at the top level. Use version 1, the state record for the whole roster, and one launch policy with CPU and memory limits for the complete batch. Each of the 2–32 pair recipes supplies `topology`, `sender`, and `receiver`. Give each topology as a canonical absolute path and each role the same reviewed fields as in the single-pair recipe, including its `console_path`.

To reuse the reviewed build manifest, pass both `--images` and `--images-sha256`. Record its SHA-256 separately when reviewing the exact bytes of `complete.json` or the byte-identical builder output, including the final line feed. Set `IMAGE_MANIFEST` to the protected manifest file and `IMAGE_MANIFEST_SHA256` to that saved digest. For this option, each recipe role may omit `image` and `boot_artifacts.initrd.sha256`. Any supplied receipt or initrd digest must match the manifest. Enrollment matches the whole roster, topology, machine IDs, guest MACs, and traffic tags before it opens the state lease. The recipe still supplies the installed initrd path and owner, the boot directory and kernel pins, the topology path, and all other deployment inputs. Enrollment reads the initrd at the recipe's explicit path.

From the intended loopback-only namespace, use the enrolled account to generate the batch lab JSON. The command verifies every reviewed boot input and both consoles per pair under one idle state lease. It fills in the namespace, topology digests, and exact console identities. Use a new private output filename for `BATCH_LAB`.

```sh
(
  umask 077
  set -C
  chameleon network enroll-udp-probe-batch --recipe "$BATCH_RECIPE" \
    --images "$IMAGE_MANIFEST" --images-sha256 "$IMAGE_MANIFEST_SHA256" \
    --operator-authorized > "$BATCH_LAB"
)
```

For direct recipe enrollment, include each role's exact `image` receipt and set `boot_artifacts.initrd.sha256` to its `archive_sha256`. Omit both image manifest flags from the command.

```sh
chameleon network check-udp-probe-batch --lab "$BATCH_LAB" --operator-authorized
chameleon network qualify-udp-probe-batch-paused --lab "$BATCH_LAB" --operator-authorized
```

`check-udp-probe-batch` verifies readiness without starting guests. The paused-only command starts the complete roster paused under one deployment lease, checks the enrolled processes and private channels together, and retires them without resuming any guest. Success returns `paused_observation` and `paused_report_sha256` after durable retirement. The command takes `--timeout` for admission and `--cleanup-timeout` for its independent cleanup budget. It uses the original journal without creating a packet or collecting frames. Native paused admission remains to be exercised on the intended deployment.

```sh
chameleon network show-udp-probe-batch-paused "$PAUSED_RUN_ID" --lab "$BATCH_LAB" --operator-authorized
```

Use the original run ID and protected enrollment to reopen the same receipt after retirement. The command checks the saved digest, deployment, instance IDs, topology digests, and machine roster. It also checks the exact version 2 enrollment, including the role-to-image and port assignments for each pair. Retrieval needs only the enrolled account and protected files. A finished run with no retained paused receipt returns `no-paused-report` and exits 1. [Receipt verification levels](#verify-a-retained-native-paused-receipt)

Run the full fixture separately when authorized for guest execution.

```sh
chameleon network qualify-udp-probe-batch --lab "$BATCH_LAB" \
  --output "$BATCH_EVIDENCE_ROOT" --operator-authorized
chameleon network verify-udp-probe-batch-packet "$BATCH_EVIDENCE_ROOT/$RUN_ID" \
  --manifest-sha256 "$MANIFEST_SHA256"
```

Keep the `run_id` and `manifest_sha256` from the successful qualification outside the packet directory. The optional verification pin checks the exact completion marker before any packet artifact is read. Verification without an independent pin checks internal consistency only.

The runner admits the full roster in one deployment lease. It resumes all receivers, waits for each receiver's exact socket-readiness record, and then resumes the senders. The broker starts traffic handling after the last resume acknowledgment. The retained packet includes the shared broker window, ordered resume acknowledgments, receiver barrier time, and the original per-instance evidence. Offline verification replays each pair and checks the recorded cross-pair roster, timing, and attribution. The research workspace shows the batch timing and opens the original broker records for each environment. [Browser inspection](RESEARCH.md#browser-workspace)

For combined CPU and memory accounting, start the qualification command inside the dedicated cgroup described in the collection guide and add `--measure-workload-cgroup`. The same packet verifier checks the resource artifact together with the original traffic and lifecycle evidence. [Measure the native UDP workload](COLLECTION.md#measure-the-native-udp-workload)

Recover a pending paused qualification or fixture batch under the same enrollment and original run ID.

```sh
chameleon network recover-udp-probe-batch "$RUN_ID" --lab "$BATCH_LAB" --operator-authorized
```

#### Resume staged batch publication

After verified retirement the controller binds the packet's manifest and directory to the exact guest generations and enrollment under the original journal lease. Publication gets a fresh `--timeout` budget. A failed qualification with `publication_receipt_recorded` includes the `run_id` of that binding. If the original directory contains the full staged packet, retry from the enrolled account while the deployment is idle.

```sh
chameleon network resume-udp-probe-batch-publication "$RUN_ID" \
  --lab "$BATCH_LAB" --output "$BATCH_EVIDENCE_ROOT" --operator-authorized
```

The command verifies the original directory and every artifact before completing the marker. Repeating it also verifies a packet whose marker was already installed. Missing or changed artifacts leave staging incomplete. The retry uses the original state and evidence files. [Native workload measurement](COLLECTION.md#measure-the-native-udp-workload)

#### Qualify recovery after controller death

Use a dedicated Linux lab enrollment and fresh, empty consoles for this separate fault run. Run the tool as the enrolled account from the original network namespace and AppArmor scope. The output root must already exist with private permissions.

```sh
python -m tools.qualify_udp_batch_recovery --lab "$BATCH_LAB" \
  --output "$BATCH_EVIDENCE_ROOT" --authorize-process-death
```

The tool launches an owned controller worker. It pauses the worker immediately after the first receiver's QMP resume acknowledgment, with the journal's resume intent still pending and the broker workers gated. The supervisor terminates its own worker and independently reopens the protected journal. It verifies the original roster and cut digest, waits for the kernel to confirm absence of every enrolled process, and runs the ordinary recovery twice. Success requires both readbacks to agree on the fully retired original roster and the reserved packet directory to stay empty. The QMP reply establishes acknowledgment of the command. Guest behavior and full batch execution have their own qualification run.

Keep the report with the private enrollment and run state. A successful report retains the pre-cleanup observation as `resume_cut` alongside `resume_cut_sha256`. If the result reports `idle_verified: false`, inspect the exact run and use its original enrollment for recovery. An unresolved run remains quarantined. [Native confinement](NATIVE_CONFINEMENT.md#qualify-the-enrolled-host-separately)

#### Qualify cleanup after the execution deadline

Use a fresh enrollment with empty consoles in the same dedicated Linux qualification scope.

```sh
python -m tools.qualify_udp_batch_timeout --lab "$BATCH_LAB" \
  --output "$BATCH_EVIDENCE_ROOT" --timeout 60 --cleanup-timeout 30 --authorize-timeout
```

This run waits for the original execution deadline after the first receiver's resume becomes durable. The other guests remain paused and broker workers stay gated. The normal controller handles the timeout with its separate cleanup deadline. The tool checks that cleanup returned on time, the original journal records every member retired, the kernel confirms absence of those processes, and the reserved packet directory is empty. A successful qualification reports `outcome: "timed-out"`, the acknowledged `resume_cut`, and the execution and cleanup timing. Recovery after a failed check remains a failed qualification, even if recovery subsequently verifies the lab idle. [Native confinement](NATIVE_CONFINEMENT.md#qualify-the-enrolled-host-separately)

Both tools record a version 2 `resume_cut` that binds the exact UDP enrollment digest and network namespace to the first receiver, original roster and guard observations. Record the report SHA-256 independently. The nested `resume_cut_sha256` covers only the canonical observation. The timeout records `acknowledged: true`. For a controller crash, the resume intent is still pending in SQLite.

#### Verify a saved UDP recovery report

Save the complete JSON output of either successful qualification in a private file. At collection time, record its SHA-256 separately from the file. Preserve the exact bytes, including the final newline. Use the original protected batch enrollment and the independent file digest on the enrolled Linux account. Run from the source checkout with no active run.

```sh
python -m tools.verify_udp_batch_recovery --lab "$BATCH_LAB" \
  --report "$REPORT" --report-sha256 "$REPORT_SHA256" --operator-authorized
```

The [verifier](../tools/verify_udp_batch_recovery.py) checks the full file pin, the canonical version 2 observation and the selected receiver. It matches the original enrollment, namespace, retired members, process generations and guard receipts against the idle journal. It also checks the ordering and allowed cleanup budget of recorded timeout timestamps. A pending resume indicates the controller crash case. An acknowledged resume indicates the deadline case.

A successful check returns `ok: true` and `live_checks_performed: false`. It uses the private state lease without rollback and never opens the provider or enters the guest network. It cannot independently repeat past process absence checks or establish that a controller died. Those claims rely on the original qualification. A fresh digest calculated from an untrusted copy cannot establish provenance.

To recheck a retained observation from Python, pass `canonical_json(report["resume_cut"])` and the pinned `resume_cut_sha256` to `decode_resume_cut` in `tools.udp_batch_recovery_journal`. Under the original protected state lease, call `verify_retired_resume_cut(journal, cut, namespace=config.namespace, enrollment_sha256=digest)` with the digest computed from the original protected configuration by `udp_paused_enrollment_sha256`. Verification reads the retired roster, namespace and guard receipts in one transaction. A fresh process absence check still depends on the kernel and the enrolled scope.

Version 1 observations preserve the earlier digest. For historical roster and guard checks only, omit both keyword arguments when verifying version 1. Those observations cannot establish the exact enrollment or namespace.

### Locate an interrupted native run

When a native qualification exits without a report, read the original enrollment's journal to recover the run ID and identify pending mutations. If a killed writer left a hot SQLite journal, authorize rollback with `--rollback-interrupted-write` on the same status command. The journal lease must be free. Use the reported `active_run_id` for the matching `recover` command. When the selected run is retired, use its `run_id` for the matching publication command if a fully staged packet remains. [Native journal status](RESEARCH.md#native-qemu-run-journals)

### Verify a retained native paused receipt

Use `--enrollment-sha256` with the digest from a successful readiness check to require the exact enrollment at qualification. For an exact-enrollment paused receipt, compare its `paused_observation.enrollment_sha256` with the saved readiness digest. [Pin the readiness enrollment](NATIVE_CONFINEMENT.md#use-the-readiness-enrollment-in-qualification)

The native UDP batch, DNS, and isolation paused commands record the enrollment SHA-256 before any provider dispatch. They publish the version 2 report after the original roster retires and return `enrollment_verification: "exact-enrollment"`. Readback repeats this binding using the selected protected enrollment and the original journal. Earlier UDP batch and DNS version 1 receipts remain available with `enrollment_verification: "legacy-plan-only"`. That historical result covers the original deployment identifier, topology, and roster and carries the original report digest. Use a new live paused run to establish the current deployment state.

A missing or inconsistent guard receipt blocks admission of the entire native batch. If a later check fails, stop and verify the original guests under the deployment lease. Preserve the journal for recovery. The controller can finish verified retirement without publishing a paused report. The [launch order check](COLLECTION.md#measure-the-native-udp-workload) also applies to saved UDP recovery observations.

Native paused qualifications and fixture runs bind the host boot and network namespace identity at reservation. The controller rechecks this identity against the deployment before dispatching each guest, admitting the broker, resuming each guest and publishing a paused report. A missing or changed record blocks those operations. Preserve the original deployment and journal for inspection. Completion requires verified retirement and a fresh link inventory from that same namespace confirming it contains only loopback. If the final check fails, inspect the namespace and recover the original run after restoring its enrolled scope. The controller can repeat the final check without stopping guests already recorded as retired. If the run already finished, a recovery retry only verifies the idle journal, settled roster and original namespace under the lease. It does not repeat the link inventory or establish current isolation. The failed qualification yields no successful receipt or evidence packet. Recovery of older runs relies on the original protected namespace enrollment.

The first new guarded reservation upgrades the launch reservation table inside the same transaction. Upgrade all controllers sharing this state together. Older controllers reject the extended table. Read-only inspection and recovery do not upgrade the journal. Earlier runs keep their original records without a reconstructed digest.

New scoped reservations store a separate digest of the run ID, boot UUID, network device and inode. If the namespace record disappears or no longer matches that digest, the controller can still retire independently identified guests. The run remains active and prevents the next reservation. Preserve the journal and investigate the discrepancy before recovery. Never manufacture a replacement record from the current namespace.

When reading a version 2 paused report or resuming an enrollment-bound packet publication, use the original configuration. The journal checks the recorded boot, network namespace device and inode in the same transaction as the receipt. This historical check does not require entering the namespace. Earlier version 2 reports created before namespace recording cannot pass exact verification because a missing record could also indicate data loss. Preserve those journals and collect a fresh qualification for current use. A version 1 plan-only report or an explicitly pinned legacy DNS packet can still be read without a namespace record. A conflicting record blocks either legacy path.

### Verify retained UDP probe captures

Save the original topology and the adapter's exact sender and receiver port enrollment independently of the captures. The `udp_peer_probe_capture_enrollment` helper exports the version 1 JSON object from verified adapter bindings. Keep it with the lifecycle record and retain both stopped consoles and the canonical broker trace as separate files. Use private local files that will remain stable during verification. [Enrollment export](../chameleon/udp_peer_probe_files.py)

```sh
chameleon network verify-udp-probe topology.json --enrollment ports.json \
  --sender-console sender.raw --receiver-console receiver.raw --broker-trace broker.jsonl
```

The report includes the topology digest, environment instance, capture digests, and exact byte ranges for the three UDP dispositions and both consoles' route and probe records. The `retained-udp-peer-probe` scope verifies that the files agree with the independently supplied enrollment and replayed policy. Establish the capture writers, common run, guest shutdown, and host containment from the separate lifecycle evidence.

## Simulator export

The compiler produces a JSON-ready export containing the expected services, deterministic provider files, and a structured simulator-egress netem plan when shaping is configured. The fixed address is `192.0.2.2` on the dedicated link. CoreDNS handles `fixture.test` on TCP and UDP port 53. NGINX serves the fixed response on TCP port 8080. The Broken Internet fixture can send HTTP to the simulator address directly after observing NXDOMAIN.

The simulator provider configuration has no DNS forwarding or HTTP proxy. The deployed VM and link must separately enforce host, LAN, guest, and internet separation. Use a reviewed CoreDNS build with the `bind`, `file`, and `template` plugins. Load its configuration from a fresh deployment directory where the relative zone file resolves, with a scoped ability to bind port 53 in the simulator. NGINX needs the standard HTTP modules for the emitted directives. Give it a separate trusted prefix, collect the fixture server's JSON Lines access log over private supervised standard output, and keep bootstrap and service errors on standard error. The netem description specifies egress, queue size, delay, loss, and seed. The eventual live adapter must identify the authorized interface and verify observed behaviour before making the world available. [CoreDNS bind](https://coredns.io/plugins/bind/) · [CoreDNS file](https://coredns.io/plugins/file/) · [CoreDNS template](https://coredns.io/plugins/template/) · [NGINX switches](https://nginx.org/en/docs/switches.html) · [HTTP evidence ingestion](COLLECTION.md) · [iproute2 netem](https://github.com/iproute2/iproute2/blob/main/man/man8/tc-netem.8)

Static exports have portable tests. An isolated NGINX syntax check can use the generated files with only their listen endpoint changed to a private Unix socket. Measure service responses, shaping, and the connected containment boundary on the enrolled deployment. [Simulation tests](../tests/test_simulation.py) · [Release gates](ROADMAP.md#release-gates)

## Simulator startup observations

The simulator self-check uses its fixed numeric IPv4 address for both ends of each probe. Before connecting, it verifies that the matching Linux route resolves as local on the enrolled loopback interface. One shared deadline bounds the whole exchange. The check verifies the authoritative `fixture.test` A answer or NXDOMAIN over UDP and TCP, and the configured HTTP status and exact fixture body when HTTP is enabled. The startup record carries the original replies and the digests of the effective world and generated configuration files. [DNS wire protocol](https://www.rfc-editor.org/rfc/rfc1035.html) · [HTTP framing](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.3) · [Linux resolved route lookup](https://raw.githubusercontent.com/torvalds/linux/v7.0/net/ipv4/route.c#L3089)

The host startup poll reads the enrolled output-only console twice at the same prefix length. Successive polls preserve the earlier bytes and observed file extent. The parser verifies a single complete readiness marker and retains its exact byte range. The controller still needs to establish the current simulator guest generation and enrolled boot image around that poll. Peer delivery, shaping and the dedicated link's containment each need separate observations. Local startup HTTP checks stay outside the version 1 experiment access log through the generated peer-address policy. [Paired startup observations](#paired-host-observations) · [Access-log evidence](COLLECTION.md)

### Guest service supervision

The Linux supervisor stages the compiled service files in an empty, private workspace. It launches enabled providers from verified executable descriptors at the enrolled paths `/usr/bin/coredns` and `/usr/sbin/nginx`. Each provider runs in the foreground with separate bounded standard output and error files. NGINX uses one process so the supervisor can match its listener to the child directly. The supervisor runs with the enrolled unprivileged UID and GID, an empty supplementary group list, zero active or inheritable capabilities, and Linux `no_new_privs`.

Startup checks all four IPv4 and IPv6 TCP and UDP tables for the two fixed ports. The supervisor checks that enabled bindings map to the expected child socket descriptors before and after it runs the local protocol probes. Missing bindings or connection refusal can retry within the startup deadline. Unexpected bindings, failed ownership checks, and invalid replies reject startup. The supervisor stops and reaps the children on exit, including after partial startup.

The reviewed simulator image must protect the providers, interpreter, dynamic libraries and supervisor code. The guest needs a readable procfs view with all four socket tables so the supervisor can exclude IPv6 listeners on the fixed ports. Grant permission for unprivileged port 53 within the guest's isolated network namespace, for example with `net.ipv4.ip_unprivileged_port_start=53`. The connected controller and guest bootstrap still need to provide this enrolled environment and qualify actual provider startup, peer traffic and cleanup. [Linux IP sysctl](https://docs.kernel.org/networking/ip-sysctl.html) · [NGINX process control](https://nginx.org/en/docs/control.html)

### Simulator boot enrollment

The version 1 boot record stores the canonical connected world, a digest of the compiled provider files, and executable digests for exactly the enabled providers. It travels in the immutable boot inputs. The guest decodes the exact canonical bytes and recomputes the configuration digest. It stages that world under `/run/chameleon/simulator` using UID and GID 10000.

From the reviewed checkout, generate the boot record using the independently reviewed SHA-256 pins of the exact provider binaries staged in the simulator runtime. Give a pin for each enabled service and omit the corresponding option when that service is disabled.

```sh
python -m tools.enroll_simulator_boot --world examples/ghost-internet.v1.json \
  --dns-sha256 "$COREDNS_SHA256" --http-sha256 "$NGINX_SHA256" \
  > "$SIMULATOR_BOOT"
```

Use a new private output file. Standard output contains the canonical bytes with no trailing newline. Pass the original file to an image builder with `--boot-enrollment`. [Enrollment command](../tools/enroll_simulator_boot.py)

The guest runtime requires a separately opened write-only, nonblocking terminal for readiness. It checks the staged configuration and rechecks the providers before each write attempt. A three-second output deadline bounds frame publication, and the runtime continues checking liveness within the guest-local deadline. Provision the terminal in the trusted bootstrap with byte-preserving output and a single writer. The host still needs to confirm the complete frame in the enrolled log and enforce an independent VM shutdown deadline. [Linux serial console](https://docs.kernel.org/admin-guide/serial-console.html)

The reviewed PID 1 launches `python3.14 -I -S -B -m chameleon.simulator_entry NAMESPACE_FD CONSOLE_FD` after dropping privileges. It passes only the two verified descriptors with their actual numbers. The entry point validates the distinct numbers, matches the namespace to its current kernel namespace, verifies the UART, and marks both descriptors close-on-exec before launching any provider. It reads the bounded root-owned `/etc/chameleon/simulator-boot.v1.json` at mode 0444 and uses a guest-monotonic deadline and cooperative shutdown. The simulator image stages the package at a trusted import path and owns the guest mount, network and shutdown setup. [Python isolated mode](https://docs.python.org/3.14/using/cmdline.html#cmdoption-I)

### Offline simulator probe image

`python -m tools.build_simulator_image` builds an initramfs for the zero-NIC provider qualification profile. It takes the canonical record produced by `enroll_simulator_boot`, a reviewed static x86-64 BusyBox, and a private staged Linux Python 3.14 runtime. Its version 1 runtime manifest is a JSON object with `version` and `files`. Each file maps from its exact relative archive path to a lowercase SHA-256 digest. The supplied manifest and BusyBox each require an independent digest. Enroll the exact provider binaries in the boot record and include only its enabled providers in the runtime.

Stage the interpreter at `usr/bin/python3.14`, its standard library at `usr/lib/python3.14`, and the enrolled loader at `lib64/ld-linux-x86-64.so.2`. Include the native Python extensions and complete shared-library dependencies for the exact runtime and providers. Resolve and review dependencies from the source packages before staging. The builder checks paths, hashes, file types, ELF architecture and entry points, and the permitted loader. It writes one new deterministic gzip-compressed `newc` archive smaller than 64 MiB and reports its digest. [Build tool](../tools/build_simulator_image.py) · [Linux initramfs format](https://docs.kernel.org/driver-api/early-userspace/buffer-format.html)

New build receipts also record `common_archive_members_v1_sha256`. This digest covers the ordered member names, modes, byte counts, and content digests, including the directories, project modules, and enabled provider binaries. Its three world-dependent slots are the fixed simulator boot record, peer record, and optional `sch_netem.ko`. The exact archive and sidecar digests remain in the image receipt. A provider binary change or a different enabled provider set therefore changes the common member digest. [Image receipt](../chameleon/simulator_boot.py)

The probe image requires the reviewed kernel marker `chameleon.simulator=probe-v1` and an enrolled output-only UART. The guest checks for loopback as its sole interface, binds the fixed test address there, and starts the provider worker as UID and GID 10000 with an empty supplementary group list and `no_new_privs`. It uses a 20 MiB scratch mount and a finite lifetime. Host-side zero-NIC admission and a VM shutdown deadline remain mandatory. Booting the assembled image, live provider readiness, packet shaping, and delivery over the paired link require separate qualification. [Linux serial console](https://docs.kernel.org/admin-guide/serial-console.html) · [Linux no-new-privileges flag](https://docs.kernel.org/userspace-api/no_new_privs.html)

### Paired simulator guest

Pass the canonical record from `enroll_simulator_peer` with `--peer-enrollment` to build a paired image. The sidecar binds the simulator MAC, the paired link assignment digest, and the exact simulator boot record. The paired runtime also requires manifest-pinned iproute2 files at `usr/sbin/ip` and `usr/sbin/tc`. The paired domain definition checks the raw provider XML and the enrolled TAP attachment against the original blank baseline. [Paired simulator definition](../chameleon/simulator_paired_definition.py)

The paired boot uses the fixed `chameleon.simulator=paired-v1` marker. Guest init verifies the enrolled virtio `eth0` and loopback, assigns `192.0.2.2/30` without a gateway, disables IPv6, forwarding, and proxy ARP, and checks the resulting addresses and routes. Guest netem requires one transmit queue and verifies a clean `pfifo_fast` baseline before applying the compiled egress settings. A shaped world checks the queue limit, delay, loss and requested seed against the kernel readback before starting the worker. [Linux default qdisc](https://docs.kernel.org/admin-guide/sysctl/net.html#default-qdisc) · [Linux netem readback](https://raw.githubusercontent.com/torvalds/linux/v7.0/net/sched/sch_netem.c#L1211)

For a reviewed kernel with modular netem, supply its decompressed `sch_netem.ko` with `--netem-module` and give the SHA-256 of those exact bytes with `--netem-module-sha256`. The builder accepts the single named module for shaped paired worlds. Guest init checks the kernel release, then hands the verified bytes to the kernel from a sealed descriptor. The Linux kernel applies its configured module signature and compatibility policy. A kernel with netem built in needs no staged module.

The guest emits the raw qdisc listing before its service readiness frame. The host parser binds both observations to the enrolled world and peer, verifies the listing against the compiled plan, and retains their original byte ranges. The paired lab still requires independent host containment, peer delivery, and measured packet effects. [Paired console parser](../chameleon/simulator_paired_console.py)

The managed session accepts Ghost Internet, Broken Internet, Slow Internet, and Custom through the same paired lifecycle. Each pair is enrolled to one canonical world. Running a different world requires a separate enrolled deployment, and replay uses the original world and collector selections. The fixed fixture probes DNS and HTTP independently, so Broken Internet can record both configured responses and Custom with a disabled service can report an unavailable outcome. Use the descriptive fixture profile report to inspect observations across deployments. [Managed session](../chameleon/paired_network_smoke_session.py) · [Fixture profile reports](COMPARISON.md#fixture-profile-reports)

Paired evidence carries the common member digest from the reviewed image receipt when one is present. Keep the original receipt for each enrolled deployment and its replays. A controlled cross-world comparison also requires comparable host, VM, and collector evidence. [Paired evidence provenance](../chameleon/paired_network_smoke_evidence.py)

### Paired host observations

`prepare_paired_simulator_definition` verifies the fixed paired definition and the measured boot files before reserving its private run console. Record the provider's exact inactive XML digest after defining the domain. Under the deployment lease, `PairedSimulatorObserver.check_paused` checks the current baseline, complete paired XML, QEMU task confinement, boot files, virtlogd, and the empty console. Both samples must match the enrolled Linux boot. [Paired preparation](../chameleon/simulator_paired_definition.py) · [Host observer](../chameleon/simulator_paired_observation.py)

After the caller durably acknowledges simulator resume, `poll_startup` checks the same active domain, QEMU leader generation, TAP launch and descriptor facts, and logger around each console read. Read-only provider requests use the current stage deadline and cancellation. Pass the prior poll for every subsequent read to retain the observed prefix. Each QEMU sample checks its own thread group, allowing worker threads to change after resume. Supply an explicitly authorized pin for the enrolled network namespace to check the actual TAP attachment in both stages. Independently establish the console writer and host boundary before treating the startup records as run evidence. [Host observer](../chameleon/simulator_paired_observation.py)

### Host probe observations

The offline definition builder adds the fixed simulator command line and a run-specific serial file to the reviewed blank domain. Host preparation checks the reviewed image receipt against the requested boot enrollment and the measured initrd digest and size before reserving the private console. The caller holds the lab lease and records the exact provider XML digest after definition. [Probe definition](../chameleon/simulator_probe_definition.py)

The read-only paused check requires the owned snapshot and matches the inactive and active XML to the blank zero-NIC profile. It checks QEMU launch arguments and confinement fields, the enrolled boot files, virtlogd, and the fresh empty console. After the caller acknowledges resume, the startup poll checks the same running QEMU generation, VM definition, and logger on both sides of each console read. A previous prefix must belong to that same paused observation. [Probe observations](../chameleon/simulator_probe_admission.py) · [Libvirt resume implementation](https://raw.githubusercontent.com/libvirt/libvirt/v12.0.0/src/qemu/qemu_driver.c#L1588)

The caller owns lifecycle mutations and shutdown. Native qualification must establish the live connection between the QEMU serial backend, its virtlogd handler, and the enrolled console file. [Libvirt character-device backend](https://raw.githubusercontent.com/libvirt/libvirt/v12.0.0/src/qemu/qemu_process.c#L6904) · [Virtlogd write path](https://raw.githubusercontent.com/libvirt/libvirt/v12.0.0/src/logging/log_handler.c#L104)

### Managed zero-NIC qualification

Under a uniquely registered domain lease, `SimulatorProbeLibvirtControl.qualify` restores the reviewed blank snapshot, starts the simulator paused, checks the paused state again before resume, and waits for the first verified startup frame. Provider mutations require durable intent. Snapshot restores are acknowledged after a verified postcondition. A pending call quarantines the lab for independent reconciliation.

The journal binds the run to the current host boot and pins its QEMU generation. The first accepted startup prefix is persisted with its digest and frame byte range before stop. On shutdown the retained console must still contain those exact prefix bytes. The independent cleanup budget covers stop, console capture, and blank snapshot restoration, including cancellation during startup. The qualification result describes local simulator readiness and verified cleanup. Paired guest execution and native qualification remain separate release gates. [Managed simulator probe](../chameleon/simulator_probe_control.py) · [Mutation journal](../chameleon/smoke_journal.py)

### Verify a retained guest bridge qualification

The [bridge qualification fixture](../tools/qualify_link_guest.py) exercises a fixed bridge and two TAPs inside a separately inspected zero-NIC guest. Build the version 4 image from the [paired link runtime and reviewed kernel modules](#qualify-the-paired-link-commands-in-a-disposable-guest). Use the same staging command and add `--frame-controls` to the builder. Retain the kernel digest and the complete `bridge-counted-frame-qualification-image` receipt. Its `rendered_sha256` identifies the expected firewall commands before boot.

```sh
python -m tools.build_paired_link_qualification --frame-controls \
  --busybox "$BUSYBOX" --busybox-sha256 "$BUSYBOX_SHA256" \
  --runtime "$STAGE/runtime" --runtime-manifest "$STAGE/manifest.json" \
  --runtime-manifest-sha256 "$RUNTIME_MANIFEST_SHA256" \
  --kernel-release "$KERNEL_RELEASE" --output "$INITRAMFS"
```

Append the required `--module NAME FILE SHA256` arguments for loadable dependencies. The image contains only the selected fixture. For this profile, direct boot with `quiet console=ttyS0,115200n8 rdinit=/init ipv6.disable=1 chameleon.link_qualification=1`. Check that the VM has no NICs, disks, shared filesystems or passed-through devices before resume. Use a 60-second host deadline and a 128 KiB output-only console. Retain the console bytes and their independently recorded SHA-256 after verifying shutdown through the provider.

```sh
chameleon evidence verify-link-qualification "$CONSOLE" \
  --sha256 "$CONSOLE_SHA256" --rendered-sha256 "$RENDERED_SHA256"
```

The verifier checks the complete recorded sequence for initial loopback, ruleset identity, TAP traffic controls in both directions, eleven hook queries with five matched registrations, pass, and the poweroff request. The verifier rejects records embedded in other console lines, including a failure after the poweroff request. It returns the original byte range for each accepted record. The report covers the guest fixture's observations. The provider's evidence establishes shutdown and restored state, and connected analysis guests require their own qualification. [Network scope](THREAT_MODEL.md#admission-and-negative-controls)

Versions 3 and 4 retain the original nftables JSON listing, up to 48 KiB, as ordered base64 records. The verifier recomputes its `ruleset_sha256`, checks the loaded rules against the dedicated policy, rejects unrelated tables and compares the rendered policy digest with the build receipt. Each `ruleset_chunks` entry identifies the console range and the decoded range in the listing. Handles and native metadata can vary across boots. For archived version 1 and 2 consoles, supply the independently recorded `--ruleset-sha256 "$RULESET_SHA256"` in place of the rendered digest. Those versions do not contain a complete listing for independent inspection.

Versions 2 through 4 inspect the ruleset, hook inventory and interface identities before and after the transfers. They record nine frames in each direction. A broadcast ARP request and an IPv4 frame must reach the peer. The six following controls cover an unexpected source MAC, the bridge MAC, an unknown peer MAC, an unassigned address, a destination outside the test subnet and IPv6. A final permitted IPv4 frame has a different identifier and payload from the first. The IPv4 and IPv6 addresses are fixed documentation addresses inside the guest-owned bridge. No route to an external destination is needed.

For each row in `frames`, follow `offset` and `length` back to the original console line. The `sent` and `received` fields contain hexadecimal Ethernet bytes. A permitted frame requires an exact peer read. For a negative control, `received` must be `null` after at least 400 ms without a readable frame on either TAP. The guest records monotonic times and both TAPs' counters around each transfer. Each sent frame must advance only the sending TAP's RX packet and byte counts. For an allowed transfer, the receiving TAP's TX counts must also advance by that exact frame. All other observed counters must be unchanged. The next observation must begin with the previous counters. The verifier keeps version 1 reports in their original form without inferring missing frame data.

Version 4 adds a final anonymous counter followed by a drop verdict to each of the fixture's two ingress chains. Both chains retain their default drop policy. The deployed paired firewall is unchanged. The guest requires zero initial counts and checks the nftables generation around the listings and hook queries, and before each frame. All eighteen controls must fit in one 60-second interval. The host deadline independently covers boot through shutdown.

Each `drop_observation` identifies the original `DROPS` line, direction, control, generation, rule handles and cumulative packet and byte counts. A permitted frame must leave both counters unchanged. A denied frame must increment only its sender's rule by one packet and the length after removal of the 14-byte Ethernet header. The five negative IPv4 frames and one IPv6 frame per direction should therefore total six packets and 321 bytes on each rule. This expectation is specific to the untagged frames in this fixture. [Linux TAP receive path](https://github.com/torvalds/linux/blob/v7.0/drivers/net/tun.c#L1744) · [Ethernet header processing](https://github.com/torvalds/linux/blob/v7.0/net/ethernet/eth.c#L148-L156) · [nftables counter implementation](https://github.com/torvalds/linux/blob/v7.0/net/netfilter/nft_counter.c#L38-L48)

To reconstruct each subsequent listing within the console budget, the verifier replaces just the four decimal counter literals in the preceding listing with `counter_values` in their original order. It checks the entire resulting document, the exact byte digest and both role summaries at every step. The report retains `ruleset_generation`, the initial `ruleset_sha256` and `final_ruleset_sha256`. The guest rejects any other byte change. Versions 1 through 3 have no rule counter evidence. [Counter verification](../chameleon/link_drop_evidence.py) · [Console verification](../chameleon/link_qualification_console.py)

None of the guest records can exclude delivery to an unobserved endpoint. Keep the dedicated zero-NIC guest under exclusive control and retain the provider's independent isolation and shutdown observations. [Control verification](../chameleon/link_control_evidence.py) · [Linux interface statistics](https://docs.kernel.org/networking/statistics.html) · [Linux TAP accounting](https://raw.githubusercontent.com/torvalds/linux/v7.0/drivers/net/tun.c)

### Qualify the paired link commands in a disposable guest

This fixture prepares one bridge and two persistent TAPs in a guest that boots with loopback as its sole interface. It runs the documented `paired prepare-link`, renders the image policy and the firewall from the saved enrollment, checks and installs that firewall, then runs `paired check-link --include-observation`. Before boot, independently confirm that the disposable VM has zero NICs, disks, shared filesystems, and passed-through devices. Use direct boot and a bounded output-only console. [Paired link setup](INSTALL.md#check-the-isolated-host-link) · [Guest fixture](../tools/qualify_paired_link_guest.py)

Stage the reviewed Linux package filesystem with Python 3.14, iproute2, nftables, the matching standard library with ctypes and SQLite, and their shared libraries. The stager resolves the declared ELF dependencies from the reviewed package tree. Choose a new output directory under a protected parent. Retain the `manifest_sha256` from the completed stage before building the image.

```sh
python -m tools.stage_paired_runtimes --link-qualification --source-root "$SOURCE_ROOT" --output "$STAGE"
python -m tools.build_paired_link_qualification \
  --busybox "$BUSYBOX" --busybox-sha256 "$BUSYBOX_SHA256" \
  --runtime "$STAGE/runtime" --runtime-manifest "$STAGE/manifest.json" \
  --runtime-manifest-sha256 "$RUNTIME_MANIFEST_SHA256" \
  --kernel-release "$KERNEL_RELEASE" --output "$INITRAMFS"
```

Add `--module NAME FILE SHA256` for each loadable module required by the exact guest kernel. The fixture supports `llc`, `stp`, `bridge`, `tun`, `nfnetlink`, `libcrc32c`, `nf_tables`, `nft_meta_bridge`, and `nfnetlink_hook` in dependency order. Use the verified, uncompressed `.ko` bytes from the matching signed distribution packages. Preserve the SHA-256 of the boot kernel independently and retain the builder receipt with the source revision. The guest kernel also needs the TCX query interface, the bridge VLAN database, and the IPv6 sysctls used to confirm that IPv6 is disabled on the enrolled devices. [Image builder](../tools/build_paired_link_qualification.py) · [Supported environments](ENVIRONMENT.md)

Supply `chameleon.paired_link_qualification=1` and enable the output-only serial console in the pinned kernel command line. Set a 60-second host deadline and a 256 KiB console limit. Independently verify guest retirement before retaining the console and its digest. The verifier recomputes the expected firewall digest and binds the reported link check to the enrolled policy. Its byte range points to the original console record. A successful guest report covers the link inside that guest. The enrolled provider, live QEMU TAP ownership, and the connected deployment's containment require their own checks. [Paired qualification](INSTALL.md#qualify-and-run-the-pair)

```sh
chameleon evidence verify-paired-link-qualification "$CONSOLE" --sha256 "$CONSOLE_SHA256"
```

The fixture emits one `CHAMELEON_PAIRED_LINK_QUALIFICATION_V3` record. Its canonical JSON payload is limited to 96 KiB. The guest checks the write-only serial terminal and waits for it to drain before requesting shutdown. Reject the run if the host deadline expires, the guest requires forced retirement or the console cannot be collected in full.

The [console verifier](../chameleon/paired_link_qualification_console.py) reconstructs `link_check.link_observation` from the enrolled namespace, sysfs view, link policy and recorded measurements. It checks the standalone inspection identifier, all four idle driver replies, two empty packet socket observations, root queue handles, six TCX slots, hook inventory and firewall facts. The inspection must fit within the 45-second guest command window recorded by `check_started_ns` and `check_finished_ns`. The verifier recomputes `link_observation_sha256` from that complete observation.

The fixture reads the full native nftables listing once more after the check. The original bytes are in `ruleset_base64` with a decoded limit of 48 KiB. The verifier checks both dedicated tables, rejects unrelated objects and compares the exact listing digest and metadata against the observation. Record the provider's independent boot and shutdown checks with the console digest. A successful check covers idle devices inside the disposable guest only.

Earlier consoles remain readable. Version 2 retains four idle driver replies in `link_check.tap_channels` but lacks the rest of the observation needed to recompute its digest. Version 1 has no queue readings. The [bridge frame tests](#verify-a-retained-guest-bridge-qualification) use a separate fixture and record format.

#### Exercise the paired control session inside a disposable guest

For a rehearsal of [the active maintenance check](INSTALL.md#exercise-an-idle-paired-link), use the same verified inputs and add `--paired-controls` to the image builder. Require receipt scope `paired-link-controls-image`. This option installs the same Python runner under a separate, fixed archive path. The init wrapper and Python both require the matching kernel marker `chameleon.paired_link_qualification=2`. Leave the IPv6 sysctls available. A boot argument cannot enable transfers on an idle-only image. The counted bridge profile and this option are mutually exclusive.

Keep the same external zero-NIC, diskless and output-only checks. Use a 180-second host deadline and a 256 KiB console limit. The guest retains the 60-second preparation and idle deadline. It runs `qualify-link-controls` only after the complete version 3 idle observation verifies. It checks the original enrollment and firewall listing again after both TAP descriptors close. A failed command, changed input or unconfirmed console drain invalidates the series.

Verify a current combined run with its independently retained console digest.

```sh
chameleon evidence verify-paired-link-qualification "$CONSOLE" --sha256 "$CONSOLE_SHA256" \
  --require-transfer-clock
```

The combined fixture emits one `CHAMELEON_PAIRED_LINK_QUALIFICATION_V4` record of at most 224 KiB. The option requires a version 3 transfer report in `controls` with matching boot and time namespace identities before and after the transfers. It rejects idle-only records and earlier combined runs that lack clock observations. Omit the option to inspect archived evidence, including version 4 consoles with a version 2 transfer report. Both modes validate all evidence required by the recorded version.

The transfer report covers the guest's monotonic clock. The two inspections must have distinct IDs and the same stable host policy. The 70-second transfer command interval must follow the idle command and cover the original host readings. The combined guest work has a 135-second deadline, leaving time for serial output and shutdown. This rehearsal measures the link built inside the guest. [Deployment qualification](INSTALL.md#match-host-controls-to-paused-admission) requires separate reports from the actual host namespace and its paused journals.

### Guest-local netem calibration

The separate Linux calibration tool uses the fixed `chameleon.netem_qualification=1 ipv6.disable=1` boot parameters. Start from the reviewed disposable image and exact kernel and iproute2 builds. Independently verify that the VM has zero NICs before boot and that it has stopped before retaining its original output-only console. Guest PID 1 starts with loopback as its sole interface and creates two guest-owned TAPs for the fixed Ethernet probes. [Calibration guest](../tools/qualify_netem_guest.py)

Build the initramfs offline from a reviewed source checkout, a pinned static x86-64 BusyBox, and a private, operator-owned runtime directory. A separate JSON manifest with `schema_version` set to `1` maps each exact relative POSIX runtime path to its SHA-256 digest in `files`. Include `usr/bin/python3.14`, `usr/sbin/ip`, `usr/sbin/tc`, `lib64/ld-linux-x86-64.so.2`, Python encodings, and the required standard library, native extensions, and shared libraries at their guest load paths. Both iproute2 binaries should come from the same reviewed package build. Copy the resolved executable bytes into `usr/sbin/ip` as a regular file. The builder supplies the calibration code itself. [Ubuntu iproute2 file list](https://packages.ubuntu.com/ko/resolute-updates/amd64/iproute2/filelist) · [Calibration image builder](../tools/build_netem_calibration_image.py)

```sh
python -m tools.build_netem_calibration_image \
  --busybox "$BUSYBOX" --busybox-sha256 "$BUSYBOX_SHA256" \
  --runtime "$RUNTIME" --runtime-manifest "$RUNTIME_MANIFEST" \
  --runtime-manifest-sha256 "$RUNTIME_MANIFEST_SHA256" \
  --kernel-release "$KERNEL_RELEASE" --output "$INITRAMFS"
```

Add one `--module NAME FILE SHA` for each required loadable module, skipping features built into the pinned guest kernel. Guest init loads supplied modules in the order `llc`, `stp`, `bridge`, `tun`, `sch_netem`. The kernel's traffic-control scheduler support provides `pfifo`. For a distribution kernel, authenticate the exact kernel image and module packages for the same release, ABI, build and architecture using signed archive metadata, then extract them into a private directory. If a module is packaged as `.ko.zst`, decompress it and give the builder the SHA-256 of the original uncompressed `.ko` bytes with its signature intact. Retain the package version, architecture and digest, the compressed member digest when applicable, and the builder receipt. The builder verifies module names, target release, and dependency order. [Ubuntu archive verification](https://documentation.ubuntu.com/security/common-mistakes/deb-download-archive/) · [Ubuntu archive snapshots](https://snapshot.ubuntu.com/) · [Kernel module signing](https://docs.kernel.org/admin-guide/module-signing.html#signed-modules-and-stripping) · [Linux scheduler configuration](https://github.com/torvalds/linux/blob/v7.0/net/sched/Kconfig#L5-L7)

The receipt binds the initramfs bytes, module provenance and declared kernel release. Pin the actual boot kernel separately. Guest init checks the release before loading the supplied modules inside the VM and starting the calibration program as PID 1. Set an external guest deadline of 60 seconds and bound the retained output-only console to 256 KiB.

The five controls are an initial `pfifo` baseline, 150 ms delay with no configured loss, 100% configured loss, the Slow profile with 150 ms delay and 5% loss at seed 1, and the restored `pfifo` baseline. Each stage retains the original `tc -s -d -j qdisc show dev DEVICE invisible` JSON before and after its fixed probes. The verifier checks the effective queue options and checks packet and drop counter deltas against exact frames observed at the second TAP or receive windows that expired. Each delivered frame in either 150 ms control requires at least 145 ms from send completion to receipt. Queue length and backlog provide a separate drain check. The listing can include invisible qdiscs, while kernel-built-in qdiscs are omitted. [iproute2 qdisc listing](https://github.com/iproute2/iproute2/blob/v6.19.0/tc/tc_qdisc.c#L250-L379) · [Linux qdisc dump](https://github.com/torvalds/linux/blob/v7.0/net/sched/sch_api.c#L894-L933) · [iproute2 statistics](https://github.com/iproute2/iproute2/blob/v6.19.0/tc/tc_util.c#L710-L777) · [Linux netem](https://github.com/torvalds/linux/blob/v7.0/net/sched/sch_netem.c)

Verify a stopped guest's retained console against its previously recorded SHA-256 digest. The verifier requires the loopback check, evidence, pass, and poweroff request in order. For native qualification, retain the provider's independent observation that the guest shut down before the external deadline.

```sh
chameleon evidence verify-netem-calibration "$CONSOLE" --sha256 "$DIGEST"
```

The offline report gives stage counts and timing bounds from send completion to receipt on the guest's monotonic clock. Those intervals include guest scheduling and processing. Each stage lists the one-based positions of expired receive windows in `timeout_ordinals`. Numbering starts at 1 for each stage. An empty list indicates that all expected frames arrived within their windows. Compare the positions as well as the totals across repeated boots. The queue counters apply to a whole stage and cannot identify which DNS or HTTP packets another experiment lost.

The finite seeded Slow sample describes the recorded run. A population loss rate and end-to-end effects on the paired link require separate measurements. [Calibration verifier](../chameleon/netem_calibration.py) · [Release gates](ROADMAP.md#release-gates)

### Loopback HTTP qualification

An isolated loopback fixture can check HTTP behavior without a VM. Substitute loopback addresses for the two enrolled guest addresses and use an owned ephemeral listener. Both sources should receive the exact configured body and status for Ghost Internet or Broken Internet. Verify that only the analysis source produces an access row, including when the simulator source supplies an analysis address in `X-Forwarded-For`. Decode the raw row to check matching request and response locators. Qualify simulator boot, CoreDNS replies, and peer delivery separately on the intended deployment. [HTTP evidence](COLLECTION.md)
