# Chameleon 0.5.0rc1

This release candidate adds [per-machine bandwidth limits](WORLDS.md#per-machine-bandwidth-limits), a [simulated HTTP proxy](WORLDS.md#simulated-http-proxy) and [temporary HTTP outages](WORLDS.md#scheduled-http-outages). Use the [network qualification checks](ROADMAP.md#v05-network-simulation) to determine which results apply to a deployment.

## Choose the experiment

| Question | Path | What to check |
| --- | --- | --- |
| Can machines use different routes to the same frontend? | [Linux enterprise demo](WORLDS.md#local-enterprise-network-demonstration) | Examine direct and proxy request bytes, status, port and independently received frames. Check permitted and denied traffic to the application server. |
| Does a simulated service change at the requested time? | [Ethernet outage template](../examples/networks/http-outage.v4.json) | Count complete HTTP requests per ingress. The second sender request receives 503. TCP retries reuse the selected reply. The receiver remains healthy. |
| How does a guest program react to a temporary failure? | [Shared application campaign](APPLICATIONS.md#schedule-a-temporary-http-outage) | Compare the output, file markers, exit status and ordered service attempts of each machine with its own repeated control. |
| Do isolated guests exchange only their allowed traffic? | [Native UDP study](WORLDS.md#run-the-managed-udp-isolation-study) | Verify the admitted ports, overlapping networks, denied controls, endpoint observations and retirement of the whole roster. |

The Linux demonstrations use private Unix sockets. The topology editor and capability checks operate offline. Neither proves VM containment. The native UDP study exercises its fixed protocol. Shared application guests have no network interfaces and use a separate service protocol. Their temporary HTTP outage requires the response layer. Their packet shaping profile cannot run an outage, and application groups do not accept an Ethernet topology as input.

## Upgrade and reproduce

1. [Install a verified wheel](INSTALL.md#install-and-verify) in a fresh environment. Preserve previous packages, enrollment files, evidence and digests. For a [source archive](INSTALL.md#prepare-a-source-archive), set `CHAMELEON_VERSION=0.5.0rc1`. Build the core and workspace variants in separate directories.
2. Load an example in the [topology editor](RESEARCH.md#topology-editor). Confirm the flow policy for the enrolled machine and for an unapproved destination. Export the validated settings. Compare the digest with `chameleon network validate` and check the [adapter capabilities](WORLDS.md#check-a-network-adapter) before planning a run.
3. Keep the original packet and a trusted digest separately. Use `network verify-enterprise-demo` or `network verify-broker-isolation` with `--packet-sha256` to check the saved bytes. A matching digest alone cannot prove completeness. Recheck the original observations and collection limits.

Existing version 1 topologies and direct-only enterprise packets keep their format. Topology version 2 adds `rate_bps`, version 3 adds `http_proxy`, and version 4 adds `http_outage`. The editor exports the lowest version that represents the selected settings. A proxy workstation needs enterprise packet version 2. Outage studies require multiple requests and a separate workflow. Revalidate the plan and keep its new digest after any change.
