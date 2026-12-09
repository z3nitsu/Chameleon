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
- Connected worlds accept integer `latency_ms` from 0 to 2000 and integer `packet_loss_percent` from 0 to 100. Both default to zero. `loss_seed` is an integer from 1 to 4294967295, applies only with nonzero loss, and defaults to 1 in that case. The seed describes a request for a specific netem implementation. Wire timings and packet delivery still require measurement.
- `experiment.restore_snapshot` must be `true`. Execution `timeout_seconds` defaults to 60 and supports integers from 1 to 300. DNS and HTTP call deadlines belong to the reviewed fixture and form part of that fixture's reproducibility contract.

## Simulator export

The compiler produces a JSON-ready export containing the expected services, deterministic provider files, and a structured simulator-egress netem plan when shaping is configured. The fixed address is `192.0.2.2` on the dedicated link. CoreDNS handles `fixture.test` on TCP and UDP port 53. NGINX serves the fixed response on TCP port 8080. The Broken Internet fixture can send HTTP to the simulator address directly after observing NXDOMAIN.

The simulator provider configuration has no DNS forwarding or HTTP proxy. The deployed VM and link must separately enforce host, LAN, guest, and internet separation. Use a reviewed CoreDNS build with the `bind`, `file`, and `template` plugins. Load its configuration from a fresh deployment directory where the relative zone file resolves, with a scoped ability to bind port 53 in the simulator. NGINX needs the standard HTTP modules for the emitted directives. Give it a separate trusted prefix, collect the fixture server's JSON Lines access log over private supervised standard output, and keep bootstrap and service errors on standard error. The netem description specifies egress, queue size, delay, loss, and seed. The eventual live adapter must identify the authorized interface and verify observed behaviour before making the world available. [CoreDNS bind](https://coredns.io/plugins/bind/) · [CoreDNS file](https://coredns.io/plugins/file/) · [CoreDNS template](https://coredns.io/plugins/template/) · [NGINX switches](https://nginx.org/en/docs/switches.html) · [HTTP evidence ingestion](COLLECTION.md) · [iproute2 netem](https://github.com/iproute2/iproute2/blob/main/man/man8/tc-netem.8)

Static exports have portable tests. On Ubuntu 26.04.1 LTS, the packaged NGINX 1.28.3 accepted the syntax of the Ghost Internet and Broken Internet exports from commit `3ed1721`. The native configuration test stopped at socket binding because the reserved simulator address was unassigned on the host. A check of both files with only their listen endpoints changed to a private Unix socket passed `nginx -t`. Measuring service responses and shaping, and validating the connected containment boundary, still require the dedicated simulator lab. See the [planned acceptance probes](experiments/README.md).
