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

## Simulator startup observations

The simulator self-check uses its fixed numeric IPv4 address for both ends of each probe. Before connecting, it verifies that the matching Linux route resolves as local on the enrolled loopback interface. One shared deadline bounds the whole exchange. The check verifies the authoritative `fixture.test` A answer or NXDOMAIN over UDP and TCP, and the configured HTTP status and exact fixture body when HTTP is enabled. The startup record carries the original replies and the digests of the effective world and generated configuration files. [DNS wire protocol](https://www.rfc-editor.org/rfc/rfc1035.html) · [HTTP framing](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.3) · [Linux resolved route lookup](https://raw.githubusercontent.com/torvalds/linux/v7.0/net/ipv4/route.c#L3089)

The host startup poll reads the enrolled output-only console twice at the same prefix length. Successive polls preserve the earlier bytes and observed file extent. The parser verifies a single complete readiness marker and retains its exact byte range. The controller still needs to establish the current simulator guest generation and enrolled boot image around that poll. Peer delivery, shaping and the dedicated link's containment each need separate observations. Local startup HTTP checks stay outside the version 1 experiment access log through the generated peer-address policy. [Connected-world link design](adr/0005-dedicated-simulator-link.md) · [Access-log evidence](COLLECTION.md)

### Guest service supervision

The Linux supervisor stages the compiled service files in an empty, private workspace. It launches enabled providers from verified executable descriptors at the enrolled paths `/usr/bin/coredns` and `/usr/sbin/nginx`. Each provider runs in the foreground with separate bounded standard output and error files. NGINX uses one process so the supervisor can match its listener to the child directly. The supervisor runs with the enrolled unprivileged UID and GID, an empty supplementary group list, zero active or inheritable capabilities, and Linux `no_new_privs`.

Startup checks all four IPv4 and IPv6 TCP and UDP tables for the two fixed ports. The supervisor checks that enabled bindings map to the expected child socket descriptors before and after it runs the local protocol probes. Missing bindings or connection refusal can retry within the startup deadline. Unexpected bindings, failed ownership checks, and invalid replies reject startup. The supervisor stops and reaps the children on exit, including after partial startup.

The reviewed simulator image must protect the providers, interpreter, dynamic libraries and supervisor code. The guest needs a readable procfs view with all four socket tables so the supervisor can exclude IPv6 listeners on the fixed ports. Grant permission for unprivileged port 53 within the guest's isolated network namespace, for example with `net.ipv4.ip_unprivileged_port_start=53`. The connected controller and guest bootstrap still need to provide this enrolled environment and qualify actual provider startup, peer traffic and cleanup. [Linux IP sysctl](https://docs.kernel.org/networking/ip-sysctl.html) · [NGINX process control](https://nginx.org/en/docs/control.html)

### Simulator boot enrollment

The version 1 boot record stores the canonical connected world, a digest of the compiled provider files, and executable digests for exactly the enabled providers. It travels in the immutable boot inputs. The guest decodes the exact canonical bytes and recomputes the configuration digest. It stages that world under `/run/chameleon/simulator` using UID and GID 10000.

The guest runtime requires a separately opened write-only, nonblocking terminal for readiness. It checks the staged configuration and rechecks the providers before each write attempt. A three-second output deadline bounds frame publication, and the runtime continues checking liveness within the guest-local deadline. Provision the terminal in the trusted bootstrap with byte-preserving output and a single writer. The host still needs to confirm the complete frame in the enrolled log and enforce an independent VM shutdown deadline. [Linux serial console](https://docs.kernel.org/admin-guide/serial-console.html)

The fixed Linux entry point is `python3.14 -I -S -B -m chameleon.simulator_entry`, started by the reviewed PID 1 after dropping privileges. It reads the bounded root-owned `/etc/chameleon/simulator-boot.v1.json` at mode 0444. The guest init supplies the enrolled network namespace on descriptor 3 and the dedicated terminal on descriptor 4. The entry point matches the namespace to its current kernel namespace, closes both descriptors on further execs, and uses a guest-monotonic deadline and cooperative shutdown. The simulator image must stage the package at a trusted import path and own the guest mount, network and shutdown setup. [Python isolated mode](https://docs.python.org/3.14/using/cmdline.html#cmdoption-I)

### Offline simulator probe image

`python -m tools.build_simulator_image` builds an initramfs for the zero-NIC provider qualification profile. It takes the canonical record produced by `enroll_simulator_boot`, a reviewed static x86-64 BusyBox, and a private staged Linux Python 3.14 runtime. Its version 1 runtime manifest is a JSON object with `version` and `files`. Each file maps from its exact relative archive path to a lowercase SHA-256 digest. The supplied manifest and BusyBox each require an independent digest. Enroll the exact provider binaries in the boot record and include only its enabled providers in the runtime.

Stage the interpreter at `usr/bin/python3.14`, its standard library at `usr/lib/python3.14`, and the enrolled loader at `lib64/ld-linux-x86-64.so.2`. Include the native Python extensions and complete shared-library dependencies for the exact runtime and providers. Resolve and review dependencies from the source packages before staging. The builder checks paths, hashes, file types, ELF architecture and entry points, and the permitted loader. It writes one new deterministic gzip-compressed `newc` archive smaller than 64 MiB and reports its digest. [Build tool](../tools/build_simulator_image.py) · [Linux initramfs format](https://docs.kernel.org/driver-api/early-userspace/buffer-format.html)

The probe image requires the reviewed kernel marker `chameleon.simulator=probe-v1` and an enrolled output-only UART. The guest checks for loopback as its sole interface, binds the fixed test address there, and starts the provider worker as UID and GID 10000 with an empty supplementary group list and `no_new_privs`. It uses a 20 MiB scratch mount and a finite lifetime. Host-side zero-NIC admission and a VM shutdown deadline remain mandatory. Booting the assembled image, live provider readiness, packet shaping, and delivery over the paired link require separate qualification. [Linux serial console](https://docs.kernel.org/admin-guide/serial-console.html) · [Linux no-new-privileges flag](https://docs.kernel.org/userspace-api/no_new_privs.html)

### Paired simulator guest

Pass the canonical record from `enroll_simulator_peer` with `--peer-enrollment` to build a paired image. The sidecar binds the simulator MAC, the paired link assignment digest, and the exact simulator boot record. The paired runtime also requires manifest-pinned iproute2 files at `usr/sbin/ip` and `usr/sbin/tc`. The paired domain definition checks the raw provider XML and the enrolled TAP attachment against the original blank baseline. [Paired simulator definition](../chameleon/simulator_paired_definition.py)

The paired boot uses the fixed `chameleon.simulator=paired-v1` marker. Guest init verifies the enrolled virtio `eth0` and loopback, assigns `192.0.2.2/30` without a gateway, disables IPv6, forwarding, and proxy ARP, and checks the resulting addresses and routes. Guest netem requires one transmit queue and verifies a clean `pfifo_fast` baseline before applying the compiled egress settings. A shaped world checks the queue limit, delay, loss and requested seed against the kernel readback before starting the worker. [Linux default qdisc](https://docs.kernel.org/admin-guide/sysctl/net.html#default-qdisc) · [Linux netem readback](https://raw.githubusercontent.com/torvalds/linux/v7.0/net/sched/sch_netem.c#L1211)

For a reviewed kernel with modular netem, supply its decompressed `sch_netem.ko` with `--netem-module` and give the SHA-256 of those exact bytes with `--netem-module-sha256`. The builder accepts the single named module for shaped paired worlds. Guest init checks the kernel release, then hands the verified bytes to the kernel from a sealed descriptor. The Linux kernel applies its configured module signature and compatibility policy. A kernel with netem built in needs no staged module.

The guest emits the raw qdisc listing before its service readiness frame. The host parser binds both observations to the enrolled world and peer, verifies the listing against the compiled plan, and retains their original byte ranges. The paired lab still requires independent host containment, peer delivery, and measured packet effects. [Paired console parser](../chameleon/simulator_paired_console.py)

### Host probe observations

The offline definition builder adds the fixed simulator command line and a run-specific serial file to the reviewed blank domain. Host preparation checks the reviewed image receipt against the requested boot enrollment and the measured initrd digest and size before reserving the private console. The caller holds the lab lease and records the exact provider XML digest after definition. [Probe definition](../chameleon/simulator_probe_definition.py)

The read-only paused check requires the owned snapshot and matches the inactive and active XML to the blank zero-NIC profile. It checks QEMU launch arguments and confinement fields, the enrolled boot files, virtlogd, and the fresh empty console. After the caller acknowledges resume, the startup poll checks the same running QEMU generation, VM definition, and logger on both sides of each console read. A previous prefix must belong to that same paused observation. [Probe observations](../chameleon/simulator_probe_admission.py) · [Libvirt resume implementation](https://raw.githubusercontent.com/libvirt/libvirt/v12.0.0/src/qemu/qemu_driver.c#L1588)

The caller owns lifecycle mutations and shutdown. Native qualification must establish the live connection between the QEMU serial backend, its virtlogd handler, and the enrolled console file. [Libvirt character-device backend](https://raw.githubusercontent.com/libvirt/libvirt/v12.0.0/src/qemu/qemu_process.c#L6904) · [Virtlogd write path](https://raw.githubusercontent.com/libvirt/libvirt/v12.0.0/src/logging/log_handler.c#L104)

### Managed zero-NIC qualification

Under a uniquely registered domain lease, `SimulatorProbeLibvirtControl.qualify` restores the reviewed blank snapshot, starts the simulator paused, checks the paused state again before resume, and waits for the first verified startup frame. Provider mutations require durable intent. Snapshot restores are acknowledged after a verified postcondition. A pending call quarantines the lab for independent reconciliation.

The journal binds the run to the current host boot and pins its QEMU generation. The first accepted startup prefix is persisted with its digest and frame byte range before stop. On shutdown the retained console must still contain those exact prefix bytes. The independent cleanup budget covers stop, console capture, and blank snapshot restoration, including cancellation during startup. The qualification result describes local simulator readiness and verified cleanup. Paired guest execution and native qualification remain separate release gates. [Managed simulator probe](../chameleon/simulator_probe_control.py) · [Mutation journal](../chameleon/smoke_journal.py)

