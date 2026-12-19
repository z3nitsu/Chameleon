# Application intake and disposable guests

The v0.2 development CLI identifies and retains an authorized, harmless Linux application as data. Inspection, import, verification and planning never invoke the program, its interpreter or a dependency resolver. A separate command runs an approved static executable only inside a fresh diskless guest. The existing fixture controllers and workspace have no application launch endpoint.

## Inspect a file

Use a regular file on trusted local storage. Keep its directory and ancestors under trusted control throughout inspection. Avoid network mounts, shared folders and cloud placeholders. On Linux use a root-owned or operator-owned file and parent directory with no group or other write access. Choose simple path components containing letters, digits, dots, underscores and hyphens. Symlinks and hard links are refused. On Windows the inspection command rejects UNC paths, mapped network drives, reparse points and alternate data streams.

```sh
python -m chameleon application inspect ./example
```

The input must be at most 16 MiB. Chameleon recognizes little-endian x86-64 ELF executables and position-independent images with at most 128 program headers and a file-backed executable entry point. It checks load segment bounds and reports whether an interpreter segment exists. It makes no determination about dependency availability, behavior, loader compatibility or safety.

The JSON result includes the original file's SHA-256, byte size, ELF type, architecture and `execution_allowed: false`. Compare the digest with an independently trusted build record before import. The inspection result alone cannot establish provenance.

## Retain and verify on Linux

Choose an exclusive directory outside the repository, evidence roots, lab state and boot inputs. The following commands assume that `PIN` holds the trusted lowercase 64-character digest.

```sh
mkdir -m 700 "$HOME/chameleon-applications"
python -m chameleon application import ./example --store "$HOME/chameleon-applications" --sha256 "$PIN"
python -m chameleon application verify --store "$HOME/chameleon-applications" --sha256 "$PIN"
```

Import checks the bytes in memory and atomically installs a new mode 0600 file named `<digest>.cham`. It refuses existing entries. The format consists of the ASCII string `CHAMELEON-APPLICATION`, one zero byte, version byte 1 and the exact input bytes. Verification checks the private directory and file, framing, original digest and ELF structure without consulting the source file. The operator must protect the stored bytes and trusted pin separately. The format provides no encryption.

A failed publication can leave a private staging file or an installed entry if the final readback failed. Preserve unexpected entries for investigation. Verify any installed entry before relying on it. Use an operator-managed storage quota to limit total space across imports.

## Prepare a guest profile

Use a dedicated, unprivileged Linux x86-64 KVM account with CPython 3.12 or later, modern pidfd and pidfs support, sealed memory files, libseccomp, IPv4 and IPv6 loopback, and a protected local filesystem supporting directory locks and atomic no-replace rename. Check access with `python -m chameleon network check-kvm`. The fixed provider uses `/usr/bin/qemu-system-x86_64`. The machine table recognizes QEMU 10.2.1 and 11.0.0. Qualify the deployed binary and host independently.

Use a trusted x86-64 Linux bzImage supporting direct boot, uncompressed initramfs, serial console, procfs, sysfs, tmpfs, inotify, IPv6, routing netlink and ACPI poweroff. Prepare a separate protected firmware directory containing only `bios-256k.bin`, `kvmvapic.bin` and `linuxboot_dma.bin`. Each must be a single-link regular file with mode 0444 owned by the enrolled directory owner. Review their package provenance and SHA-256 values.

From the repository root, build the [guest supervisor](../fixtures/application_init.c) and [harmless example](../fixtures/application_example.c) into a new private directory. A static C toolchain is required. The example checks the guest credentials and writes `guest-only-ok` followed by a newline.

```sh
umask 077
private="$HOME/chameleon-guest"
mkdir -m 700 "$private" "$private/runs" "$private/objects"
cc -std=c11 -O2 -Wall -Wextra -Werror -static -no-pie -o "$private/init" fixtures/application_init.c
cc -std=c11 -O2 -Wall -Wextra -Werror -static -no-pie -o "$private/example" fixtures/application_example.c
chmod 600 "$private/init" "$private/example"
sha256sum "$private/init" "$private/example"
```

Review the supervisor and application separately. Both must be static x86-64 `ET_EXEC` inputs without interpreter or dynamic segments. The supervisor limit is 4 MiB. The application limit is 16 MiB and the kernel limit is 64 MiB. The supervisor runs as guest PID 1 and must be trusted. Do not substitute the program being studied for the supervisor.

Create `$private/guest.json` with mode 0600. Replace the placeholders with absolute protected paths, lowercase digests, the exact QEMU version and the numeric firmware owner UID. The profile and run directory must be owned by the operator. Keep the run directory separate from the store and leave its contents under exclusive control.

```json
{
  "schema_version": 1,
  "runs": "/path/to/private/runs",
  "application_sha256": "<reviewed example digest>",
  "init": "/path/to/private/init",
  "init_sha256": "<reviewed supervisor digest>",
  "kernel": "/path/to/protected/vmlinuz",
  "kernel_sha256": "<reviewed kernel digest>",
  "qemu_version": [10, 2, 1],
  "qemu_sha256": "<reviewed QEMU digest>",
  "firmware": {
    "directory": "/path/to/protected/roms",
    "owner_uid": 0,
    "files": {
      "bios-256k.bin": "<BIOS digest>",
      "kvmvapic.bin": "<APIC ROM digest>",
      "linuxboot_dma.bin": "<Linux boot ROM digest>"
    }
  }
}
```

## Run one reviewed application

Set `PIN` to the trusted example digest. Import once, then inspect the plan.

```sh
python -m chameleon application import "$private/example" --store "$private/objects" --sha256 "$PIN"
python -m chameleon application plan --store "$private/objects" --sha256 "$PIN" --profile "$private/guest.json"
```

The plan binds the exact profile bytes, kernel, supervisor, application, generated boot image and selected provider settings. Planning does not qualify KVM or check the installed firmware and emulator. Review the plan, retain its `plan_sha256` as `PLAN`, and explicitly authorize one launch only on a qualified lab.

```sh
python -m chameleon application run --store "$private/objects" --sha256 "$PIN" \
  --profile "$private/guest.json" --plan-sha256 "$PLAN" --authorize-guest
```

The command constructs a fresh in-memory boot image and starts one paused KVM guest with one vCPU and 256 MiB memory. There is no persistent domain, disk, NIC, shared folder or host command fallback. The [host admission checks](THREAT_MODEL.md#assets-and-trust-boundaries) precede resume. The supervisor checks guest mounts, interfaces and routes. It runs `/application` with UID and GID 65534, cleared supplementary groups, no new privileges, no command arguments, `LANG=C` and null stdin. It limits execution to three seconds and retains at most 4096 combined stdout and stderr bytes. Overflow ends the run with a guest error. The host enforces a 16 KiB console cap and a separate 45-second provider budget. Use a host quota for aggregate storage.

Exit status zero requires a successful guest exit, complete console protocol and confirmed QEMU retirement. A timeout, nonzero exit, signal, cancellation or uncertain result returns a nonzero CLI status. A lost resume acknowledgement never triggers automatic redispatch. A new invocation is a new run.

## Isolated application worlds

Build the current supervisor with its adjacent [service implementation](../fixtures/application_services.h). To exercise DNS and HTTP, substitute the [world example](../fixtures/application_world_example.c) for `application_example.c` in the build steps. Review the resulting hashes, update the private profile and import the new example. The example checks its guest privileges, requests an A record for `fixture.test` and then requests `/` directly from loopback even if DNS failed. It creates, truncates and unlinks an empty file named for the outcome.

| Explicit world | Guest DNS on UDP 53 | Guest HTTP on TCP 80 | Expected file |
| --- | --- | --- | --- |
| `blackout` | Disabled | Disabled | `/tmp/offline.tmp` |
| `ghost-internet` | 127.0.0.1 | 200 | `/tmp/online.tmp` |
| `broken-internet` | NXDOMAIN | 503 | `/tmp/unavailable.tmp` |

Use the same profile and binary for every world. Select the world in **both** commands and independently review each returned plan digest before assigning `PLAN`. Omitting `--world` selects the earlier Blackout protocol for compatibility. Explicit selection requires the version three supervisor protocol.

```sh
WORLD=ghost-internet
python -m chameleon application plan --store "$private/objects" --sha256 "$PIN" \
  --profile "$private/guest.json" --world "$WORLD"
# After reviewing this world's plan and setting PLAN
python -m chameleon application run --store "$private/objects" --sha256 "$PIN" \
  --profile "$private/guest.json" --world "$WORLD" --plan-sha256 "$PLAN" --authorize-guest
```

Each explicit world boots the same image with a loopback-only resolver file. Blackout leaves loopback down. The other worlds start a separate unprivileged service inside the guest. It has no upstream resolver, proxy or route to another machine. This provider supports plain single-question IPv4 A lookups without extensions and HTTP/1.0 or HTTP/1.1 GET with one Host header, no body, and a simple path. Hostnames use ASCII letters, digits, dots and hyphens up to 63 characters. Paths use letters, digits, dots, underscores, slashes and hyphens up to 64 characters. HTTP requests have a 2048-byte limit and a 250 ms header deadline. Responses have empty bodies. HTTPS, arbitrary IP interception, shaped worlds and shared services across guests are outside this provider.

## Guest observations

The `application-console-v2` plan requires a rebuilt supervisor and a new plan review. The supervisor records the child PID, guest monotonic launch and completion observations, exit or signal, combined CPU time and peak resident bytes from `wait4`. Times bracket the fork and final collection. They are not syscall timestamps. The supervisor sends the detailed records after reaping the child. An interrupted boot can leave only a console prefix.

The only writable scratch area is a 256 KiB, 32-inode guest tmpfs at `/tmp` with execution, devices and set-ID disabled. File growth is limited to zero bytes. The example creates, truncates and removes an empty file. The supervisor observes up to 16 top-level create, modify and delete notifications. Moves count as departure and arrival. Inotify can coalesce events. Times record notification collection. Unrepresentable names, directory activity, overflow, watch errors and forced termination mark file coverage partial. No scratch data survives shutdown.

## Verify a retained run

Retain the CLI's `receipt_sha256` independently as `RECEIPT` and the returned `run_id` as `RUN`. The private run directory contains the plan, lifecycle records, raw console and receipt. The receipt preserves output as hexadecimal data. Avoid rendering decoded bytes directly in a terminal.

```sh
python -m chameleon application verify-run "$private/runs/$RUN" --receipt-sha256 "$RECEIPT"
```

Verification reads only the retained records. `ok` reports integrity and `run_ok` reports the original execution result. For example, an intact timeout record has `ok: true`, `run_ok: false` and outcome `guest-timeout`. Keep failed and partial records. Legacy result-only receipts remain verifiable.

## Recover after interruption

The next authorized run reconciles `active` under the exclusive run-root lock before creating a new guest. Its `recovered` field identifies any prior run and receipt. To recover without launching anything, run

```sh
python -m chameleon application recover "$private/runs"
```

Recovery checks the journal, console inode and inherited lock. When a recorded owner lacks a retirement acknowledgement, recovery requires proof that its PID is absent in the original boot and namespace context. It never signals a process. A valid pending receipt keeps its result. Otherwise a recoverable attempt receives an `interrupted` receipt with its original console bytes and no inferred application result. Repeating recovery returns `recovered: null` when idle.

If the lock is busy, retry after the current owner exits. An occupied PID, changed boot context without retirement proof, ambiguous journal, legacy active run or unconfirmed final receipt can block recovery. Preserve the complete directory and keep it quarantined until an authorized operator independently confirms retirement. Never signal a process using a saved PID alone. A leftover `.starting-*` directory predates launch and is ignored.

## Compare application traces

Create a separate private directory once. Export each run using its own independently retained receipt digest. Export reads only the journal. It never boots a guest or reopens the application.

```sh
mkdir -m 700 "$private/evidence"
python -m chameleon application export-trace "$private/runs/$RUN" "$private/evidence" \
  --receipt-sha256 "$RECEIPT"
```

Keep the returned `manifest_sha256` separately. The experiment ID equals the run ID. Each bundle includes the plan, start and lifecycle records, receipt and console. These contain sensitive host identifiers, filenames and application output. Keep them on private storage outside the repository. Export refuses to replace an existing bundle. After a storage failure preserve any incomplete directory and retry in a separate evidence root.

Export requires a retired run with a version two receipt, a version two or three console trace, a consistent controller timeline and an observed exit or signal. A nonzero exit or signal yields a failed experiment whose observations are still available. Timeout, supervisor error, cancellation, interruption and legacy result-only records remain available through `verify-run`. They cannot establish a comparable trace.

After exporting two baselines and a candidate with the same profile, application, supervisor, boot image and host boot, set `BASE1`, `BASE2` and `CANDIDATE` to the corresponding run IDs. Use a new path for the report.

```sh
python -m chameleon compare "$private/evidence" --baseline "$BASE1" "$BASE2" \
  --candidate "$CANDIDATE" > "$private/comparison.json"
python -m chameleon verify-report "$private/comparison.json" "$private/evidence"
```

The report matches the supervised process across guest PID changes. It shows per-run CPU nanoseconds and peak resident bytes, plus file activity by exact path. The example should yield process start and exit, three file events and one resource sample. File coverage is optional and reported separately. Missing observations remain indeterminate because the guest monotonic clocks lack a common controller window. [Comparison rules](COMPARISON.md)

### Compare behavior across worlds

Use two independent `--world ghost-internet` runs as baselines, then select one `--world broken-internet` run as the candidate. Export each receipt and use the same comparison commands above. Repeat the comparison with an explicit `--world blackout` candidate. Runs within each cohort must use one world. Version two Blackout bundles remain comparable with each other.

The `application_responses` section groups observed responses by DNS question or HTTP request. For the example, Ghost returns DNS code 0 and HTTP 200. Broken returns DNS code 3 and HTTP 503. The request for `/` uses the literal loopback address, so it can succeed as an exchange even when the DNS lookup fails. Blackout has no listener. An empty side sets `observed_codes_differ` to `null`. Each observed code links to a console record per run. Check the file findings separately to see how the application reacted.

The supervisor records up to eight exchanges. The query and response share a raw line and a guest timestamp taken after the reply was sent. The record describes one supported service exchange. It cannot establish packet-level behavior or client receipt. Unsupported, unfinished or excess requests mark service coverage partial. The helper can continue serving after recording stops. The process result and file coverage remain separate.

Open the verified comparison in the workspace or [export a private HTML report](COMPARISON.md#export-a-verified-html-comparison) to inspect **Guest service responses** alongside the findings and raw references.
