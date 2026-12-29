# Application intake and disposable guests

The CLI identifies and retains an authorized, harmless Linux application as data. Inspection, import, verification and planning never invoke the program, its interpreter or a dependency resolver. A separate command runs an approved executable only inside a fresh diskless guest. The existing fixture controllers and workspace have no application launch endpoint.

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

## Check the application host

Run the diagnostic as the dedicated, unprivileged operator in the intended Linux environment. It checks native x86-64 support, operator and guard restrictions, KVM access, sealed memory files, IPv4 and IPv6 loopback and [available capacity](#estimate-shared-guest-capacity). The default is one guest. Use `--guests` for a group of 1 to 16.

```sh
python -m chameleon application check-host
python -m chameleon application check-host --guests 2
```

By default, `qemu` is `not-exercised`. To include the provider, set `QEMU_SHA256` to the independently reviewed lowercase SHA-256 of `/usr/bin/qemu-system-x86_64` and supply its exact version. After the host checks pass and the digest matches, the diagnostic runs QEMU only to query its version, KVM accelerator listing and versioned q35 machine listing.

```sh
python -m chameleon application check-host --qemu-version 11.0.0 --qemu-sha256 "$QEMU_SHA256"
```

Exit zero means all requested checks passed. The JSON always reports `guest_started: false` and `execution_allowed: false`. The check neither reserves resources nor authorizes a launch. Resolve each `fail` using its hint, then retry any `blocked` checks.

- For operator or guard failures, use an unprivileged CPython process without elevated capabilities and check access to procfs and the intended network namespace. The hard CPU and file size limits must permit at least 30 seconds and 16,384 bytes respectively. A separate interpreter checks the required libseccomp symbols and syscall names with an empty environment. Only the launch guard installs the filter and verifies enforcement.
- For KVM failures, check hardware virtualization, nested virtualization if applicable and the operator's access to `/dev/kvm`. The same KVM interface applies to Intel and AMD x86-64. [Recorded live deployments](ENVIRONMENT.md#live-linux-deployments) used AMD. Intel still needs live testing.
- For loopback failures, check that both `127.0.0.1` and `::1` are available in the controller namespace. For capacity failures, review CPU, memory and task limits or request fewer guests.

## Prepare a guest profile

Use a dedicated, unprivileged Linux x86-64 KVM account with CPython 3.12 or later, modern pidfd and pidfs support, sealed memory files, libseccomp, IPv4 and IPv6 loopback, and a protected local filesystem supporting directory locks and atomic no-replace rename. Check access with `python -m chameleon network check-kvm`. The fixed provider uses `/usr/bin/qemu-system-x86_64`. The machine table recognizes QEMU 10.2.1 and 11.0.0. Qualify the deployed binary and host independently.

| Exact profile `qemu_version` | Required machine |
| --- | --- |
| `[10, 2, 1]` | `pc-q35-10.2` |
| `[11, 0, 0]` | `pc-q35-11.0` |

The runner derives the versioned machine from the profile and checks the executable digest, version banner, KVM support and machine listing before dispatch. Never substitute the moving `q35` alias. When switching versions, review the new binary and firmware, update the profile, generate fresh plan pins and repeat the control runs. Comparisons require the same provider even if the application and guest image are unchanged.

For nested KVM qualification the outer VM needs working KVM access for the unprivileged controller, a protected `/dev/kvm` device and both IPv4 and IPv6 loopback addresses for the guard's negative controls. The outer VM can have zero network adapters. First check the [reviewed example](#run-one-reviewed-application), its [receipt](#verify-a-retained-run) and [trace](#compare-application-traces). Then test the [shared origin](#shared-services-for-isolated-guests) with independent healthy and unavailable profiles, separately for response and packet shaping. Verify each complete roster and compare the same machine across launches.

Use a trusted x86-64 Linux bzImage supporting direct boot, uncompressed initramfs, serial console, procfs, sysfs, tmpfs, inotify, IPv6, routing netlink and ACPI poweroff. Prepare a separate protected firmware directory containing only `bios-256k.bin`, `kvmvapic.bin` and `linuxboot_dma.bin`. Each must be a single-link regular file with mode 0444 owned by the enrolled directory owner. Review their package provenance and SHA-256 values.

If boot image or firmware verification fails, the live run and standalone campaign responses include a `provider_hint`. Shared runs show the hint on the affected machine, and shared campaigns list them by machine in `provider_hints`. Check the three ROMs even if `application check-host` passed. A private copy made with mode 0600 will fail the firmware check. Verify the source and digest before preparing a replacement copy with mode 0444.

The hint is diagnostic only. Read each receipt's outcome and cleanup state before retrying. Preserve the interrupted output and use a fresh campaign output directory. Hints are excluded from receipts and campaign checkpoints.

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

Review the supervisor and application separately. The version 1 profile requires static x86-64 `ET_EXEC` inputs without interpreter or dynamic segments. The supervisor limit is 4 MiB. The application limit is 16 MiB and the kernel limit is 64 MiB. The supervisor runs as guest PID 1 and must be trusted. Do not substitute the program being studied for the supervisor.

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

### Pinned glibc runtime

A version 2 guest profile accepts a dynamically linked x86-64 PIE or `ET_EXEC` program with a single dependency on `libc.so.6`. Keep the same static supervisor. For a harmless example build the [world fixture](../fixtures/application_world_example.c) with the following command.

```sh
cc -std=c11 -O2 -Wall -Wextra -Werror -fPIE -pie -o "$private/example-pie" fixtures/application_world_example.c
```

Obtain a matched loader and libc from a trusted, reviewed Debian or Ubuntu x86-64 runtime. Make protected regular copies in the private directory. Record the source package, version, license and independently verified hashes. Use a fresh profile with the application digest of the PIE, set `schema_version` to `2` and add this field alongside the existing provider settings.

```json
{
  "runtime": {
    "loader": "/path/to/private/ld-linux-x86-64.so.2",
    "loader_sha256": "<loader digest>",
    "libc": "/path/to/private/libc.so.6",
    "libc_sha256": "<libc digest>"
  }
}
```

Import `example-pie` in place of `example` below. Check both runtime digests in the plan. The image installs the loader (up to 2 MiB) at `/lib64/ld-linux-x86-64.so.2` and libc (up to 8 MiB) at `/lib/x86_64-linux-gnu/libc.so.6`. Both are root-owned and read-only to the application. The loader must search this multiarch directory by default. No library cache, search path or additional libraries are supplied. Alternate interpreters, search path tags, audit objects and extra declared dependencies fail planning. Never run `ldd` on an input.

This checks declarations only. Symbol versions, runtime loading and ABI compatibility still require guest testing. A loader failure can appear as a nonzero guest exit. Inspect the retained output and confirm expected activity before interpreting a difference. The release contains no third-party runtime binaries.

### Pinned math library

For a reviewed program that declares exactly `libc.so.6` and `libm.so.6`, use guest profile version 3. Start with the [version 2 runtime](#pinned-glibc-runtime), set the outer `schema_version` to 3 and add `libm` and `libm_sha256` to the same `runtime` object. Supply an absolute path to a protected copy of the matching math library and its independently reviewed SHA-256. Keep all three runtime files from one trusted distribution build.

The math library must be a shared object named `libm.so.6` with a zero entry point, an executable code segment and no interpreter. It must declare exactly two dependencies, `libc.so.6` and `ld-linux-x86-64.so.2`. The private boot image installs at most 4 MiB at `/lib/x86_64-linux-gnu/libm.so.6`, owned by root with mode 0444. Applications still need an executable entry point. Review the three runtime hashes and the boot image hash before authorization. A new digest requires a new plan. Keep version 2 for libc-only applications.

### Pinned bzip2 library

For programs declaring exactly `libbz2.so.1.0` and `libc.so.6`, start with the [version 2 runtime](#pinned-glibc-runtime). Set `schema_version` to 4 and add `libbz2` and `libbz2_sha256` to the runtime object. Use a protected regular copy of the reviewed library, even when the package installs a symbolic link. Verify the distribution, package version, license, integrity and compatibility with the selected libc before enrollment.

The library must be a shared object with the name `libbz2.so.1.0`, zero entry point, executable code, no interpreter and only a libc dependency. The image installs at most 1 MiB at `/lib/x86_64-linux-gnu/libbz2.so.1.0` with root ownership and mode 0444. This profile excludes libm.

To check a reviewed `bzip2` executable, use [explicit Blackout inputs](#pass-reviewed-arguments-and-environment-values) with `"arguments": ["-c"]` and `"environment": {}`. With null stdin, expect an exit code of zero and a compressed empty stream. Check the exact output bytes against an independent known result before drawing conclusions.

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

The command constructs a fresh in-memory boot image and starts one paused KVM guest with one vCPU and 256 MiB memory. There is no persistent domain, disk, NIC, shared folder or host command fallback. The [host admission checks](THREAT_MODEL.md#assets-and-trust-boundaries) precede resume. The supervisor checks guest mounts, interfaces and routes. It runs `/application` with UID and GID 65534, cleared supplementary groups, no new privileges, no command arguments, `LANG=C` and null stdin. The default deadline is three seconds. Standalone Blackout also supports an [extended deadline](#extend-the-blackout-deadline). The supervisor retains at most 4096 combined stdout and stderr bytes. Overflow ends the run with a guest error. The host enforces a 16 KiB console cap and a separate 45-second provider budget. Use a host quota for aggregate storage.

Exit status zero requires a successful guest exit, complete console protocol and confirmed QEMU retirement. A timeout, nonzero exit, signal, cancellation or uncertain result returns a nonzero CLI status. A lost resume acknowledgement never triggers automatic redispatch. A new invocation is a new run.

### Pass reviewed arguments and environment values

For one explicit Blackout run, add an `inputs` object to the private guest profile. Rebuild the [guest supervisor](../fixtures/application_init.c) and review its new digest. Use `--world blackout` for both `application plan` and `application run`. The example below is for a reviewed `mawk` program with the [pinned math library](#pinned-math-library). It should print `9` followed by a newline.

```json
{
  "inputs": {
    "version": 1,
    "arguments": ["BEGIN { print sqrt(81) }"],
    "environment": {"LC_ALL": "C", "TZ": "UTC0"}
  }
}
```

Each argument is one literal string passed to the guest program after `/application`. There is no shell expansion by the supervisor. Programs can interpret arguments as code. Review them as carefully as the program. Use only non-sensitive values. Both the private profile and the retained raw console expose the values.

Supply up to eight arguments of 0 to 128 printable ASCII bytes each. The environment always includes `LANG=C` and accepts any subset of `LC_ALL=C`, `TMPDIR=/tmp` and `TZ=UTC0`. Supply at least one argument or environment entry unless selecting an extended deadline. The maximum encoded length is 768 bytes. Standard input still reads from `/dev/null`. Shared services, other worlds and campaign schedules reject this profile.

Check `inputs_sha256` in the plan along with the profile, supervisor and boot image hashes. It covers the ASCII prefix `CHI1`, one byte each for argument and variable counts, the ordered arguments and then sorted `NAME=value` entries. Each string ends in a zero byte. The controller fills the plan's `{run_id}` placeholder with the run's 32 hexadecimal digits at launch. The version six supervisor acknowledges that identity and the exact input bytes before starting the child. Verification checks the acknowledgement against the selected plan. Confirm the program's effect separately in the trace. An earlier supervisor will refuse the new mode.

### Supply standard input

Use version 2 of the same `inputs` object to send text through a private pipe. For example, this input makes the reviewed `mawk` program print `42` followed by a newline.

```json
{
  "inputs": {
    "version": 2,
    "arguments": ["{ total += $1 } END { print total }"],
    "environment": {},
    "stdin": "15\n27\n"
  }
}
```

Supply 1 to 512 bytes of printable ASCII, tabs, carriage returns or newlines. The supervisor preserves line endings and supplies EOF after the last byte. The arguments and environment may both be empty. The 768-byte combined limit still applies. The `CHI2` record uses the same counts and zero-terminated entries as `CHI1`, followed by the exact stdin bytes without a terminator. The plan selects `inputs-v2` and pins the combined bytes. The private console contains a reversible copy of the input. Never supply secrets.

### Allow bounded scratch files

To permit file growth in one standalone Blackout guest, use the following input settings with `--world blackout`. Rebuild the supervisor and review the new plan. Add the optional `stdin` field only when supplying [text input](#supply-standard-input).

```json
{
  "inputs": {
    "version": 3,
    "arguments": [],
    "environment": {},
    "scratch_file_bytes": 16384
  }
}
```

Version 3 sets the application's soft and hard file size limits to 16 KiB each. This is the only accepted value. The `CHI3` record places that value in four little-endian bytes after the two counts. Check the plan for the same allowance, `inputs-v3` and the reviewed digest. Versions 1 and 2 retain a zero-byte file growth limit. Version 4 adds child observation with the same 16 KiB limit. All modes retain a private 256 KiB, 32-inode tmpfs at `/tmp` with execution, devices and set-ID disabled.

Build the [scratch example](../fixtures/application_scratch_example.c) using the [static example build](#prepare-a-guest-profile) with the new source filename. Import it with its own digest, a static guest profile and these input settings. It checks the root and scratch permissions before writing, reads back 16 KiB, expects the next byte to fail with `EFBIG`, then removes the file and prints `bounded-scratch-ok`. The expected trace includes create, modify and delete for `/tmp/scratch.bin`. File notifications alone cannot show the number or contents of bytes written. Scratch contents disappear at guest shutdown.

### Extend the Blackout deadline

For a standalone Blackout program that needs more wall time, add `"timeout_seconds": 10` inside the reviewed `inputs` object. This option works with versions 1 through 4. Omitting it preserves the three-second deadline. It leaves the four-second CPU limit, provider budget and output limits unchanged. Only 10 is accepted as an explicit value.

```json
{
  "inputs": {
    "version": 1,
    "arguments": [],
    "environment": {},
    "timeout_seconds": 10
  }
}
```

Review the new plan digest and world hash. The plan and supervisor must agree on the deadline. The extended record uses `CHT1`, `CHT2`, `CHT3` or `CHT4` followed by a single byte of value 10 before the entry counts. The 768-byte total still applies. The effective timeout is part of the exported world and must match across comparison cohorts.

The [wait example](../fixtures/application_wait_example.c) takes four seconds. Use the [static example build](#prepare-a-guest-profile) with its source file and enroll its own digest. Expect a guest timeout with default settings and `wait-ok` with the above inputs. Replanning with `"arguments": ["overrun"]` makes the example wait twelve seconds, beyond the extended deadline. Verify the timed-out receipts and cleanup separately. Timed-out runs cannot supply a complete comparison trace.

### Observe one forked child

For one reviewed native x86-64 program that forks and waits for a child, use the following `inputs` object in a standalone Blackout guest. Keep the adjacent [fork observer](../fixtures/application_fork.h) and [system call filter](../fixtures/application_fork_filter.h) alongside the supervisor source when building. The guest kernel must support ptrace lifecycle events and seccomp filters.

```json
{
  "inputs": {
    "version": 4,
    "arguments": [],
    "environment": {},
    "scratch_file_bytes": 16384,
    "fork_limit": 1
  }
}
```

The version 4 input record uses the same [scratch allowance](#allow-bounded-scratch-files), optional standard input and deadline settings as version 3. Its `CHI4` or `CHT4` header adds the single byte 1 immediately after the scratch limit. Review both limits, the input digest and collector `application-console-v7` in the plan. All earlier modes keep the single-task limit.

Use the [fork example](../fixtures/application_fork_example.c) with the [static example build](#prepare-a-guest-profile) and its own digest. Expect `fork-ok`, one fork from the application, a child exit code of 7, a parent exit code of zero and create, modify and delete notifications for `/tmp/child.tmp`. The application deliberately checks that child status. With the sole argument `none`, the example exits successfully without a fork. With `repeat` or `linger`, the extra fork or a parent exiting while the child remains active prevents a complete trace.

The supervisor observes the initial program exec, a maximum of one ordinary fork and terminal wait statuses. The forked process inherits the application image. The collector records supervisor observation times and retains links to the fork and reap records. It cannot assign file notifications to a process. Per-process resource summaries are unsupported in this mode because the parent's wait statistics can include a reaped child. Preserve a truncated console or `INCOMPLETE 7` marker as partial evidence. Neither can establish an absence of child activity.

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

## Use a workspace schedule

In **Campaigns → Design**, validate a schedule and download `campaign-schedule.json`. The file contains only the ordered conditions, repeat count and, for shared services, machine IDs and their network policies. It cannot select a program, resource root, provider, certificate, key or launch permission. Before previewing, copy the file into a private operator directory on the Linux host and compare its digest with the one shown in the editor.

```sh
install -m 600 campaign-schedule.json "$private/campaign-schedule.json"
sha256sum "$private/campaign-schedule.json"
```

For a [standalone campaign](#run-a-comparison-campaign), replace both `--worlds` and `--repeat` with `--schedule "$private/campaign-schedule.json"` in the preview and launch commands. For a [shared campaign](#run-a-shared-service-campaign), use one private enrollment as the template and replace the Bash `schedule` array in that example with this one.

```bash
schedule=(--store "$private/objects" --group "$private/group.json"
  --schedule "$private/campaign-schedule.json")
```

The template supplies the exact roster, applications, profiles, environment, certificate and shaping layer. Each scheduled group supplies every policy field for each machine, including the baseline. Machine order is normalized by ID. The controller rejects missing or extra machines, duplicate groups and mixed scheduling options. A changed enrollment or policy changes the plan digest.

Version 1 schedules use `broken` with response or packet shaping. For [independent service responses](#change-one-service-at-a-time), pair a version 2 shared schedule with a version 4 group. Scheduled HTTP outages still require explicit group files.

Review the complete preview and save its `plan_sha256` before launch. The exported schedule digest covers only the design. The plan digest binds that design to the private inputs. [Monitor the campaign](RESEARCH.md#campaigns) with the plan digest and use the returned `campaign_sha256` to verify the completed collection.

## Run a comparison campaign

A standalone campaign compares the same application in two or three [standalone worlds](#isolated-application-worlds). The first world is the baseline. Choose 2 to 8 runs per world. The controller completes the baseline first, then each candidate in order. Each launch starts a fresh zero-NIC guest. The guest image stays fixed throughout. For HTTPS, configurable delay or packet loss, [run a shared service campaign](#run-a-shared-service-campaign).

Start with the imported world example and its matching [profile](#prepare-a-guest-profile). On the qualified Linux host, run the preview as the intended unprivileged operator.

```sh
WORLDS=ghost-internet,broken-internet,blackout
python -m chameleon campaign plan --profile "$private/guest.json" \
  --store "$private/objects" --sha256 "$PIN" --worlds "$WORLDS" --repeat 2
```

Review the ordered worlds, repetition count, kernel, supervisor, application, runtime when present, firmware and provider settings. The example authorizes six launches when you supply the resulting `plan_sha256` as `PLAN` with the launch flag. The preview itself grants no permission. A changed order, count or profile needs a new review.

Create two empty directories on protected local storage, separate from each other, the application store and the profile's run directory. Budget space for every journal and evidence bundle, plus up to 2 MiB of JSON and 16 MiB of HTML per comparison. Resource checks before each guest cover host headroom and the next journal. They cannot reserve the whole campaign's disk space.

```sh
mkdir -m 700 "$private/reports" "$private/evidence"
python -m chameleon campaign run --profile "$private/guest.json" \
  --store "$private/objects" --sha256 "$PIN" --worlds "$WORLDS" --repeat 2 \
  --output "$private/reports" --evidence "$private/evidence" \
  --plan-sha256 "$PLAN" --authorize-guests
```

Keep the returned `campaign_sha256` separately as `CAMPAIGN`. Run this check against the original directories or protected copies with the same software version. It needs no application, profile, guest, KVM access or network.

```sh
python -m chameleon campaign verify --output "$private/reports" \
  --evidence "$private/evidence" --campaign-sha256 "$CAMPAIGN"
```

Verification reconstructs the schedule, binds every numbered attempt to its receipt, checks each sealed bundle and rebuilds each strict comparison and HTML view byte for byte. It rejects unexpected entries in either directory. Keep notes and additional exports elsewhere. After verification, open `comparison-broken-internet.html` and `comparison-blackout.html` offline. The example should show DNS success and HTTP 200 changing to NXDOMAIN and HTTP 503 in Broken Internet. Blackout has no service response coverage. Use the file events to inspect the application's offline branch.

Campaign `ok` indicates completed collection and comparison. Inspect each `run_ok`, outcome and coverage separately. A nonzero application exit or signal can be a valid observation. An invalid console, timeout, interrupted launch, unconfirmed cleanup or export failure stops later guests. Retain stdout, receipt pins and all three directories. The report directory contains the reviewed `plan.json` and an `attempt-NN.json` checkpoint for each recorded attempt. Only a successfully verified final `campaign.json` with a trusted pin establishes a completed campaign. Use [run recovery](#recover-after-interruption) for an interrupted journal. A new campaign needs fresh output and evidence directories. No command automatically resumes or repeats an interrupted schedule.

### Keep a separate export receipt

For either `campaign run` or `campaign run-shared`, optionally add `--records-receipt "$private/pins/exports.json"`. First create a mode 0700 directory such as `mkdir -m 700 "$private/pins"`. Use a fresh filename per launch. This directory must be separate from the store, run roots, reports and evidence. A conflicting destination blocks launch.

After the final export, the controller saves a private receipt before writing the comparisons. Its `records_sha256` binds the reviewed plan to the ordered runs or sessions, including receipt and manifest digests. The same value appears in the launch result after this point, even if report publication fails. Protect the receipt independently. A digest computed later from the damaged storage cannot establish which exports were originally collected.

The receipt records exports only. Keep the separate `campaign_sha256` for verification of the complete published index and reports. Either independently saved digest can be used to [rebuild missing reports](#rebuild-missing-campaign-reports).

## Shared services for isolated guests

Use `application plan-shared` to review a group of independently enrolled guests. Each guest gets its own run directory, volatile memory, service channel and shaping policy. A single controller supplies DNS, HTTP and HTTPS. Guests cannot address one another. Run separate groups with distinct run directories and test credentials for independent environments. Each invocation creates a fresh service instance.

### Estimate shared guest capacity

Run the following command as the lab operator in the same Linux cgroup as the intended controller. It reads local resource counters without a guest profile, store, private key or VM.

```sh
python -m chameleon application capacity
```

`ok` means the measurement succeeded. `estimated_max_guests` is the number of additional shared guests the current sample allows. It can be zero. Before subtracting the other controllers' reservations, the runner takes the smallest of the following limits.

- Half the available memory divided by 384 MiB per guest. This budgets 256 MiB of guest RAM and 128 MiB for QEMU and temporary image copies. The runner takes the minimum of host `MemAvailable` and remaining memory at each visible cgroup v2 level. At each level it subtracts `memory.current` from the tighter finite value of `memory.high` and `memory.max`, flooring the result at zero. The estimator treats the throttling threshold as a ceiling.
- Remaining tasks divided by 12, a planning allowance for controller workers and QEMU threads. Each visible ancestor's `pids.current` is charged against its own `pids.max`.
- One logical CPU per guest. The controller takes the smaller of its CPU affinity count and the tightest visible `cpu.max` quota divided by its period, rounded down. A quota of 1500 millicores admits one guest. This check measures configured capacity, without pinning vCPUs or measuring other workloads.
- The safety cap of 16 machines across the cooperating controllers.

A `null` cgroup reading means there was no visible finite limit for that resource. Shared launches require a readable unified hierarchy under `/sys/fs/cgroup` and reject legacy CPU, memory or task controllers. The estimate cannot see hidden ancestor limits or predict CPU contention, storage use or exact thread demand. Repeat measurements when changing workloads.

To include the filesystem where a guest will record its journal, pass an existing private run root owned by the operator with mode 0700.

```sh
python -m chameleon application capacity --runs "$private/alpha"
```

The `journal` section reports available and required bytes and inodes, without directory names. The estimate allows 2 MiB and 64 inodes per guest plus an 8 MiB and 128 inode margin per filesystem for staging and recovery. Planning and launch check every enrolled run root and combine demand from roots on the same device. They reject overlapping directories, symlinks, read-only filesystems and insufficient space. Keep additional space for retained runs and trace exports. A filesystem sample cannot guarantee writes against quotas or concurrent consumption.

### Coordinate independent groups

Run each group with its own enrollment, test key, certificate and run roots. Use the same unprivileged Linux account and the same local `/tmp` filesystem for controllers sharing a resource budget. The application stores can differ. Each `run-shared` process creates its own simulator and session. The only shared coordination state consists of locks on empty directories under `/tmp/.chameleon-guests-<uid>`. Keep this directory private and stable. Exclude it from temporary directory cleanup while controllers are running. Keep all application data and journals outside it.

`application capacity` reports the number of slots already held as `reserved_guests`. Planning and capacity inspection never retain slots. A launch claims the whole group before preparing images, checks capacity again before dispatch and holds its slots until all its workers finish. Under a four-CPU limit, two groups of two can use the full CPU budget. Another pair must wait until at least two slots are available. A refused launch exits without queueing or retrying.

Campaigns reserve one slot for a standalone run or the entire machine roster for a shared run before loading guest images. The same claim covers every repeat and condition. Separate shared enrollments must have the same size. The controller releases each set of images before loading the next and verifies that only network policies changed before dispatch. A rejected plan releases the claim.

Each controller charges every other reserved guest against its local estimate and every selected journal filesystem. This deliberately leaves extra headroom when groups use separate devices or cgroups, or when a running guest is already reflected in memory and task counters. Shared group runs and both campaign runners use this reservation pool. Use external resource limits for different accounts, separate temporary namespaces, individual `application run` launches and other workloads.

If a controller dies, Linux releases its locks. Empty directories can remain and carry no guest identity or run data. Released slots alone cannot prove that a guest has exited. [Recover interrupted journals](#recover-after-interruption) and check retirement before reusing the affected roots.

### Prepare a test origin

Build the current supervisor as above with the adjacent [serial relay](../fixtures/application_shared.h). The kernel also needs a second 8250 serial port. The [HTTPS example](../fixtures/application_https_example.c) needs static OpenSSL libraries and their development dependencies. Run the commands from the repository root with `private` pointing to the protected directory outside the checkout from the profile example.

```sh
umask 077
mkdir -m 700 "$private/alpha" "$private/beta"
cc -std=c11 -O2 -Wall -Wextra -Werror -static -no-pie \
  -DEXPANDED_HTTPS -o "$private/https-example" fixtures/application_https_example.c \
  $(pkg-config --libs --static openssl)
chmod 600 "$private/https-example"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -subj /CN=fixture.test -addext subjectAltName=DNS:fixture.test,DNS:api.fixture.test \
  -keyout "$private/key.pem" -out "$private/cert.pem"
chmod 600 "$private/key.pem" "$private/cert.pem"
sha256sum "$private/https-example" "$private/init" "$private/cert.pem"
```

If the linker cannot find a static archive, check `pkg-config --libs --static openssl`. For example, some builds require `libjitterentropy.a`. Use the matching development package from your trusted distribution. For a verified private copy, pass `-L"$library_directory"` before the library flags. Keep static linking enabled.

Use new filenames for each key pair. Keep the private key on the controller. Use only a disposable test certificate, never production credentials. Ensure the guest clock is within the certificate validity period. The image contains the exact pinned public certificate at `/etc/chameleon.pem`. The example verifies the TLS 1.3 peer, hostname and leaf certificate and requires an authenticated end to the reply.

Review the static example and set `PIN` to its digest. Create `alpha.json` and `beta.json` from the [guest profile](#prepare-a-guest-profile) with the updated supervisor and application digests. Set each profile's `runs` to the corresponding private directory above. Keep profiles and the group file at mode 0600. Substitute absolute paths and actual lowercase SHA-256 digests in `group.json`.

```json
{
  "version": 1,
  "environment": "office",
  "certificate": "/path/to/private/cert.pem",
  "certificate_sha256": "<certificate file digest>",
  "machines": [
    {
      "id": "alpha", "profile": "/path/to/private/alpha.json",
      "application_sha256": "<example digest>",
      "broken": false, "delay_ms": 25, "loss_percent": 0, "seed": 1
    },
    {
      "id": "beta", "profile": "/path/to/private/beta.json",
      "application_sha256": "<example digest>",
      "broken": true, "delay_ms": 0, "loss_percent": 0, "seed": 1
    }
  ]
}
```

### Plan and run the group

```sh
python -m chameleon application import "$private/https-example" --store "$private/objects" --sha256 "$PIN"
umask 077
python -m chameleon application plan-shared "$private/group.json" --store "$private/objects" \
  > "$private/reviewed-plan.json"
cat "$private/reviewed-plan.json"
```

Save the complete preview under a fresh filename for each plan. Review the environment, every guest plan, total guest memory and service policies. Keep the group `plan_sha256` separately as `GROUP_PLAN`. This digest covers the canonical nested `plan` object. Hashing the preview file would give a different value. The plan includes the digest of the exact enrollment bytes. Any change requires a fresh review.

```sh
python -m chameleon application run-shared "$private/group.json" --store "$private/objects" \
  --private-key "$private/key.pem" --plan-sha256 "$GROUP_PLAN" --authorize-guests
```

The runner checks [capacity](#estimate-shared-guest-capacity) before preparing images and again before launch. Each VM uses one vCPU. All members must pass paused admission before any can resume. Resume and retirement are independent, so a failed group may contain completed runs. Inspect each machine's `outcome`, `cleanup`, `service_complete` and `attempts` when present. Preserve the group result and individual receipt pins privately. Use [shared recovery](#recover-an-admitted-session) for a fully admitted group.

The controller submits all guest workers before allowing any of them to open a run root. If a worker cannot be started during submission, the entire launch is refused. A later failure can leave individual journals. Cancellation releases workers waiting at paused admission and each owner still attempts retirement. Check cleanup before retrying.

### Run a shared service campaign

A shared campaign runs 2 to 8 ordered group enrollments with 2 to 8 sessions each. The first group is the baseline. Each session starts a fresh simulator and runs its enrolled guests concurrently. Sessions execute sequentially. The controller reserves one roster's capacity and checks host headroom and journal space before every session.

Start with the [test origin](#prepare-a-test-origin), its imported HTTPS example and matching guest profiles. Make three private copies of `group.json` named as shown below. Set the four policy fields for each machine. Use a separate campaign for [packet shaping](#shape-packets-inside-each-guest) by configuring version 2 and the same reviewed scheduler in **all** copies.

| Enrollment | Machine | `broken` | `delay_ms` | `loss_percent` | `seed` | Expected fixture result |
| --- | --- | --- | --- | --- | --- | --- |
| `control.json` | both | false | 0 | 0 | 1 | HTTPS 200 and `secure.tmp` |
| `delayed.json` | alpha | false | 3 | 0 | 1 | Slow Internet with HTTPS 200 |
| `delayed.json` | beta | true | 2 | 0 | 1 | Custom with NXDOMAIN, HTTPS 503 and `unavailable.tmp` |
| `loss.json` | alpha | false | 0 | 100 | 239 | DNS timeout and `dns-timeout.tmp` |
| `loss.json` | beta | false | 4 | 0 | 1 | Slow Internet with HTTPS 200 |

Keep the environment, certificate, shaping layer, machine IDs and each machine's profile and boot inputs fixed. Different machines may use different applications. A candidate must change at least one machine's policy. Use repeats for identical controls. The controller compares by machine ID, even if the enrollment lists the machines in a different order.

In Bash, preview the schedule as the unprivileged operator on the qualified Linux host.

```bash
schedule=(--store "$private/objects" --repeat 2
  --group "$private/control.json" --group "$private/delayed.json" --group "$private/loss.json")
umask 077
python -m chameleon campaign plan-shared "${schedule[@]}" > "$private/shared-preview.json"
cat "$private/shared-preview.json"
```

Review the ordered enrollments, counts, policy of every guest and all boot pins. Keep the top-level `plan_sha256` as `PLAN` and the preview separately from both destination directories. The example schedules six sessions with two guests each. The private test key is needed only at launch. Use two new empty private directories outside the application store and every run root.

```bash
mkdir -m 700 "$private/shared-reports" "$private/shared-evidence"
destinations=(--output "$private/shared-reports" --evidence "$private/shared-evidence")
python -m chameleon campaign run-shared "${schedule[@]}" "${destinations[@]}" \
  --private-key "$private/key.pem" --plan-sha256 "$PLAN" --authorize-guests
```

For protection against interrupted report publication, add a [separate export receipt](#keep-a-separate-export-receipt) to the launch command. Save the result privately. Keep its `campaign_sha256` independently as `CAMPAIGN`. Verify both directories with the same software version on Linux. This check uses the sealed evidence and report files alone.

```bash
python -m chameleon campaign verify-shared "${destinations[@]}" --campaign-sha256 "$CAMPAIGN"
```

Each candidate produces one JSON and one HTML report per machine. For example, `comparison-02-beta.html` compares beta's first two control runs with its two delayed, unavailable runs. The candidate number distinguishes different Slow Internet policies. Check the `application_network` layer and measurements alongside `application_responses`. At full response loss the simulator receives the DNS request and drops its reply. At full packet loss the guest queue can drop the first request before it reaches the simulator. Missing HTTPS observations in either case cannot establish a changed HTTPS status.

The controller writes `plan.json`, a reusable `group-NN.json` preview for each enrollment and a `session-NN.json` checkpoint after each dispatch. Only complete rosters with distinct runs, confirmed retirement and complete service collection can enter comparisons. Campaign success describes collection and verification. Inspect `group_ok`, `run_ok`, TLS starts, queue counters and response coverage for application outcomes. Each guest exit or signal remains visible even when the campaign succeeds.

If a campaign stops, preserve stdout, the output and evidence directories and every machine's run root. A failed publication can leave a partial report or return receipt pins only on stdout. [Diagnose the campaign](#diagnose-an-interrupted-campaign) before selecting the matching `group-NN.json` and its independently reviewed group digest for [session verification](#verify-an-entire-shared-session) or [recovery](#recover-an-admitted-session). To recover the group digests from the approved preview, check the entire schedule against the original `PLAN` pin first.

```bash
python -I - "$private/shared-preview.json" "$PLAN" <<'PY'
import hashlib, json, sys
from pathlib import Path

def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

plan = json.loads(Path(sys.argv[1]).read_bytes())["plan"]
if digest(plan) != sys.argv[2]:
    raise SystemExit("Campaign plan digest mismatch")
for number, group in enumerate(plan["groups"], 1):
    print(f"group-{number:02}.json", digest(group))
PY
```

Recovery never launches the remaining sessions. Start any later campaign with fresh destinations.

### Summarize a shared campaign

Use the [same two directories and independent campaign digest](#run-a-shared-service-campaign) as the unprivileged Linux operator. Save the summary outside both directories.

```bash
python -m chameleon campaign summarize-shared "${destinations[@]}" \
  --campaign-sha256 "$CAMPAIGN" > "$private/shared-summary.json"
```

Check the exit status before using the file. This offline command verifies every roster, sealed run, checkpoint, JSON and HTML comparison, and the campaign index. A failure anywhere withholds the whole summary. No guest, enrollment or TLS key is required. The output is private, compact JSON with a final LF and a 2 MiB limit.

Each entry in `comparisons` identifies a machine and candidate group. Group 1 is always the baseline. Check `policy_changed` against the two policies, the shaping layer and the other machines in that group. An unchanged policy makes a useful control even when peers change. Compare the per-run outcomes, cleanup, evidence status, file coverage and simulator counts. Match runs by `experiment_id`, since the comparison order can differ from launch order.

For the [independent service example](#change-one-service-at-a-time), inspect group 4 on alpha and beta. `responses.different_code_sets` counts requests with positive observations on both sides and different sets of codes. `unpaired` counts requests with writes on just one side. An empty trace proves no absence. A run can contribute to several codes. Equal sets can still hide a different [order of replies](COMPARISON.md#summarize-repeated-observations).

Follow `responses.first_difference.source` in the comparison pinned by `report_sha256`. Each side gives the number of runs with each code and one example. Check `service_order.first_consistent_difference` for a recorded exchange that differs at the same position across all repetitions. For example, group 6 on alpha can show an explicit DNS drop even though there is no candidate response code. Match the example's experiment ID to the same side's run to obtain the manifest digest. Inspect the original simulator record on both sides.

```bash
python -m chameleon evidence inspect "$private/shared-evidence" "$RUN_ID" "$EVENT_ID" \
  --manifest-sha256 "$MANIFEST_SHA256"
```

Check the returned raw reference against the example. A simulator write alone cannot establish guest delivery. Check `findings.first_indeterminate` for limits on absence claims and follow its source pointer for per-run details. Counts cover retained findings only. Review `findings.omitted` and `omitted_scopes` before interpreting an empty result.

### Diagnose an interrupted campaign

Confirm the controller has stopped. Keep all original directories private. As the unprivileged Linux operator, supply the reviewed campaign `plan_sha256` and the two directories used for launch. This works for standalone and shared campaigns once the controller has saved `plan.json`.

```sh
python -m chameleon campaign diagnose --plan-sha256 "$PLAN" \
  --output "$private/shared-reports" --evidence "$private/shared-evidence" \
  --journal alpha "$private/alpha" --journal beta "$private/beta" --timeout 120
```

Use the exact machine IDs and their run **roots**. For a standalone run use `--journal application "$private/runs"`. Omit all journal arguments to inspect only the campaign directories. The command takes nonblocking leases, checks the plan against the saved digest and refuses busy, overlapping or unsafe roots. The default deadline is 120 seconds. Use 1 to 3600 seconds on a Linux host with pidfd support.

The JSON field `ok` describes the inspection itself. A successful inspection can report problems. Check `issues` and the individual records before acting. If the original launch stopped at a later admission check, its partial JSON can also include `admission_check` identifying the storage roots, guest capacity or journal capacity check that stopped dispatch.

| Field | Interpretation |
| --- | --- |
| `first_unrecorded` | First scheduled session without a checkpoint. The guest might have started before the interruption. Never use this number to select a run for recovery. |
| `groups` | Group digests derived from the pinned shared plan, with the status of each saved preview. Use only a matching preview. |
| `sessions` | Recorded outcomes, service coverage, cleanup and evidence status. A complete set of bundles must match its checkpoint and guest plans to report `matched`. A missing or partial set identifies machines without bundle directories. An unreadable or inconsistent set is `unverifiable`. |
| `journals` | `null` when omitted. Otherwise each machine reports whether an active directory was found. Active rows include the recorded stage and identities. A null `checkpoint` means no exact run match. Another invocation can use the same plan. |
| `journal_capacity` | Current storage estimate for one roster on the supplied filesystems. Compare free and required bytes and inodes. This estimate excludes competing reservations and cannot establish historical capacity. A null `fits` means the check was unavailable. The optional `reason` identifies a detected `read-only` filesystem or `quarantined` storage. |
| `index_present` | Whether the index file exists. Diagnosis always returns `campaign_verified: false` and `execution_allowed: false`. |

Diagnosis does not read active console contents, prove process exit, change quarantine, publish receipts or start guests. Preserve unresolved records. Check the run and session identities against independent records before using [individual recovery](#recover-after-interruption) or [shared recovery](#recover-an-admitted-session). Verify completed campaigns with `campaign verify` or `campaign verify-shared` and the independently retained `campaign_sha256`. An interrupted schedule cannot be resumed from the diagnosis.

On a deliberately read-only copy, `journal-capacity-unavailable` with `reason: read-only` is expected. You can still verify complete evidence and reconstruct reports in a separate writable directory. A `quarantined` result requires [storage inspection](#coordinate-recovery-across-groups) before reuse. The first detected condition can hide others. A capacity result alone cannot establish storage health.

### Rebuild missing campaign reports

Use `campaign rebuild` when all guest runs or shared sessions completed and the controller stopped during report publication. This command also works on a protected copy of a completed campaign with missing reports. It never launches guests or recovers journals. Keep the original directories intact.

1. Confirm the controller has stopped and [diagnose the campaign](#diagnose-an-interrupted-campaign). Check that every scheduled checkpoint is present, each session has matching evidence, and cleanup and service collection are complete. Preserve the reviewed plan and all shared group previews.
2. Retrieve the original plan digest and **one independent digest**. Use `records_sha256` from the [separate export receipt](#keep-a-separate-export-receipt) or the retained launch result. If you saved the original final index digest instead, replace `--records-sha256 "$RECORDS"` below with `--campaign-sha256 "$CAMPAIGN"`. Without either digest the command refuses reconstruction.
3. Use the same Chameleon version on Linux as an unprivileged operator with pidfd support. Create a fresh, empty, private destination outside both input trees. The default deadline is 120 seconds, configurable from 1 to 3600 seconds.

```sh
mkdir -m 700 "$private/rebuilt"
python -m chameleon campaign rebuild --plan-sha256 "$PLAN" \
  --records-sha256 "$RECORDS" --output "$private/shared-reports" \
  --evidence "$private/shared-evidence" --destination "$private/rebuilt" \
  --timeout 300
```

The command holds nonblocking directory leases, verifies the schedule, receipts and bundles, and recomputes the comparisons. Any surviving report or index must match exactly. One private staging file from an interrupted write may remain in the source. Its contents are never used and `source_staging_file` reports its presence. Any missing checkpoint, damaged bundle or unexplained entry blocks publication.

The destination receives a fresh report tree and uses the original evidence directory. The command checks the new reports before publishing `campaign.json` last. Save the returned `campaign_sha256` independently as `CAMPAIGN` and verify the new tree.

```sh
python -m chameleon campaign verify-shared --output "$private/rebuilt" \
  --evidence "$private/shared-evidence" --campaign-sha256 "$CAMPAIGN"
```

For standalone campaigns use the original standalone directories and `campaign verify`. To inspect either result in the workspace, enroll the rebuilt directory with the original evidence root and plan digest.

If a write fails, the deadline expires or the reply is lost, preserve the destination. Once the supervisor grants permission to write, loss of the worker or its reply leaves publication unconfirmed. A failed command can leave a complete index on disk. Wait for the writer to stop and the directory leases to be released before inspecting the files.

On a rebuild timeout the CLI exits with status 1 and writes JSON to standard error. Alongside `ok: false` and `error`, it reports `timed_out: true` and two independent observations.

| Field | Meaning |
| --- | --- |
| `publication` | `not_authorized` means the worker received no write permission. `unconfirmed` means publication may have started or finished. |
| `cleanup_pending` | `true` means the supervisor could not confirm worker exit before returning. `false` does not certify the destination or its contents. |

The deadline bounds the supervisor's wait. It includes disk identity checks. Linux can defer termination of a worker blocked in storage I/O. Even a new destination may be refused while the old worker holds the input leases. If cleanup is pending, stop retries, restore storage access or isolate the affected controller, then confirm worker exit and lease release. Keep command output on healthy storage.

If you retained the original campaign digest, use it to verify an installed index. If you retained only the separate export digest, rebuild from the original inputs into a fresh private directory. Use the campaign digest from that successful rebuild to verify the earlier destination. An incomplete destination must remain separate from the retry. Never infer success from the presence of `campaign.json` alone.

#### Replace an unavailable report disk

If the failed disk cannot be brought back online, retire the old controller or otherwise ensure it cannot resume writing. Preserve the failed disk separately. Start a clean controller with protected copies of the original campaign records, evidence and independent digests. A report rebuild does not require access to an earlier destination. Missing source checkpoints or evidence still prevent recovery.

At provisioning time, verify the replacement disk and its health against trusted inventory. Give each virtual disk a distinct persistent serial and preserve it across controller boots. Set `REPLACEMENT` to the exact Linux mountpoint. Create a private directory on the known good disk, then read its identity as the unprivileged operator.

```sh
mountpoint -q -- "$REPLACEMENT" &&
mkdir -m 700 "$REPLACEMENT/rebuilt" &&
python -m chameleon campaign identify-volume --destination-mount "$REPLACEMENT" \
  --destination "$REPLACEMENT/rebuilt" --timeout 30
```

Save the returned `destination_volume_sha256` in a protected inventory outside the controller and the replacement disk. Identification takes a directory lease and never grants write permission. After a reboot, set `VOLUME` from the saved value. **Never derive the expected value from an unverified mount during recovery.** Use the existing directory so that a missing mount cannot cause a new directory to be created on the controller's root filesystem.

```sh
python -m chameleon campaign rebuild --plan-sha256 "$PLAN" \
  --records-sha256 "$RECORDS" --output "$private/shared-reports" \
  --evidence "$private/shared-evidence" --destination "$REPLACEMENT/rebuilt" \
  --destination-mount "$REPLACEMENT" --destination-volume-sha256 "$VOLUME" --timeout 300
```

With a saved volume digest, the worker checks the identity at lease acquisition and before write authorization. For every plan, checkpoint, comparison and index file it checks the publication directory's mount against the lease and rechecks the identity before staging, before each write (including retries after short writes) and before the atomic rename. It checks the volume again after installing the index. A successful reply includes the digest. It stays out of the campaign files so identical evidence can be reproduced on another disk.

An unavailable or mismatched identity before authorization stops the rebuild without writing. After authorization, a failed check stops further publication and reports the result as unconfirmed. Preserve the entire destination, including any `.pending` file. A complete index can survive this failure. Confirm worker retirement and isolate the affected disk. For a retry on another disk, use that disk's independently recorded identity, an empty private directory and the original trusted campaign inputs. Keep the interrupted disk detached during recovery.

The worker checks the original monotonic deadline before and after each volume lookup. A delayed supervisor cannot extend the write grant. If a matching identity arrives after expiry, the worker stops before the next publication step. The CLI can report a timeout only while the supervisor can run. If the controller dies without a reply, assume publication is unconfirmed. Linux requests termination of the worker when its parent exits, but the worker can retain leases indefinitely while blocked in the kernel. If exit cannot be confirmed, retire the affected controller before using the protected inputs elsewhere.

The digest covers the filesystem type, filesystem UUID, persistent device identifier and partition number (zero for a whole disk). It survives changes to Linux device names and mount IDs. Reformatting, changing devices or moving to a different partition requires a fresh inventory check. A legitimate replacement needs its own independently saved digest.

Identification requires a single visible mount of the root of an ext4 or XFS filesystem, a kernel supporting `FS_IOC_GETFSUUID`, and readable device metadata in sysfs. Supported identifiers are a printable 1–20 byte virtio-blk serial without spaces or a recognized NAA, EUI or UUID world-wide identifier. Unsupported stacks, missing identifiers, multiple mounts of the device and bind mounts of subdirectories fail closed. See the [trust assumptions](THREAT_MODEL.md#assets-and-trust-boundaries).

Using only `--destination-mount` checks the mount boundary on the opened directories. It rejects a missing mount and a nested mount redirecting the destination, but a different disk at the expected path can pass. Omitting both options retains the normal private-directory checks. Keep the mount namespace and device configuration stable throughout the command.

Verify the rebuilt reports with `campaign verify` or `campaign verify-shared` and the original evidence. If the old disk returns later, inspect a separate copy before considering reuse.

#### Inspect a rebuild after storage returns

If the controller died while a worker was blocked, restore storage access under supervision. Keep all three original roots protected. Confirm the worker's exit using a process handle retained by a trusted observer, such as a Linux pidfd, or its wait status. A numeric PID can be reused. If you cannot establish termination, keep the old environment isolated and follow [replacement recovery](#replace-an-unavailable-report-disk).

After confirming exit, use the original plan, export and volume digests to inspect the interrupted directory in place. Use the original reports and evidence as inputs. For an independently retained index digest, substitute `--campaign-sha256 "$CAMPAIGN"` for `--records-sha256 "$RECORDS"`.

```sh
python -m chameleon campaign inspect-rebuild --plan-sha256 "$PLAN" \
  --records-sha256 "$RECORDS" --output "$private/shared-reports" \
  --evidence "$private/shared-evidence" --destination "$REPLACEMENT/rebuilt" \
  --destination-mount "$REPLACEMENT" --destination-volume-sha256 "$VOLUME" \
  --timeout 120
```

The bounded, read-only worker acquires the report, evidence and destination leases together. It checks the disk identity and recomputes the expected reports. Installed files must match the expected bytes and publication order with no gaps. The command refuses busy directories, a changed disk, damaged reports and unexpected files. If the check times out, `publication: not_authorized` describes this inspection only. It says nothing about the interrupted writer.

| `destination_state` | Meaning and next action |
| --- | --- |
| `empty` | No published or staged files were found. Keep the original inputs protected. |
| `partial` | Preserve the whole directory. Rebuild into a fresh private directory using independently verified storage. |
| `index-present` | Every expected file was present and matched. Run `campaign verify` or `campaign verify-shared` with the trusted index digest before using the result. |

`published_files` excludes the staging file. `staging_bytes` is null when absent and zero for an empty staging file. Inspection checks the staging file's metadata and size against the next expected file. It never reads, promotes or removes staged content. To establish that staged bytes survived unchanged, compare independent before and after hashes of protected copies.

A successful inspection reports `leases_acquired: true` for the duration of the check. It leaves `worker_exit_confirmed` null and both `publication_confirmed` and `campaign_verified` false. The leases are released on exit. A later reconstruction takes its own leases and still requires an empty destination.

#### Retry an interrupted inspection

If storage stalls again or the inspection controller dies, keep the original reports, evidence and destination protected. Treat any incomplete reply as inconclusive. A timed-out inspector can still hold leases while the kernel waits for I/O. Restore access under supervision and confirm **each** worker's termination independently, including the inspector. If any worker is unaccounted for, isolate the environment and use [replacement recovery](#replace-an-unavailable-report-disk).

Each successful inspection returns `inventory_sha256`. Keep that digest on independent storage alongside the original pins. To require the same destination inventory on a retry, repeat the [inspection command](#inspect-a-rebuild-after-storage-returns) with `--inventory-sha256 "$INVENTORY"`. The command acquires all three leases again and repeats the full inspection. A timeout or a lost reply supplies no new trusted digest.

The digest binds the volume, plan, records and expected campaign to the destination directory and its entries. It includes names, inode numbers, ownership, modes, link counts, sizes and modification and change times. It excludes access times and transient Linux device numbers. Replacing a directory or losing a staged file can change the digest even when the remaining reports are valid. On mismatch, keep the original digest, preserve the directory and investigate on a protected copy.

If the first inspection never completed, run the original command without an inventory digest. This establishes a first observation. It cannot show what changed during the outage. The digest covers only metadata for staged files. Keep independent content hashes to check their bytes.

To reproduce the version 1 digest, hash the [canonical JSON](../chameleon/evidence_manifest.py) object below with SHA-256. Use the original directory metadata from the protected filesystem. The `entries` object maps each filename to its metadata array, including any pending filename. Both directory and file arrays use integer values in this order.

```text
[inode, uid, gid, mode_including_file_type, link_count, size_bytes, mtime_ns, ctime_ns]
```

| Field | Value |
| --- | --- |
| `schema_version`, `kind` | Integer `1` and string `campaign-rebuild-inventory` |
| `plan_sha256`, `records_sha256`, `destination_volume_sha256` | The three corresponding inspection result fields |
| `campaign_sha256` | The inspection result's `expected_campaign_sha256` |
| `directory`, `entries` | The directory array and the mapping of names to arrays |

#### Recover after controller power loss

Keep the last successful inspection result outside the controller and the protected storage. Along with the volume and inventory digests, save `report_set_sha256`. This digest lets you compare a file-level restore even when the filesystem UUID, disk serial, inode numbers and timestamps have changed.

After a power cut, establish that the old controller is off and no other writer can access its storage. Preserve an unmodified image before repair or journal replay. Check the recovered filesystem offline and present the retained files read-only. Locate volumes using independent records. A familiar device name or mount path can now refer to another disk.

| Storage available | Checks to require with `campaign inspect-rebuild` |
| --- | --- |
| Original filesystem after a reboot | Use the current paths, original volume digest and `--inventory-sha256` from the previous inspection. If supplied, `--report-set-sha256` must also match. Investigate any mismatch. |
| Files restored independently to new storage | Verify the backup first. Require the new volume's independently recorded identity and the **original** report set digest. Keep the old inventory digest with the original disk's records. |

For a file-level restore, set `RESTORED` to the mount root and `RESTORED_VOLUME` to its [independently checked volume digest](#replace-an-unavailable-report-disk). Use the original source reports, evidence and pins.

```sh
python -m chameleon campaign inspect-rebuild --plan-sha256 "$PLAN" \
  --records-sha256 "$RECORDS" --output "$private/shared-reports" \
  --evidence "$private/shared-evidence" --destination "$RESTORED/rebuilt" \
  --destination-mount "$RESTORED" --destination-volume-sha256 "$RESTORED_VOLUME" \
  --report-set-sha256 "$REPORT_SET" --timeout 120
```

The inspector repeats every file, evidence, lease and identity check. It rejects a shorter valid set of installed reports, a missing staging file or a changed staging name or length. **Staged content remains unchecked.** Verify its bytes separately against a trusted backup. Save the new inventory digest for subsequent checks on this volume. For a partial tree, preserve it and [rebuild in a fresh directory](#rebuild-missing-campaign-reports). For a complete tree, verify the campaign with the original index digest.

To reproduce `report_set_sha256`, hash the [canonical JSON](../chameleon/evidence_manifest.py) object described below with SHA-256. The version 1 encoding excludes storage metadata and uses the original publication order, independent of filesystem enumeration.

| Field | Value |
| --- | --- |
| `schema_version`, `kind` | Integer `1` and string `campaign-rebuild-report-set` |
| `plan_sha256`, `records_sha256`, `campaign_sha256` | The plan, computed export and expected index digests, even for an empty directory |
| `reports` | Ordered array of `[filename, size_bytes, sha256]` for installed files. The order is plan, checkpoints, any group previews, comparison pairs (JSON then HTML), then index. |
| `staging` | `null` when absent, otherwise `[filename, size_bytes]` including a possible zero size |

### Qualify interrupted reconstruction

Use an isolated offline VM and a previously verified campaign with complete checkpoints, a known comparison set and independently retained digests. Keep the original evidence, surviving reports and export receipt on read-only devices. Attach a new, bounded, flush-enabled filesystem for each destination. Run the CLI as an unprivileged user. The VM needs no network adapters, guest runtime, signing keys or application binaries.

1. Rebuild using the plan and export digests. Instrument only the test environment. Pause after installing the first comparison JSON, before its HTML companion. In a separate run, pause after installing and syncing the final index, before the worker replies. Confirm that the CLI has emitted no success response.
2. At each boundary, separately terminate the writer, terminate its supervising CLI, and abruptly stop the disposable VM. Identify the owned processes by handle. When the CLI dies, check for worker exit and reacquire all directory leases. When the writer dies, require a nonzero CLI exit and an unconfirmed publication diagnostic. For a VM interruption, omit shutdown and any extra sync.
3. In separate runs, fault the next write before the HTML file or final index. Exhaust available blocks or inodes **only on the dedicated destination volume**, placing filler files outside the output directory. Check which resource reached zero and require `ENOSPC`. Separately remount only that volume read-only, check its mount flags and require `EROFS`. Preserve partial files and require failure without a success reply.
4. Preserve and hash the interrupted disk. Boot a clean reader with a new writable volume. Allow filesystem journal replay only on a copy of the interrupted disk and present the recovered tree read-only. Check that the source hashes are unchanged. Reject reuse of a nonempty destination and verify that a wrong digest leaves a fresh directory empty.
5. Retry from the original inputs into a new private directory. Verify the result against the independent campaign digest and compare every surviving published file with the rebuild. If the earlier index survived, verify that entire tree as well. Check the recovered filesystems offline after unmounting them.

An interrupted destination can serve as a second reconstruction source only when it passes the same inventory, checkpoint, evidence and digest checks as the original. In that case, rebuild from it into another empty directory and compare both results byte for byte.

For an early interruption, stop the VM after the plan is installed or remount the destination read-only before the first checkpoint. Confirm that the plan survives, the incomplete tree is refused as a source before any write, and the original inputs still produce the expected campaign. A pending file cannot replace a missing checkpoint. The [reconstruction tests](../tests/test_campaign_rebuild.py) also inject failed directory syncs before the plan rename and after the index rename.

#### Stalled I/O and failed writeback

Use the same offline recovery checks with a dedicated device-mapper linear volume inside the disposable controller. Confirm its only backing device is the destination disk. Keep the supervisor, CLI output and watchdog independent of that disk. Leave the CLI unprivileged. Use an outer watchdog to retire the VM if the test itself stops responding.

* **Before write authorization.** Start with a cold destination directory. Suspend its device before the directory lookup and require a timeout with `publication` set to `not_authorized`. Check for an empty destination after recovery. A cached lookup can allow publication to begin and invalidates this timing test.
* **After write authorization.** Suspend the device without flushing it before syncing a staged file or the directory containing the renamed index. Require a worker blocked in kernel I/O and a bounded CLI failure while the device remains suspended. Expect `cleanup_pending` to be true and `publication` to be `unconfirmed`. Measure the supervisor deadline separately from command startup. While the writer holds the input leases, one controlled retry on a healthy volume must fail busy without writing. Resume the device, confirm worker exit and reacquire the leases before inspecting files.
* **Failed file sync.** On ext4 with delayed allocation disabled, identify one allocated block of the staged plan, comparison or index. Abort if the mapping is ambiguous. Temporarily map only that block to the error target before file sync. Require an actual `EIO`, no successful command reply and no promotion of the affected file. Restore the linear mapping and preserve the disk. Staged bytes visible in the page cache can differ from the bytes recovered after reboot.

Verify the original inputs and all surviving published files against independent digests. Keep the pending file as evidence. Exclude it from the rebuilt tree even if it appears complete. Repeat the retry from the original records on healthy storage.

#### Recover without the failed volume

Exercise [replacement recovery](#replace-an-unavailable-report-disk) with the failed destination absent for the entire retry. Use copies of previously sealed campaign inputs on separate read-only devices. Keep the plan, export and reference index digests outside the affected VM.

For block-level fault testing, place only the disposable output disk behind a test block device in the isolated controller. A Linux NBD device served through a private Unix socket pair can expose explicit cache flush requests without a network interface. Keep the fault controller and its diagnostics off the destination. First run a healthy control and verify successful device flushes, journal commits and report verification.

Repeat each condition during staging of the plan, a comparison and the index, then during directory sync following index rename.

| Fault | Required observation |
| --- | --- |
| ext4 journal commit | Identify the internal journal's physical extents on the fresh filesystem before mounting it. Reject only a write containing a JBD2 commit block within those extents. Reject an ambiguous mapping as an invalid trial. |
| Device cache flush | Return an I/O error for the explicit flush request while servicing data reads and writes normally. Check the request type independently of the filesystem error. |
| Indefinitely stalled device | Hold the selected flush without a release timer. Require a bounded timeout, a pending worker and refusal of a concurrent retry using the same leased inputs. Keep the request stalled through controller retirement. |

For both error cases, require a failed sync and an unconfirmed publication result. Retain the fault type and command outcome independently. Stop the disposable controller, confirm its exit, and preserve the failed disk without mounting or repairing it.

Start a clean offline controller with the original protected inputs and a new destination disk. Check the attached devices before resuming the VM. Confirm a different boot ID, the expected replacement volume and the absence of the old device. An exposed private directory at the old mountpoint must fail the mount check without receiving any files. Require refusal for an incorrect digest on the healthy volume. Rebuild separately with each trusted digest, verify both results and compare every published file against the reference. Confirm the source and failed disk hashes are unchanged and check the replacement filesystem after unmounting it.

To qualify cross-boot identity, record the replacement digest on a known good controller. Shut it down before making a byte-for-byte copy of the empty volume. On separate fresh boots present the copy with a different serial, a new filesystem with the original serial, an unrelated disk, and a device without a usable identity at the same mountpoint. Also try a bind mount of a subdirectory. Require a nonzero exit and an unchanged empty destination in each case. Finally move the original disk to another slot, retain its serial and use the original saved digest. Confirm successful verification, identical report bytes and unchanged source disks.

For partitioned storage, repeat with a SCSI disk that exposes a world-wide identifier. On separate disposable copies change only the identifier, then only the partition number while preserving the filesystem's start and length. Both copies must be refused. Change only the SCSI target address of the original and require a successful rebuild. Check each unmounted filesystem in read-only mode.

#### Interrupt a volume check during publication

Use a disposable offline controller with the protected sources, a pinned destination and a separate empty decoy disk. Instrument only the test environment. Pause the authorized worker at each boundary below. In separate trials, cover the destination mount with the decoy, hide the sysfs block device lookup directory, or bind the decoy's serial attribute over the destination's serial attribute. The last two faults simulate a change in the metadata visible to the worker. They do not change hardware identifiers.

| Pause point | Expected state after refusal |
| --- | --- |
| Immediately after the write grant | The destination is empty. |
| After a short write of the plan | Only the written prefix remains in a private staging file. |
| After syncing the staged HTML for the first comparison | The JSON is installed. Its HTML companion remains staged. |
| After syncing the staged index | All reports are present. The index remains staged. |
| After syncing the renamed index | The full tree may verify independently, even though publication is unconfirmed. |

Resume only the stopped worker. Hold the fault through the CLI response. Require an unconfirmed failure, no success output, and worker exit. Restore the original view before inspecting files. Check that the decoy is empty and that the original inputs are unchanged. Preserve both disks and boot a clean controller without them. Require rejection of the old volume digest on the new disk before rebuilding with the new digest. Verify the complete tree against the independent reference and compare all retained files, including any staged prefix, with the corresponding original bytes.

#### Bound a stalled identity lookup

Use a disposable controller with a separate test device for identity metadata. Keep the supervisor, clocks, console and watchdog independent of that device. In the controller's private mount namespace, present a read-only copy of the selected disk's sysfs attributes backed by a dedicated linear device-mapper target. Confirm that the identifiers match the original device. Evict the test metadata from cache and suspend only this target with no automatic resume. The campaign inputs and report disk must stay responsive.

Confirm the worker blocks inside the device lookup, with a kernel I/O wait and no identity response. A cached lookup or a process merely stopped by a signal is an invalid trial. Check identification, the first rebuild lookup, the staged plan, a staged comparison, and both sides of the final index rename.

| Condition | Required observation |
| --- | --- |
| Supervisor remains responsive | Measure the response against the supervisor's original deadline. Require a nonzero exit, no success output and `cleanup_pending` while the worker remains blocked. Identification and pre-grant timeouts report `not_authorized`. Post-grant timeouts report `unconfirmed`. |
| Controller process exits after authorization | Terminate only the owned controller process using a verified process handle. Require no success reply and confirm that the worker remains blocked with a pending kill signal. |
| Supervisor resumes late | Pause the supervisor, keep the worker blocked past the deadline, then restore access to matching metadata. Confirm the worker exits without installing the staged file **before** the supervisor resumes. Require an unconfirmed timeout once it resumes. |

For an indefinite stall, check that a controlled concurrent attempt cannot acquire the worker's leases. Keep the lookup blocked through retirement of the entire controller VM. Preserve the original disk unmodified and replay the journal only on a copy. Check the retained files against the expected publication boundary, including pending bytes. Recover on an independent controller and disk, reject the previous disk digest, and verify the replacement tree against the original campaign reference.

#### Resume storage after controller failure

Repeat the [blocked identity lookup](#bound-a-stalled-identity-lookup) with a trusted observer outside the controller process. Retain process handles and arrange to reap the orphaned worker. Record the destination inventory, file identities, timestamps and content hashes, including any pending file, before the stall. Exercise an empty directory, an empty staging file, a short write, a complete staged file and an installed index.

1. Terminate the controller while the worker is blocked. Confirm the pending kill signal. Check each lease independently and require refusal of both inspection and a concurrent rebuild into a healthy destination.
2. Restore I/O without restarting the VM. Confirm the original worker exits by the expected signal and reap it. Require all three leases to be available together and the destination snapshot to remain unchanged.
3. Require [inspection](#inspect-a-rebuild-after-storage-returns) to reject a changed device identity. Restore the original view and check the reported state, file counts and staging size. Verify any surviving complete index independently.
4. Rebuild into a new directory on a separately pinned disk. Verify the replacement against the original reference. Recheck the interrupted directory and the protected inputs after the retry. Repeat with the controller's deadline expiring in place of process termination.

#### Interrupt the recovery inspection

Extend the [storage return trial](#resume-storage-after-controller-failure) before rebuilding on the replacement disk. Exercise both a saved inspection digest and an interrupted first inspection. Keep the same protected inputs and original partial directory across all interruptions.

1. Stall the inspecting worker at its first disk identity lookup or at the final lookup after both file scans. Terminate its controller. Require no success reply and check the pending kill and all three leases before restoring I/O.
2. Confirm exit by signal through the observer's retained process handle. Reacquire all three leases together, reject a changed volume identity and restore the original view.
3. During a new inspection, interrupt a lookup on the read-only source report filesystem independently of the destination. Exercise both a second inspection controller crash and a timeout. Require `publication: not_authorized` for the timeout. Repeat the worker and lease checks for this attempt.
4. Compare every protected file with the pre-failure snapshot. Require rejection of a wrong inventory digest and repeat the full check with the original digest if one exists. Rebuild on a fresh pinned disk and verify the original files again.

#### Change the disk order after a power cut

Use three isolated controller boots with private, file-backed test volumes. Retain backup images, checksums and both inspection digests independently of the VM. Test an empty directory, zero-length and short staged files, interrupted comparison and index publication, and an installed index.

1. Check the original inventory and report set. Start another inspection and [block the final device lookup](#bound-a-stalled-identity-lookup). Confirm the kernel wait and cut power to the whole disposable VM without a guest shutdown. Verify retirement externally and preserve the interrupted image.
2. Replay the journal only on a separate copy. Boot a new controller with the recovered filesystem read-only, move it to a different device slot and mount path, and change the mount order. Place a different volume in the old location. Require its rejection and verify both original digests on the recovered filesystem.
3. Detach the original and replayed images. Restore files from the pre-failure backup onto a new filesystem with different inode numbers. Reject the old volume and inventory pins. Verify the original report set using the new volume pin. Check that a damaged report or changed staging inventory fails and compare staged bytes independently. Rebuild on another empty volume, verify the campaign and compare all files with the reference.

#### Interrupt journal replay and verify an independent restore

Use disposable, file-backed disks with no other writers. Before starting, save the volume identity, full inventory and report set digests, the ordered list of files and their lengths and hashes, and a verified backup on independent storage. Record the expected stopping point and which files may still be staged. Preserve every interrupted image. Run repairs and replay only on new copies.

1. On ext4, arrange a pending journal transaction with two observable metadata updates outside the report directory. Delay their writes to the filesystem while allowing the journal commit to complete. After the sync, interrupt the controller VM. Confirm that recovery is required and both original blocks remain unchanged.
2. Replay a copy during the next boot. Interrupt that controller while one block has changed and the other is still pending. Check the saved image offline. If both blocks have changed or neither has, the trial has not demonstrated a second interruption during replay.
3. Recover independent copies, check the filesystem offline and inspect the reports read-only across two more boots. Confirm staged bytes independently. The report set digest covers a staged file's name and length only. Require the original volume, `inventory_sha256` and `report_set_sha256` each time. Refuse a different disk or a missing staged file. A pending index still prevents treating the directory as a finished campaign.
4. On a separate XFS destination, interrupt backup restoration during a report write. Detach the backup and recover a copy. Compare the partial bytes against the backup prefix. Require full verification to fail. Preserve that directory and rebuild from verified campaign records into another empty filesystem.
5. Restore the complete backup independently to fresh XFS storage. Enroll the replacement identity and record its new inventory. Require the original portable report set digest on both complete paths, then verify again after restart. Test rollback to a valid shorter prefix and a one-byte change to a published report on separate copies. Neither may satisfy the independently retained complete digest.

These checks model loss of power to a virtual controller. Physical device caches and failure modes require separate qualification.

### Qualify interrupted report publication

The [shared campaign regression](../tests/test_shared_campaign.py) exercises abrupt controller exit with scripted guests and real file publication. For a live trial, use an authorized disposable [isolated controller VM](#qualify-recovery-after-a-controller-vm-loses-power) and harmless fixtures. Test process termination and controller VM power loss separately.

1. Use independent private virtual disks for journals and evidence, reports, and the export receipt. Enable flushes, verify disk identities, and sync newly created directories before launch. Run at least two comparisons so the controller can be stopped after the first pair.
2. Retain the reviewed plan digest outside the VM. Launch with `--records-receipt` and monitor the first comparison pair. Seeing the receipt filename alone is too early. The controller still has to sync its directory and verify the installed bytes before generating comparisons.
3. Pause the owned controller process after the first pair appears. Require all scheduled checkpoints, sealed bundles, confirmed retirement, and no `campaign.json`. If the controller finishes first, discard the timing result. Record the receipt digest, `records_sha256`, boot ID, and hashes of the input records outside the VM.
4. For the process trial, terminate only that child using its owned handle and confirm its exit. For the power-loss trial, stop only the disposable controller VM abruptly without a shutdown or extra sync. Preserve the original disks and their hashes. Use fresh copies for recovery because mounting a journaled filesystem can replay metadata even with a read-only mount.
5. Boot a clean offline reader with a new boot ID, no guest runtime, application inputs, TLS private keys or network adapters. Present the recovered copies read-only. Verify the saved identities and [diagnose](#diagnose-an-interrupted-campaign) the records. Require complete evidence and a missing index. A wrong export digest must leave a fresh destination empty.
6. [Rebuild](#rebuild-missing-campaign-reports) using the trusted export digest. Verify every run ID, receipt and manifest, the ordered cohorts and the surviving report bytes. Repeat into another empty directory using the returned campaign digest. Require byte-identical trees, unchanged original inputs and clean offline filesystem checks on the recovered copies.

For the following additional trials, use a fresh campaign each time. Instrument only the test controller and confirm it has emitted no success reply before interrupting it. Keep the same disk, retirement and offline checks.

| Interruption point | Expected recovery |
| --- | --- |
| After syncing the staged export receipt and its directory, before rename | Preserve the private pending file. Expect complete checkpoints and evidence, no final receipt, no comparisons and no index. |
| Immediately after receipt rename, before the next directory sync | The final name is visible to the running system. After power loss either name may survive. Neither filename establishes that publication was confirmed. |
| After the index write, directory sync and readback, before the command replies | Use the independently retained export digest to rebuild in a new directory. Compare every file byte for byte, then verify the original campaign using the digest returned by the rebuild. |

In the first two trials, withhold any independent export or campaign digest. Require diagnosis to report the missing index and refuse to treat the plan alone as proof of the exported runs. Confirm that reconstruction with a missing or incorrect digest leaves the destination empty. Never promote a pending file or derive a trusted digest from the output under review.

Report an incomplete export or unconfirmed retirement separately. Reconstruction cannot repair missing evidence. Abrupt VM termination tests the configured virtual storage stack and cannot establish physical power-loss guarantees.

### Verify an entire shared session

On Linux, supply the saved preview, its independently retained plan digest and one run directory and receipt digest per machine. Use the run IDs and receipt pins returned for that session. The order of the members is arbitrary. Verification reads the private journals without launching guests or loading the test key.

```sh
python -m chameleon application verify-shared "$private/reviewed-plan.json" \
  --plan-sha256 "$GROUP_PLAN" \
  --member "$private/alpha/$ALPHA_RUN" "$ALPHA_RECEIPT" \
  --member "$private/beta/$BETA_RUN" "$BETA_RECEIPT"
```

Every machine needs a recorded admission. The verifier checks the complete roster, exact guest plans, distinct run, process and console identities, common host context and session, and admission before any recorded resume. For a crash before admission, use [individual verification](#verify-a-retained-run).

Keep each journal in its own directory. Version 2 verification checks the bounded directory inventory and compares installed service and TLS checkpoints with the receipt. A retired service may have recorded more observations than its last durable checkpoint. Every installed checkpoint must agree with that prefix. A first TLS frame without a corresponding request remains unresolved.

Check both `ok` for journal integrity and `group_ok` for success across all members. An interrupted group can pass integrity checks. Inspect each machine's outcome, cleanup and service coverage. Both verification commands require a recorded resume and clean channel closure to report `service_complete`. A closed channel after a refused or unacknowledged start counts as incomplete, even for an earlier receipt that recorded a clean end of stream.

When every resume and retirement is recorded, `recorded_lifecycle_overlap_ns` gives the nonnegative interval from the last resume acknowledgment to the first retirement. Otherwise the value is `null`. Controller wall-clock observations cannot establish simultaneous application execution.

### Recover an admitted session

Use one invocation per independent group or [coordinate witnessed groups](#coordinate-recovery-across-groups). Supply the saved preview, independently retained group digest, session ID and one private run **root** and expected run ID per machine. The run ID is the directory name after finalization. If the controller crashed before returning, inspect each private `active/start.json` for `run_id`, `service_session.session` and `service_session.group_sha256`. Check these against the approved group and any independently recorded identities. Do not select runs by machine name or modification time.

```sh
python -m chameleon application recover-shared "$private/reviewed-plan.json" \
  --plan-sha256 "$GROUP_PLAN" --session "$SESSION" \
  --member "$private/alpha" "$ALPHA_RUN" \
  --member "$private/beta" "$BETA_RUN"
```

The command needs no application store, TLS key or live simulator. It locks all selected roots, holds active console leases and checks membership, admissions, host identities and retirement evidence before publishing any receipt. Missing admissions, a different active run, a busy lease or an unproven owner block the operation. After a reboot, an active guest with a recorded owner and no trusted retirement record stays quarantined. For a group interrupted before admission, use [individual recovery](#recover-after-interruption) on each affected root.

Recovery checks available blocks and inodes on every pending member's filesystem. Each missing receipt needs one inode and enough allocation units for its encoded bytes, rounded up separately. Members on the same device share that budget. An already installed receipt needs no new file. The command reports the affected machine names for each shortage before publishing any member. Restore space on every affected device and retry the original roster. Other groups on healthy storage can proceed independently.

These counters cannot reserve space or predict a user's quota. Under the same leases, recovery writes and synchronizes every missing receipt and its staging directory before installing the first new receipt or finalizing any member. If staging fails, no member advances. Recovery attempts to remove only the temporary files created by this attempt. Directory growth, metadata updates or other writers can still prevent a later rename or sync.

Each member is finalized independently. A storage fault or another crash can leave a mix of active and finalized members. Preserve all directories and repeat the same command. The `recovered` list contains the IDs finalized by this invocation and is empty on an idle retry. Recovery reads back and checks each receipt, including members already finalized. Digests reconstructed from local files cannot authenticate the original bytes. Compare with previously retained pins when available, protect the returned pins separately and use [verify-shared](#verify-an-entire-shared-session) for independent verification.

An exit status of zero means recovery and verification succeeded. Inspect `group_ok` and each machine's `run_ok`, `cleanup`, `service_complete` and `observations`. An interrupted HTTPS exchange can retain a TLS start and earlier requests without establishing whether a response reached the guest. Recovery never replays a request.

### Interpret shaping and TLS

- Environment and machine IDs start with a lowercase letter and contain up to 32 lowercase letters, digits or hyphens. Machine IDs must be unique in a group.
- DNS answers plain UDP A questions for `fixture.test` and `api.fixture.test`. The existing `GET /fixture` on `fixture.test` supports HTTP on port 80 and HTTPS on port 443.
- The HTTPS service also supports `GET /health` and `GET /version` on both names. The HTTP/1.1 Host must match TLS SNI. Send only Host and optional `Connection: close` in that order. The API returns JSON with `{"status":"healthy"}` or `{"version":1}`. Both routes return `{"status":"unavailable"}` with status 503 under a broken policy. The expanded example checks both API responses on separate authenticated connections to `api.fixture.test`. Omit `-DEXPANDED_HTTPS` for the original three-exchange example.
- The relay accepts one request per connection and at most eight exchanges and 64 channel frames per run. Unsupported input can terminate collection. There is no proxy or general Internet access.
- Normal service returns 127.0.0.1 and status 200. Broken service returns NXDOMAIN and status 503. The example connects to loopback even after NXDOMAIN. Look for `secure.tmp`, `unavailable.tmp` or `dns-timeout.tmp` in the file findings.
- Set `delay_ms` from 0 to 250 and `loss_percent` from 0 to 100. The seed ranges from 1 to 4294967295 and must equal 1 at zero loss. In group version 1, each supported request advances that machine's sequence, including dropped replies. Loss uses the seed, machine ID and attempt number. Delay is a lower bound on retained replies. Version 1 shapes application responses. TLS handshakes, bandwidth, IP packet loss and retransmission timing are outside the model. A dropped DNS reply is silent. A dropped HTTP or HTTPS reply closes the connection without a response.
- To compare worlds, keep the certificate, profile, environment, machine ID and host boot fixed. Change only the intended policy, review a new plan and run again. Export from each machine's own run root using its receipt pin. A shaped normal policy maps to Slow Internet and a shaped broken policy maps to Custom. The comparison lists plain HTTP and HTTPS separately. A simulator write alone cannot prove delivery. Repeat baselines to measure variation from scheduling and concurrent workloads.

For a response-layer control with the expanded HTTPS example, run the healthy baseline and each change three times. Keep `beta` healthy, use `alpha` as the changed machine and leave `broken` false. Set `delay_ms` to zero for loss trials. The following outcomes depend on the exact machine ID and request order.

| Change on alpha | Expected service record | Expected application result |
| --- | --- | --- |
| 20% loss, seed 4 | First DNS reply dropped | DNS timeout |
| 20% loss, seed 1 | DNS, HTTP and two HTTPS replies written, final HTTPS `/version` reply dropped | Exit code 10 |

Verify every session against its roster and check the same requests on the unchanged peer. A missing response code is an unknown observation. The `broken` setting changes both DNS and web responses, so that comparison alone cannot isolate either effect. Packet shaping has a separate random sequence.

### Change one service at a time

Use the [shared campaign](#run-a-shared-service-campaign) to isolate a change in DNS, HTTP or HTTPS. Make a private copy of the response-layer enrollment. Set its top-level `version` to 4. On **every** machine replace `broken` with the three fields below and keep the existing profile, application digest, ID and shaping settings.

| Field | Healthy control | Alternative |
| --- | --- | --- |
| `dns_response` | `"address"` | `"nxdomain"` |
| `http_status` | `200` | `503` |
| `https_status` | `200` | `503` |

The DNS choice applies to both simulated names. HTTPS applies to the fixture and supported JSON routes, including `/health` and `/version`. A 503 is an application response over an established TLS connection. No setting enables an upstream resolver, new destination or external network.

Import the [example schedule](../examples/campaigns/service-responses.v2.json) in **Campaigns → Design**. It uses **Shared** with **Independent services** and three repetitions per condition. Plan for 18 sequential sessions with two guests per session. Both machines start healthy with zero delay and loss, and seed 1. Beta stays healthy in every group. Each candidate changes alpha relative to the baseline.

| Candidate | Single change | Expected simulator writes | Expected guest file |
| --- | --- | --- | --- |
| DNS | `dns_response` set to `"nxdomain"` | NXDOMAIN, HTTP 200, HTTPS 200 | `dns-only.tmp` |
| HTTP | `http_status` set to `503` | DNS address, HTTP 503, HTTPS 200 | `http-only.tmp` |
| HTTPS | `https_status` set to `503` | DNS address, HTTP 200, HTTPS 503 | `https-only.tmp` |
| Delay | `delay_ms` set to `25` | Healthy replies delayed by at least 25 ms each | `secure.tmp` |
| Loss | 20% loss, seed 4 | First DNS reply dropped, no further requests expected | `dns-timeout.tmp` |

Rebuild and inspect the [HTTPS example](../fixtures/application_https_example.c) and pin the same binary across all conditions. Older builds return exit 8 for mixed responses. Both example variants create and remove the indicated file under `/tmp` after checking the replies. The file names identify which services returned NXDOMAIN or 503. Two failures yield `dns-http.tmp`, `dns-https.tmp` or `http-https.tmp`. Expect `secure.tmp` when all are healthy and `unavailable.tmp` when all three fail. A DNS timeout has its own `dns-timeout.tmp` result. An unauthenticated TLS response cannot produce a success marker.

Download the [schedule](#use-a-workspace-schedule) and review the bound plan before launch. Alternatively use explicit version 4 files for all groups. Keep packet shaping and scheduled outages in separate campaigns. Vary response delay and seeded loss in their own candidates. A dropped reply has no observed response code.

The example contacts loopback directly even after NXDOMAIN. Other programs may stop after a failed lookup. Inspect the original request order and guest results before attributing a change. A simulator write cannot establish delivery. The evidence records all three choices in a read-only version 3 world and binds the trace to its service session. This world is specific to shared response traces and cannot be used as a standalone world configuration.

To check the example schedule offline from a source checkout, run this test as an unprivileged Linux user with OpenSSL available.

```sh
PYTHONPATH=tests python -B -m unittest -v \
  test_shared_campaign.SharedCampaignTests.test_example_schedule_through_private_channels_and_verified_reports
```

The test uses scripted guests, private Unix sockets and a temporary certificate. It checks the simulator, sealed journals, ordered response codes and all ten JSON and HTML comparison pairs. It does not run the guest executable or qualify VM containment. A skipped test leaves this check unverified.

The scripted delay condition deliberately omits a file event on alpha. Its first trace reports partial coverage. The other two traces use guest clocks without a matched controller window. All three observations must remain indeterminate even though the service journals are complete. The test follows the positive findings in both baselines and the unchanged beta control back to nine original console records.

### Schedule a temporary HTTP outage

Use the [shared campaign](#run-a-shared-service-campaign) with two explicit group files. Keep the same test certificate and review each guest profile. For a control that probes the service three times, build the [retry example](../fixtures/application_retry_example.c), inspect and import it, and use its digest for both machines.

```bash
cc -std=c11 -O2 -Wall -Wextra -Werror -static -no-pie fixtures/application_retry_example.c -o "$private/retry"
```

1. Use a version 1 control group. Set every machine to `broken: false`, zero delay and loss, and seed 1.
2. Copy the control group, set the group version to 3, and add `"http_outage": {"first": 2, "count": 1}` to alpha and `"http_outage": null` to beta. Every machine needs the field and at least one needs a schedule. Keep all other settings unchanged.
3. Use `--repeat 3` and both `--group` paths with `campaign plan-shared`. Review the machine policies, world digests and plan before authorizing the run. Version 1 schedule files cannot express outages. Packet shaping is a separate experiment.

Each port counts accepted plain HTTP requests for `GET /fixture` starting at one. It returns 503 for `count` requests beginning at `first` and 200 otherwise. Both values must be positive integers whose sum is at most eight. Every new session resets the counter. DNS and HTTPS stay healthy and consume the shared eight-exchange budget without advancing the HTTP counter. A short run may end before the outage or recovery.

For this fixture expect `200 503 200` and a `recovered` file event on alpha in the candidate sessions. Expect `200 200 200` and `healthy` on beta and both controls. Compare the guest output and exit code with the simulator's ordered attempts. The report groups statuses by code, so read the original journal for order. The guest checks the full response bytes before reporting success.

### Shape packets inside each guest

The group format selects one shaping layer. Version 1 applies delay and loss to simulator responses. Version 2 applies them to the guest's Linux loopback queue. It covers DNS requests and replies, TCP connection setup, TLS handshakes, acknowledgments and retransmissions. The simulator adds no second delay or loss. Each member keeps its own delay, loss and seed. No host interface changes are needed.

Use a guest kernel with networking scheduler support, netem and seed readback. Rebuild the supervisor with the [queue implementation](../fixtures/application_netem.h) and review its new digest. For a modular guest kernel, obtain its matching uncompressed, dependency-free `sch_netem.ko` from a trusted kernel package. Check its release, provenance and SHA-256 independently. Store it as a private mode 0600 file. For example, to prepare a Zstandard-compressed module with a known source path in `MODULE_ZST`, use a fresh destination.

```sh
umask 077
zstd -d "$MODULE_ZST" -o "$private/sch_netem.ko"
sha256sum "$private/sch_netem.ko"
```

Change the top-level `version` to 2 in a copy of the group file and add the following top-level `netem` object alongside `machines`. Replace the path and digest.

```json
{
  "netem": {
    "module": "/path/to/private/sch_netem.ko",
    "module_sha256": "<uncompressed module digest>"
  }
}
```

For a built-in scheduler set both fields to JSON `null`. Run the same plan and authorization commands using the new enrollment. Check for `application-console-v5`, the scheduler device `lo`, a 128-packet limit, the expected module pin or built-in selection, and the exact `-- packets` arguments. A module enters the guest image only after digest and ELF identity checks. The guest kernel loads it before the application starts. Failure to configure or read back the queue prevents application launch.

Start with zero delay and loss for a packet-mode control. Try `delay_ms` of 5 or 10 on a second run. A request and its reply each traverse the queue, so even small delays can accumulate across connection setup. Use `loss_percent` of 100 to test a dropped first DNS question. The example should record `dns-timeout.tmp` while the simulator sees no exchange. Keep the same seed when repeating a nonzero loss profile. Packet order, kernel behavior, segmentation and timing can affect results. High delay or loss can exhaust the application's three-second limit.

The per-machine `result.packet_queue` and verification output report packets sent, dropped and still queued at the final guest sample. These are aggregate kernel counters for all loopback traffic. A queued packet has no known final outcome. A simulator write may precede a packet drop. Compare version 5 runs to other version 5 runs with the same template and module, including the zero-impairment control.

### Qualify recovery after a shared controller crash

Use a dedicated test group with fresh private run roots and the reviewed example. For a visible interruption window, use a 200 ms response delay in version 1 or a small per-packet delay in version 2. Retain the reviewed plan and run the controller as a directly owned child process. Test only when authorized to interrupt that disposable run.

1. Wait for every member to publish `active/resumed.json` and `active/service-1.json`. Check that each admission has the same session and group digest, no member has retired and the original controller process is still running.
2. Terminate only the controller through its owned child handle with SIGKILL. Wait for its exit and for the recorded guest processes to disappear. Never signal a PID read from a journal. If retirement remains uncertain, preserve the run roots for investigation.
3. Use [recovery](#recover-after-interruption) on one root, then repeat it to confirm the second call finds no active run. Leave another root for automatic reconciliation at the next separately authorized launch.
4. Verify the interrupted receipts using the returned pins. Check `outcome` is `interrupted`, `cleanup` is `absent`, `run_ok` is false and the incomplete service prefix matches the checkpoint files. A final queue sample may be missing. Keep that uncertainty separate from a measured zero.
5. Verify the fresh group has new run IDs and a new session. Check the original journals still verify and the fresh members retire independently.

To exercise interruption during TLS, use the expanded HTTPS example with packet delay. In step 1 also wait for every member's `active/tls-start-1.json`. After recovery, [verify the entire shared session](#verify-an-entire-shared-session) separately for the interrupted and fresh groups. If a start has no matching durable HTTPS observation, expect `unresolved_tls_start: true`. The checkpoint establishes only that the controller received a first TLS frame. A handshake or reply may have progressed before interruption. If the request checkpoint was already durable, the run did not exercise this interruption window.

### Test independent groups across restarts

Use the [disposable controller VM](#qualify-recovery-after-a-controller-vm-loses-power) with capacity for both groups. Assign separate stores, run roots, certificates and reviewed plans. Reuse a machine name across groups to test attribution. Wait until both groups have reached their first TLS checkpoints. If a test barrier holds the service workers, require each worker to acknowledge arrival before cutting power or terminating a controller. A visible checkpoint can precede that acknowledgment. Interrupt one group while letting the other finish. Keep the original session, run and plan identities, durable checkpoint hashes and available receipt pins outside the VM.

| Fault in the selected group | Expected result |
| --- | --- |
| Terminate its controller while TLS is pending | After the guest processes disappear, recover on the same boot. Require incomplete service coverage and `cleanup: absent`. Restart the VM and verify the same pins again. |
| Cut VM power during TLS without a retirement record | Recovery after reboot must refuse the unproven owners and leave their journals unchanged. |
| Close the channel after a durable TLS start, wait for retirement and cut power before receipt publication | Recover after restart. Interrupt recovery again after one member is finalized. Retry the same roster and require unchanged installed receipts, `cleanup: retired` and no inferred HTTPS reply. |

In every trial independently verify the unaffected group's complete observations and receipt pins. Confirm an idle retry for each finalized group, no stale reservations and no invented packet counters for interrupted runs. Repeat with response shaping and guest packet shaping. The [shared recovery tests](../tests/test_application_shared_recovery.py) cover journal faults without booting a VM.

## Guest observations

The `application-console-v2` plan requires a rebuilt supervisor and a new plan review. The supervisor records the child PID, guest monotonic launch and completion observations, exit or signal, combined CPU time and peak resident bytes from `wait4`. Times bracket the fork and final collection. They are not syscall timestamps. The supervisor sends the detailed records after reaping the child. An interrupted boot can leave only a console prefix.

The only writable scratch area is a 256 KiB, 32-inode guest tmpfs at `/tmp` with execution, devices and set-ID disabled. File growth is limited to zero bytes unless the operator enables [bounded scratch files](#allow-bounded-scratch-files). The original example creates, truncates and removes an empty file. The supervisor observes up to 16 top-level create, modify and delete notifications. Moves count as departure and arrival. Inotify can coalesce events. Times record notification collection. Unrepresentable names, directory activity, overflow, watch errors and forced termination mark file coverage partial. No scratch data survives shutdown.

## Verify a retained run

Retain the CLI's `receipt_sha256` independently as `RECEIPT` and the returned `run_id` as `RUN`. The private run directory contains the plan, lifecycle records, raw console and receipt. The receipt preserves output as hexadecimal data. Avoid rendering decoded bytes directly in a terminal.

```sh
python -m chameleon application verify-run "$private/runs/$RUN" --receipt-sha256 "$RECEIPT"
```

Verification reads only the retained records. `ok` reports integrity and `run_ok` reports the original execution result. For example, an intact timeout record has `ok: true`, `run_ok: false` and outcome `guest-timeout`. Version 2 verification rejects any installed lifecycle record omitted by the receipt, even if the receipt digest matches. Keep failed and partial records. Legacy result-only receipts remain verifiable.

## Recover after interruption

On healthy storage the next authorized run reconciles `active` under the exclusive run-root lock before creating a new guest. Its `recovered` field identifies any prior run and receipt. To recover without launching anything, run

```sh
python -m chameleon application recover "$private/runs"
```

Recovery checks the journal, console inode and inherited lock. When a recorded owner lacks a retirement acknowledgement, recovery requires proof that its PID is absent in the original boot and namespace context. It never signals a process. A valid pending receipt keeps its result. Otherwise a recoverable attempt receives an `interrupted` receipt with its original console bytes and no inferred application result. Repeating recovery returns `recovered: null` when idle.

A launch capacity refusal happens before automatic recovery. The interrupted journals remain in their original run roots. Use [shared recovery](#recover-an-admitted-session) for a fully admitted session or `application recover` for an individual root. Neither requires enough headroom to boot another group. Keep the returned receipt pins together with the interrupted plan. Verify that session separately from any subsequent launch.

### Check quarantined storage

New journals add a version 1 `integrity` object to the start record, lifecycle events, service checkpoints and receipt. Its SHA-256 covers the canonical JSON object with that field omitted. The start record binds the plan digest and requires checksums on subsequent records. Retirement also binds the complete pre-retirement inventory in `journal_sha256`, a digest of the canonical mapping from filename to SHA-256. This includes the final console and any installed service and TLS checkpoints. Unpublished staging files are excluded. Recovery compares the surviving inventory before accepting a receipt and checks installed bytes again across the final rename.

On an integrity mismatch or a serious storage error during a locked operation, the controller records quarantine in the [independent storage directory](#enroll-independent-quarantine-storage) when enrolled. It blocks capacity admission and automatic recovery for marked roots. A shared failure can mark multiple participating roots. Independent run roots remain usable. Verification commands remain read-only and cannot clear quarantine.

1. Stop launches on the affected storage. Preserve original media, markers, journals and independently retained digests. Check mount identities and filesystem health. If the device is failing, perform inspection on a trusted copy.
2. Restore only independently verified bytes and the original storage identity. Do not edit checksums or delete markers. If trustworthy restoration is impossible, keep the evidence isolated and enroll a fresh root for future runs.
3. Run [shared recovery](#recover-an-admitted-session) with the original roster or `application recover` for an individual root. A verified explicit retry removes the marker and syncs its directory. A failed clearance leaves recovery blocked. Check every returned digest against independent pins, including a previously finalized run that is now idle.

For unenrolled roots or a failed independent write, the controller tries `.quarantine.json` in the run root, then the operator's [reservation directory](#estimate-shared-guest-capacity). That last fallback depends on the same operator, absolute root path and temporary directory surviving. It can disappear during cleanup or reboot. If persistence fails, isolate the storage manually. The controller never remounts a filesystem or repairs corrupted bytes.

Legacy journals retain their original checks. Checksums cannot authenticate the writer, prove what happened before the first capture or recover missing data. When the final console cannot be read at retirement, a null retirement digest preserves the cleanup observation and blocks reuse of that evidence.

### Enroll independent quarantine storage

Provision an existing private directory owned by the unprivileged Linux operator, mode 0700, on a persistent ext4, XFS, Btrfs or F2FS filesystem. Give it a separate failure domain from the run roots. The controller checks device and filesystem IDs. Only the operator can verify independence of the underlying disks, controller, power and backups.

Set the absolute path in the environment of every participating controller and recovery command. Enroll each run root separately. All roots used with this setting require enrollment, including every member of a shared session.

```sh
export CHAMELEON_STORAGE_STATE=/mnt/recovery/chameleon
python -m chameleon application enroll-storage "$private/runs"
python -m chameleon application storage-health "$private/runs"
```

Enrollment binds both directory identities and paths, the operator and a random token. Save `enrollment_sha256` independently. Repeating the command resumes interrupted enrollment. A missing setting on an enrolled root, mismatched records, a replaced directory or a missing peer blocks use. Preserve the enrollment on both filesystems. Unenrolled roots retain their original behaviour when the setting is absent.

Enrolled launches and explicit recovery automatically test both filesystems under the run-root lease. Each probe creates a unique checksummed payload, syncs it, publishes it without replacement, reads back the installed bytes, removes the verified file and syncs its directory. Allow space for this operation on each volume. A failed probe blocks the operation. Capacity estimates remain read-only. The standalone `storage-health` command also writes probes. Its `ok` indicates successful checks and `quarantined` reports whether a separate restriction remains. A successful probe cannot clear a restriction or establish physical disk health.

### Survive loss of both journal and quarantine storage

For new roots, add a **third persistent filesystem** before enrollment. It holds a witness, a small record of outstanding work that remains available if both the journal and ordinary quarantine volume disappear. Use the same ownership, permissions and filesystem requirements as the [independent state directory](#enroll-independent-quarantine-storage). Keep all three failure domains separate.

```sh
export CHAMELEON_STORAGE_STATE=/mnt/recovery/chameleon
export CHAMELEON_STORAGE_WITNESS=/mnt/witness/chameleon
python -m chameleon application enroll-storage "$private/runs"
python -m chameleon application storage-health "$private/runs"
```

Save the returned `enrollment_sha256` for each root. Keep both settings on every controller and recovery invocation. Version 2 enrollment writes matching records on all three volumes. A two-volume enrollment cannot be upgraded in place. Retain its original settings for recovery and provision new roots for witnessed runs. A surviving binding prevents enrolling empty replacement directories at the same paths.

The controller locks the witness record for each root and syncs an incident **before** opening that root for launch, health checks, repair or recovery. It records the run ID before provisioning a guest. Other roots can use the same witness directory concurrently. Read-only capacity estimates and offline evidence verification do not create incidents.

An interruption or failed operation can leave an incident, even before a launch. Admission stays blocked after power loss and after the failed volumes return. Restore the original storage identities, compare evidence with independently retained pins and inspect `storage-health`. A surviving incident adds `incident_sha256` and `witnessed_run` to the result. Use the original shared roster or individual recovery to reconcile the run. A witnessed run must be present and verifiable, even if already finalized. Do not remove the witness files.

When `witnessed_run` is null and no active journal is available, the controller cannot determine whether evidence was lost. Use the pinned group if applicable. **Only after independently establishing that the root was idle**, confirm the exact incident reported by the health check.

```sh
python -m chameleon application recover "$private/runs" --idle-incident-sha256 "$incident_sha256"
```

This confirmation cannot waive a known run, active journal, pending repair or storage check. If the original state cannot be established, keep the root isolated. For permanent loss, [restore verified backups](#restore-after-permanent-storage-loss) to fresh storage.

### Coordinate recovery across groups

Use `application recover-groups` to run one bounded recovery pass over independent admitted sessions with witnessed roots. Save the reviewed plan files and a private UTF-8 JSON inventory on available storage. The inventory must be a single-link file with mode 0600 in a private operator directory with mode 0700, at most 256 KiB. Retain the SHA-256 of its exact bytes independently. Each group needs all members from its [reviewed plan](#recover-an-admitted-session).

| Field | Required value |
| --- | --- |
| `version`, `groups` | Integer 1 and a nonempty array of groups |
| Group `plan`, `plan_sha256` | Absolute path to the saved preview and the digest of its canonical group plan |
| Group `session`, `members` | Distinct session ID and a nonempty array of members |
| Member `root`, `run_id` | Absolute run root and original run ID |
| Member `enrollment_sha256` | Storage enrollment digest returned by `enroll-storage` for this root |

Use exactly these fields. Session and run IDs are 32 lowercase hexadecimal characters. Digests are 64. Paths must be canonical. Run IDs must be unique across the inventory and roots must be distinct and nonoverlapping.

```sh
python -m chameleon application recover-groups "$private/recovery.json" \
  --sha256 "$inventory_sha256" --group-timeout 30 --timeout 120
```

The coordinator checks the inventory and digest before processing any group. It then verifies each plan, session, enrolled roots and journals separately in inventory order. A shared registry outage can block every group using it. The command exits with status 1 if any group fails to complete. Successful entries include the full group `report` with receipt digests and workload outcomes. Check `report.group_ok` separately.

| Status | Meaning |
| --- | --- |
| `recovered` | The coordinator finalized one or more members and verified the group. |
| `verified` | The group was already finalized and verified. |
| `blocked` | A storage or evidence check prevented recovery. |
| `timed_out` | The group exceeded its budget. Some members may have been published. |
| `not_attempted` | The overall deadline expired before the group could start. |

The inventory read and each session have a 30-second limit by default. The 120-second overall limit includes the inventory and every session. If inventory validation times out, no session starts. A session timeout permits the next independent group to proceed within the remaining budget. See [recovery deadlines](#recovery-deadlines) before retrying.

After storage returns or the coordinator is interrupted, repeat the same pinned command. It verifies completed work and resumes outstanding groups without replaying a guest or network request. Each session commits independently. Preserve the returned pins and compare them across attempts.

### Back up retired application runs

Create a backup while all original storage is healthy. Use a fourth persistent filesystem independent of the journal, quarantine and witness volumes. Prepare a private directory owned by the unprivileged operator, mode 0700. Choose a new child directory for each backup. Keep both original storage settings in the environment.

Supply the finalized run directory and independently retained receipt digest for each run. For shared sessions include every admitted member and the saved preview and group plan digest. Repeat `--plan` once per distinct plan. Omit it for individual runs.

```sh
python -m chameleon application backup-runs "$vault/snapshot" \
  --run "$private/alpha/$alpha_run" "$alpha_receipt_sha256" \
  --run "$private/beta/$beta_run" "$beta_receipt_sha256" \
  --plan "$private/reviewed-plan.json" "$group_plan_sha256"
```

Save `backup_sha256` independently of the backup and all three live volumes. It identifies the exact canonical `manifest.json` bytes. The manifest binds source enrollment identities, run IDs, receipt pins, hashes of every journal file and the saved shared plans. Preserve the directory layout and private permissions. The backup includes raw application output, which can contain sensitive data.

Only witnessed roots with no active run, outstanding incident, repair or quarantine qualify. The reader takes the witness and journal leases without reconciling the source. It requires checksummed version 2 records and a verified retirement digest. An interrupted application can qualify after retirement and receipt recovery. Its interrupted result and incomplete service history are preserved. An incomplete roster, unexpected file or staging remnant prevents publication. Each backup is limited to 256 runs, 32 MiB of journal and plan data combined and a 1 MiB manifest.

```sh
python -m chameleon application verify-backup "$vault/snapshot" --sha256 "$backup_sha256"
```

Verification checks every file, receipt, checkpoint and shared roster using the backup alone. It requires no original host, live registry, witness, application, TLS key or hypervisor. Keep at least one independent verified copy and its trusted pin available before retiring media.

### Replicate and audit a backup

Use a different persistent filesystem for each copy. Keep all copies separate from the live journal, quarantine and witness volumes. Prepare a private 0700 parent on each volume and retain the original manifest digest separately. For example, with `vault` and `mirror` pointing to those private directories, run

```sh
python -m chameleon application replicate-backup "$vault/snapshot" \
  "$mirror/snapshot" --sha256 "$backup_sha256"
python -m chameleon application verify-backup "$vault/snapshot" \
  --replica "$mirror/snapshot" --sha256 "$backup_sha256"
```

Replication verifies the entire source, writes a new archive, verifies the staged copy and publishes it without replacing any existing entry. It checks the published copy again. Repeating the command for a matching copy returns `created: false`. If an existing copy fails verification, preserve it for inspection and choose a fresh destination. Replication needs neither live credentials nor access to original journals.

Pass up to 15 `--replica` paths to audit a set. The `verified_copies` array lists successful content checks in argument order, starting with the primary. The `independent` flag requires at least two verified copies and distinct device and filesystem IDs on supported persistent storage for all verified copies. Require both exit status 0 and `ok: true` for the entire set. A missing, unreadable or altered copy or failed separation check yields a degraded report and exit status 1. Invalid arguments or unsafe paths can prevent a report. A successful audit cannot establish physical independence.

### Restore after permanent storage loss

Stop launches and isolate the original controller and disks. Confirm independently that no guest or other writer can still use the failed storage. Choose the intended backup using trusted external records. Matching a digest cannot establish that a backup is the most recent one.

Provision separate persistent filesystems for the replacement journals, quarantine state and witness. Keep the backup on its independent volume. Use private 0700 directories for the two auxiliary locations and for the parent of the new destination. The operator controls physical placement. Two logical filesystems on one drive can fail together.

```sh
export CHAMELEON_STORAGE_STATE=/mnt/new-state/chameleon
export CHAMELEON_STORAGE_WITNESS=/mnt/new-witness/chameleon
python -m chameleon application restore-backup "$vault/snapshot" \
  "$replacement/recovered" --sha256 "$backup_sha256"
```

The command verifies the full backup before creating a destination. It copies the selected evidence into a private staging tree, checks the installed bytes and creates fresh storage bindings for the final paths. It publishes the complete set of roots in one directory rename. A successful response includes each original receipt digest and an `enrollments` map from original storage digests to new ones. Retain the new digests separately.

For automatic fallback, supply the independent copies in preference order on the same invocation.

```sh
python -m chameleon application restore-backup "$vault/snapshot" \
  "$replacement/recovered" --replica "$mirror/snapshot" --sha256 "$backup_sha256" \
  --source-timeout 10 --timeout 120
```

The first complete archive matching the one trusted digest supplies every file. With replicas, `source_index` is 0 for the primary, 1 for the first replica and so on. If no copy verifies, recovery stops before installation. All supplied paths must be disjoint and private. Each accessible backup directory must reside outside the three replacement filesystems. Storage policy failures and errors after selection stop recovery. Resolve those errors before retrying. If a disk disappears during enrollment, another verified copy of the same snapshot can resume the interrupted restore on a later invocation.

Each replacement root is `$replacement/recovered/<original-enrollment-sha256>`. Its run directories retain the original run IDs. The restored `plan-<group-plan-sha256>.json` files are in the top-level destination. Use [individual verification](#verify-a-retained-run) or [session verification](#verify-an-entire-shared-session) with the original receipt pins. Run `application storage-health` on each new root. Update future guest profiles and review their plans before launching.

After an interruption, repeat the same command with the same settings, destination and pin. A verified but unpublished tree named `.restoring-…` can resume enrollment. An earlier interruption during copying can leave an uncommitted `.restore-…` directory. Preserve it for inspection. A retry creates a new copy. An unchanged published destination is checked in place. If any file changed, a new run has since been added or an incident is outstanding, the retry refuses to overwrite the destination.

Restore copies historical evidence only. Original console identities remain part of that evidence. The command never recreates an active journal, launches guests, replays requests, clears old quarantine or reconstructs work after the backup. The replacement roots share one destination filesystem per invocation. Use separate backups and destinations for independent journal failure domains, keeping each shared session together.

### Recovery deadlines

`recover`, `recover-shared`, `recover-groups`, `verify-backup`, `replicate-backup` and `restore-backup` use a single monotonic deadline. `--timeout` defaults to 120 seconds. All timeout options accept whole seconds from 1 to 3600. Choose limits that allow the largest expected archive or session to finish on healthy storage. These commands require a single-threaded Linux operator process with pidfd support. Keep the executable, libraries, current directory and command output on responsive storage.

For a single journal or shared session, the deadline covers the entire CLI reconciliation. If it expires, check for outstanding workers and verify the same run or roster before resuming use. This limit does not apply to automatic reconciliation during guest launch.

For the three backup commands, `--source-timeout` limits each placement check and each complete source read separately. The default is 10 seconds. A short overall deadline can expire before later copies are tried. The deadline applies to staging, enrollment and publication too. Command startup and scheduling delays can add elapsed time.

- An audit records a timed-out copy as unverified. A restore skips that copy and tries the next one under the same pin. `timed_out_sources` lists the affected zero-based indexes when present. An audit that exhausts the overall deadline fails without claiming results for unchecked copies.
- If opening a directory stalls, the controller must still establish filesystem separation through a responsive private parent with no intervening mount. An inconclusive check blocks restore. Keep each archive in a child directory on its own volume.
- Once the controller authorizes a worker to begin installation, an error or timeout ends the operation. No other copy is tried. The final rename may already have happened. Inspect the destination and quarantine state before retrying with the original pin.

Linux can defer process termination until a blocked device responds. A successful restore can include `cleanup_pending: true` when a previous reader has not yet exited. Stop further operations against that volume. Restore device access or isolate the affected controller, confirm the old workers have exited and verify retained evidence before reuse. A timeout provides no proof of device health, worker exit or absence of writes. Repeated invocations can accumulate stuck tasks.

### Resume an interrupted filesystem repair

Before taking a journal volume offline, stop all users of that volume and preserve independent backups and pins. Run the following command for **each** affected root while its original mount and enrollment are still accessible.

```sh
python -m chameleon application begin-repair "$private/runs"
```

Retain the returned `repair_sha256` outside both volumes. A pending record blocks launches, probes and both recovery commands for that root. Repeating `begin-repair` returns the same pin. The operator performs any necessary offline repair separately. After an interruption, confirm that the external repair completed and independently check the unmounted volume before bringing it back. Restore the original identities and compare the retained evidence against the independent pins.

```sh
python -m chameleon application finish-repair "$private/runs" --repair-sha256 "$repair_sha256"
python -m chameleon application recover "$private/runs"
```

For an admitted group, finish every affected root, then use [shared recovery](#recover-an-admitted-session) with the original roster in place of individual recovery. Finishing checks the pin, active directory identity and both filesystems. It atomically moves the intent to a rechecked state that still blocks admission. Repeat with the same pin if the reply was lost. Explicit recovery verifies surviving evidence and rechecks storage before clearing the markers. Repeat recovery after interruption and check all original receipt pins, even when the result is idle. If a required identity or record is lost, keep the volume isolated.

### Recover from storage exhaustion

The runner syncs the empty console before making a run active. Once the guest writer exits, the runner syncs its final console bytes before publishing retirement. If that sync fails, teardown still attempts to record retirement and leaves the run active for recovery. A retirement record establishes cleanup only. Treat the surviving console as potentially incomplete after a storage error.

If publishing a lifecycle or service record fails, teardown can still record retirement. The runner then leaves the journal active for recovery. A failed directory sync can leave a record visible on disk even when the caller received an error. Recovery checks the surviving records before sealing any result.

Keep the run root on its original filesystem and stop new launches there. Check both available blocks and free inodes with `df -h "$private/runs"` and `df -i "$private/runs"`. Restore headroom outside the run journals. Do not delete lifecycle records, console files or leftover staging files to force a retry.

| Failure | Recovery action |
| --- | --- |
| Storage full (`ENOSPC`) | Restore free blocks and inodes on each affected filesystem. |
| Quota exhausted (`EDQUOT`) | Check the operator's block and inode limits even when the volume has free space. |
| Read-only filesystem (`EROFS`) | Determine why the mount became read-only. Recovery requires writable roots, including on an idle retry. Use verification commands to inspect finalized evidence in place. |
| I/O failure (`EIO`) | Preserve the surviving journals and independent pins. Check storage health and compare retained bytes before retrying. A later successful sync cannot prove earlier writes survived. |
| Stale metadata (`ESTALE`) or damaged filesystem (`EUCLEAN`) | Check the original volume, mount and journal identities before attempting explicit recovery. |

The publisher keeps each new staging inode open until installation. Allow one additional descriptor per missing receipt during shared staging. If the descriptor limit prevents pinning the inode, the creator attempts cleanup while its original file handle is still open. On a handled failure the publisher removes only its own unpublished, single-link file if the directory entry still names that inode. A crash or a failed cleanup can leave a private `.writing-*` file. Recovery ignores those files as evidence and retains its bounded directory inventory. An excessive or unexpected inventory requires operator inspection.

Retry `application recover` after storage is available. If a receipt was already installed, recovery checks its contents and synchronizes the directory before finalizing. If the guest retired before a receipt could be installed, recovery can report `cleanup: retired` with `outcome: interrupted`. Keep that distinction even if the console appears complete. When a final rename succeeded but synchronizing the run root failed, retrying synchronizes the root again. An idle result cannot reconstruct a lost receipt pin. Check retained run IDs against independent records before using their results.

If the lock is busy, retry after the current owner exits. An occupied PID, changed boot context without retirement proof, ambiguous journal, legacy active run or unconfirmed final receipt can block recovery. Preserve the complete directory and keep it quarantined until an authorized operator independently confirms retirement. Never signal a process using a saved PID alone. A leftover `.starting-*` directory predates launch and is ignored.

### Test recovery on a disposable filesystem

The [opt-in storage tests](../tests/test_application_exhaustion.py) deliberately consume all available blocks or inodes. Run them only inside an isolated disposable Linux VM with no shared storage. Never point them at a host filesystem or an existing journal. They interrupt a synthetic run before provider dispatch and exercise real journal writes, renames and recovery.

Prepare a fresh mount at `/mnt/chameleon-pressure` inside the VM. Use a 4 MiB tmpfs with 128 inodes or a 24 MiB ext4 loop device with 256 inodes, 4096-byte blocks and `nodelalloc` for synchronous allocation. Keep the loop backing file on disposable guest storage. The mount root must be mode 0700, owned by the unprivileged test account and empty except for ext4's optional `lost+found`. The tests reject root, aliases visible in the mount table, filesystems outside 2–32 MiB or 64–512 inodes, and block sizes other than 4096 bytes.

Run from the checkout as the test account, once per filesystem.

```sh
CHAMELEON_STORAGE_PRESSURE_TEST=1 python3 -B -m unittest discover -s tests -p 'test_application_exhaustion.py' -v
```

Require two passing tests per filesystem. Each must observe `ENOSPC` with the other resource still available, preserve every journal entry through 36 retries, release its own padding and verify an interrupted receipt followed by idle recovery. Skips provide no storage qualification. These checks do not simulate power loss or prove crash durability on other filesystems.

For the shared recovery test, prepare two more empty, independently bounded filesystems at `/mnt/chameleon-blocks` and `/mnt/chameleon-inodes` inside the same disposable VM. Apply the same size, ownership and mount restrictions to each. Never bind two directories from a shared filesystem. Enable both test modes for a three-test run.

```sh
CHAMELEON_STORAGE_PRESSURE_TEST=1 CHAMELEON_SHARED_PRESSURE_TEST=1 \
  python3 -B -m unittest discover -s tests -p 'test_application_exhaustion.py' -v
```

The shared test places synthetic journals on different devices and consumes blocks on one and inodes on the other. Both member orders must report both shortages without changing either journal. Restoring only the blocks must leave the inode shortage visible. Once both filesystems have space, the test verifies the interrupted session and an idle retry.

### Qualify shared recovery on persistent disks

Use the [isolated controller setup](#qualify-recovery-after-a-controller-vm-loses-power) with one fresh preallocated raw disk per member. For example, give each member a 32 MiB ext4 disk with 512 inodes and 4096-byte blocks. Use stable disk identities and verify the controller sees distinct filesystems with the expected limits. Keep the application guests diskless. Use two [independent groups](#test-independent-groups-across-restarts) and preserve plan, run, console and service checkpoint hashes outside the controller.

1. Interrupt HTTPS after the first TLS frame. Stop the controller VM after retirement and before receipt installation. Check the surviving bytes after restart.
2. Exhaust available blocks on one member and inodes on another with bounded disposable padding outside the journals. Try the same group first, then repeat on fresh disks with one affected member per group. Confirm that independent groups with enough space can finish. Restart with the padding still present and check the refusals again.
3. Restore one resource at a time. Verify the surviving TLS prefix and all receipt pins after recovery. Require idle retries and check each unmounted disk read-only.
4. On fresh disks, consume the second member's space after the first receipt is staged. Require a real write failure and confirm neither member advanced. Separately interrupt the second final rename after the first member commits. On retry, the first receipt must keep its digest and only the second member should appear in `recovered`.

### Qualify quota, remount and writeback faults

Repeat the [persistent disk setup](#qualify-shared-recovery-on-persistent-disks) on fresh virtual disks for each fault. Keep all privileged storage operations in the disposable controller VM. Restrict the fault to the second member's dedicated volume. Keep the recovery process unprivileged. Use fixed device identities across boots and confirm the journal mounts are distinct from the controller root.

| Fault | Required observation |
| --- | --- |
| ext4 user quotas | With positive free counters, cap the operator's hard inode limit at current usage. Then test the hard block limit independently. Require `EDQUOT` in each case. |
| Read-only remount | After staging the first receipt, remount the second volume read-only before creating its receipt. Require `EROFS` and refusal on a fresh attempt while the mount stays read-only. |
| Data writeback | Use ext4 with delayed allocation disabled on a guest-only device-mapper linear volume. Locate one allocated data block of the new temporary receipt before file sync. Temporarily map just that block to the error target without flushing it first. Require the actual file sync to return `EIO`. Abort if the extent is ambiguous or the sync succeeds. Restore the linear mapping. |

Check that the affected group's original records still match the independently saved hashes, both journals remain active and no new receipt is installed. Verify the healthy group independently. Restore storage, interrupt the controller VM again and compare the surviving journals after reboot. Recover both affected members, verify their interrupted TLS observations and receipt pins, then require idle retries. Cleanly unmount and check each disk read-only. These trials exercise virtual storage and controlled kernel errors. Physical device faults and silent data corruption require separate qualification.

Exercise two later read-only transitions on fresh disks. Remount one volume after its receipt is installed but before its final directory rename. Then repeat with the remount immediately after that rename while another member is still pending. Recovery checks each root again before releasing its lease. Require refusal in both trials, including a retry while read-only. In the second trial, verify the finalized receipts against their pins while the mount is still read-only. Restore writable storage and reboot. Expect one newly finalized member in the first trial and an idle retry in the second. All installed receipts must retain their original digests.

### Qualify metadata failures and silent changes

Use the same [persistent disk setup](#qualify-shared-recovery-on-persistent-disks). Preserve independent file hashes before the first restart. Within the isolated controller VM, resolve a single allocated directory block of the second member's active journal, synchronize storage, temporarily map only that block to the error target and evict cached directory data. Require a kernel I/O error during recovery. Restore the mapping before checking the original bytes. Abort if the target block cannot be identified uniquely.

On fresh volumes, change one byte in the retired console or one digit in a valid owner record or installed receipt without changing the length. Require refusal on repeated recovery attempts and preserve the damaged bytes until inspected. Restore the exact originals from the test fixture. Check that admission stays blocked, recover the independent group, then restart the controller again. A durable marker must still block admission. Explicitly recover the affected roster, verify each receipt and the interrupted TLS prefix, then repeat for an idle result. Verify that every marker cleared and all surviving input hashes match. Check each unmounted filesystem read-only.

### Qualify independent quarantine and repair

Add a fifth preallocated disk to the [four-journal test](#qualify-shared-recovery-on-persistent-disks) for independent state. Mount the separate state volume persistently and enroll each root. Require two independent application groups and a fresh temporary directory at each boot.

1. Remount one journal read-only before shared recovery. On fresh disks, repeat with a write error on one allocated data block of the health probe during file sync. Require an independent marker, no receipt changes and successful recovery of the unaffected group. Restart the controller with healthy media. Confirm admission still fails until explicit recovery.
2. On new media, create two disposable files outside the journals. Pin a repair with `begin-repair`, power off the controller, confirm the image is detached and preserve the original hashes. Use an isolated test image with known link-count errors restricted to those two files. Interrupt the offline checker at its second correction. Confirm outstanding errors with a read-only check, complete the repair, verify both files and require a clean read-only check before reboot.
3. Confirm the pending repair still blocks both individual and shared recovery. Reject a mismatched pin, repeat the correct finish and restart before explicit recovery. Repeat on fresh disks with a cut after the last journal rename but before clearing the rechecked marker. Verify all original journal hashes, the recovered receipt pins, idle retries and final admission.

### Qualify simultaneous disk loss

Add a sixth preallocated disk to the [independent quarantine setup](#qualify-independent-quarantine-and-repair) for witness records. Use a disposable controller with no network interfaces. Keep the recovery inventory and reviewed plans on an unaffected volume. Enroll an additional idle root on the journal volume selected for failure. Run two admitted groups and preserve one interrupted HTTPS exchange. Save independent hashes and cut power to the controller after guest retirement.

1. Inside the disposable controller, replace the complete journal device mapping with an error target. Verify direct read failures at the beginning, middle and end of the virtual disk, then confirm a filesystem read fails. A health check on the idle root must leave a new incident. Require the affected group to block and the independent group to recover.
2. On fresh disks, fail the complete journal and quarantine devices together. Repeat on another set by omitting both virtual disks at boot. Require both groups to block, the witness to persist and all original journal bytes to survive. Never apply test mappings to host disks.
3. Restart with the original devices and fresh temporary storage. Verify continued refusal, check the idle root independently and confirm its incident. Recover the same pinned inventory twice. Repeat with a power cut between group completions. Require the completed group to verify, the second group to recover and the next pass to verify both.
4. Compare the original cut-point hashes, final receipts and all three enrollment copies. Verify the interrupted TLS observation separately from the completed workload. Check each unmounted test image read-only.

### Qualify replacement of failed storage

Add a seventh private disk to the [simultaneous disk loss setup](#qualify-simultaneous-disk-loss). Use it exclusively for the backup and test checkpoints. Retain the checkpoint digests outside the controller. Finalize and back up two admitted sessions, including a retired run interrupted during HTTPS. Verify every receipt and save all original hashes.

1. Fail a complete journal device inside the disposable controller. Repeat with all journal, quarantine and witness devices returning I/O errors together. Require direct device reads and filesystem reads to fail, admission to block and independent backup verification to succeed.
2. Power off and detach the failed images permanently for the trial. Preserve their hashes. Attach fresh empty disks with distinct filesystem identities. For total loss, supply no original journal, saved plan, quarantine or witness media during restore.
3. Reject an incorrect pin and an equal-length change to a copied TLS checkpoint before publishing any destination. Restore the intact backup. On a fresh trial interrupt power between the first registry and witness writes. Confirm the destination remains unpublished and a retry resumes the same enrollment.
4. Verify the original receipt pins, exact journal bytes, TLS history, new enrollment identities and idle health checks. Retry the restore without changing evidence. Check every final unmounted filesystem read-only and confirm the detached source images remain unchanged.

To qualify fallback, add an eighth independent disk, replicate the snapshot and audit both copies. Refuse a replica on the same filesystem as the primary. Repeat the total-loss trial with the primary backup also returning I/O errors. Require a degraded audit and a successful restore from the surviving copy after detaching all failed images. Repeat with a corrupted TLS checkpoint on the primary, then with primary loss between registry and witness writes. Require `source_index` 1, identical evidence and fresh, consistent bindings. Test a supplied copy on each writable recovery volume and require rejection before staging.

### Qualify stalled storage

Use the same disposable controller and private test disks. Suspend only a dedicated virtual device inside the controller. Hold it until the command returns, with a separate outer watchdog to retire the VM if supervision fails. Observe blocked kernel I/O and confirm the device is still suspended at the time of the result.

1. Stall one group's journal during coordinated recovery. Require a timeout for that group and verified recovery for an independent session.
2. Test a primary backup with cold directory caches and then a cached directory with uncached evidence. Audit both copies and restore while the primary remains stalled. Also stall only the unused copy and verify primary selection.
3. Stall all supplied archives. Require failure before staging or enrollment. Separately stall the replacement disk during publication and require an explicit uncertain outcome without a second installation.
4. Resume the devices and verify worker retirement. Retry under the same pins. Compare every recovered journal, receipt, plan and enrollment against independent evidence and check the unmounted filesystems read-only.

### Qualify recovery after a controller VM loses power

Use a disposable controller VM with no network adapters or shared directories. Give it a fresh, private journal disk for each trial. For example, use a preallocated 64 MiB raw image with ext4, direct host I/O and flushes enabled. Boot the controller from trusted read-only inputs and mount only that disk as persistent state. Keep its device number stable across boots because the console lease includes both device and inode. The nested [application guest](#run-one-reviewed-application) must still pass the normal diskless, zero-NIC admission checks.

Use the reviewed example and pause the test controller at one boundary per trial. Record the boot ID, run ID, hashes of installed lifecycle records and any installed receipt digest outside the VM. Keep this test instrumentation separate from the production runner. Abruptly terminate only the disposable controller VM without a guest shutdown or an extra sync. Boot a fresh controller on the same disk. Confirm a new boot ID and check the recorded identities before recovery.

| Cut point | Required result after restart |
| --- | --- |
| Active directory synced, before dispatch | Recover as `interrupted` with cleanup `not-started`. |
| Resume recorded, no retirement | A changed boot prevents proof of guard absence. Repeated recovery must leave the active journal quarantined and unchanged. |
| Retirement recorded, before receipt | Preserve surviving console bytes and record `interrupted` with cleanup `retired`. Never infer success from the console. |
| Receipt staged, before installation | Ignore the staged receipt. Cut power again after the recovery receipt is synced. A third boot must preserve the recovery receipt and its digest. |
| Receipt installed and directory synced | Finalize the same receipt with its original digest. |
| Final rename before parent sync | Either name may survive. Require exactly one matching directory and verify its pinned receipt after recovery. |
| Successful command returned | Recovery must be idle and the retained run must verify against the original pin. |

After each successful recovery, repeat it to check for an idle result. Verify the run, export and verify complete traces, and check that interrupted attempts cannot produce completed traces. Shut down the recovery VM, then check the unmounted image read-only. Preserve failed cases for investigation. Never clear quarantine by editing a journal or accepting a PID from another boot.

The [regression tests](../tests/test_application_recovery.py) exercise interruption and replay logic with a simulated provider. A VM cut additionally discards the controller's in-memory filesystem state. Neither test establishes durability against a physical drive losing acknowledged writes or a host power failure.

## Compare application traces

Create a separate private directory once. Export each run using its own independently retained receipt digest. Export reads only the journal. It never boots a guest or reopens the application.

```sh
mkdir -m 700 "$private/evidence"
python -m chameleon application export-trace "$private/runs/$RUN" "$private/evidence" \
  --receipt-sha256 "$RECEIPT"
```

Keep the returned `manifest_sha256` separately. The experiment ID equals the run ID. Each bundle includes the plan, start and lifecycle records, receipt and console. These contain sensitive host identifiers, filenames and application output. Keep them on private storage outside the repository. Export refuses to replace an existing bundle. After a storage failure preserve any incomplete directory and retry in a separate evidence root.

Export requires a retired run with a version two receipt, a console trace from version two through seven, a consistent controller timeline and an observed exit or signal. Versions four and five additionally require clean closure of the simulator channel. Versions six and seven require a matching Blackout input acknowledgement. Version seven also requires an explicit fork inventory. A nonzero exit or signal yields a failed experiment whose observations are still available. Timeout, supervisor error, cancellation, interruption and legacy result-only records remain available through `verify-run`. They cannot establish a comparable trace.

After exporting two baselines and a candidate with the same profile, application, supervisor, boot image and host boot, set `BASE1`, `BASE2` and `CANDIDATE` to the corresponding run IDs. Use a new path for the report.

```sh
python -m chameleon compare "$private/evidence" --baseline "$BASE1" "$BASE2" \
  --candidate "$CANDIDATE" > "$private/comparison.json"
python -m chameleon verify-report "$private/comparison.json" "$private/evidence"
```

The report matches the supervised process across guest PID changes. It shows file activity by exact path. Collectors 2 through 6 also report per-run CPU nanoseconds and peak resident bytes. Collector 7 tracks inherited child lineage and omits resource samples. The original single-process example should yield process start and exit, three file events and one resource sample. File coverage is optional and reported separately. Missing observations remain indeterminate because the guest monotonic clocks lack a common controller window. [Comparison rules](COMPARISON.md)

### Compare behavior across worlds

Use two independent `--world ghost-internet` runs as baselines, then select one `--world broken-internet` run as the candidate. Export each receipt and use the same comparison commands above. Repeat the comparison with an explicit `--world blackout` candidate. Runs within each cohort must use one world. Version two Blackout bundles remain comparable with each other.

The `application_responses` section groups observed responses by DNS question or HTTP request. For the example, Ghost returns DNS code 0 and HTTP 200. Broken returns DNS code 3 and HTTP 503. The request for `/` uses the literal loopback address, so it can succeed as an exchange even when the DNS lookup fails. Blackout has no listener. An empty side sets `observed_codes_differ` to `null`. Each observed code links to a console record per run. Check the file findings separately to see how the application reacted.

The supervisor records up to eight exchanges. The query and response share a raw line and a guest timestamp taken after the reply was sent. The record describes one supported service exchange. It cannot establish packet-level behavior or client receipt. Unsupported, unfinished or excess requests mark service coverage partial. The helper can continue serving after recording stops. The process result and file coverage remain separate.

Open the verified comparison in the workspace or [export a private HTML report](COMPARISON.md#export-a-verified-html-comparison) to inspect **Guest service responses** alongside the findings and raw references.
