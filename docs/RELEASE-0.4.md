# Chameleon 0.4.0

Chameleon 0.4.0 extends Linux application studies to two additional library combinations, controlled input, short writable workloads and one forked child. The [deployment checks](ROADMAP.md#v04-linux-applications) apply to each guest kernel, provider and reviewed program.

## Choose a runtime and an input policy

The guest profile's `schema_version` selects the executable layout. The optional `inputs.version` selects a separate policy for a single Blackout run. For example, the arithmetic study below uses profile 3 and input version 2.

| Profile | Declared dependencies of the program |
| --- | --- |
| 1 | Static executable |
| 2 | [libc](APPLICATIONS.md#pinned-glibc-runtime) |
| 3 | [libc and libm](APPLICATIONS.md#pinned-math-library) |
| 4 | [libc and libbz2](APPLICATIONS.md#pinned-bzip2-library) |

Supply the matching loader and libraries for dynamic programs. No third-party program or runtime is bundled. An accepted ELF declaration cannot prove ABI compatibility. Verify actual output and exit status in the guest.

## Reproduce the arithmetic study

1. [Install and verify](INSTALL.md#install-and-verify) the desired wheel outside the checkout. For a [source archive](INSTALL.md#prepare-a-source-archive) use `CHAMELEON_VERSION=0.4.0`. Keep the two wheel variants in separate directories. They have identical filenames and different digests.
2. [Check the Linux host](APPLICATIONS.md#check-the-application-host) and [build the supervisor](APPLICATIONS.md#prepare-a-guest-profile) with the matching headers. Review a distribution build of `mawk`, import it and enroll the exact loader, libc and libm. Keep all private inputs and journals outside the source tree.
3. Add the [standard input example](APPLICATIONS.md#supply-standard-input) to the profile. Follow the [application commands](APPLICATIONS.md#run-one-reviewed-application) with `--world blackout` on both plan and run. Check the input, runtime and boot image digests before authorizing one launch. A missing library or digest mismatch must stop planning.
4. Verify the receipt, retirement and output. The expected sum of 15 and 27 is 42. Expect `34320a` in `output_hex`. The input acknowledgement establishes what the supervisor received. The output checks the program's response. Repeat with an unchanged profile to [compare traces](APPLICATIONS.md#compare-application-traces).

## Upgrade and limits

When returning to [Fixture profiles](RESEARCH.md), wait for both inventories to reload. The workspace clears cached rows on leaving the comparison mode and restores a selection only when its run ID and manifest digest still match.

Keep previous profiles, installations, raw records and trusted digests. Use a fresh private run root and replan when changing the supervisor, inputs or runtime. Omit `inputs` to keep the previous argument, environment, scratch and deadline defaults. Shared services and campaigns require this omission.

[Arguments and environment](APPLICATIONS.md#pass-reviewed-arguments-and-environment-values) and standard input are recoverable from the raw console. Keep secrets out. [Writable scratch](APPLICATIONS.md#allow-bounded-scratch-files) allows 16 KiB per file on a private, temporary mount. [Longer runs](APPLICATIONS.md#extend-the-blackout-deadline) extend the wall deadline from three to ten seconds. CPU and output limits still apply.

The [fork example](APPLICATIONS.md#observe-one-forked-child) should produce a child exit of 7, a successful parent and three file events. Compare process lineage across repeated runs and inspect the raw fork and reap records. The collector cannot assign files to a particular writer or separate the parent's resource use from its child's. An incomplete lifecycle blocks trace export. Preserve the partial records and verify cleanup separately. General process trees, arbitrary library resolution and Windows guest execution remain outside this version.

## Tested configurations

The Linux deployment checks covered Ubuntu 26.04.1 with Linux 7.0.0-44, nested AMD KVM and separate QEMU 10.2.1 and 11.0.0 deployments. They included both library profiles, standalone and shared campaigns, interruption and recovery. The Windows checks covered installation and offline review in Chrome. Qualify other CPU families, kernel builds, runtime packages and hypervisor configurations independently. See [supported environments](ENVIRONMENT.md) for the provider boundaries.
