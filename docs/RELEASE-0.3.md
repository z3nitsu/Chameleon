# Chameleon 0.3.0

Chameleon 0.3.0 adds repeated application campaigns and offline report reconstruction. For a first study, use the [world fixture](APPLICATIONS.md#isolated-application-worlds) and compare three Ghost Internet runs with three Broken Internet runs. Expect HTTP 200 and 503 respectively. Verify the response codes in the original records, including the number of runs that actually returned a response. The broken condition changes DNS as well, so this comparison cannot isolate the effect of DNS alone.

## From a reviewed program to a comparison

1. [Install and verify](INSTALL.md#install-and-verify) one variant in a clean Python 3.12 or newer environment. For a [source archive](INSTALL.md#prepare-a-source-archive) use `CHAMELEON_VERSION=0.3.0`. The core and workspace wheels have the same filename. Keep them in separate directories and verify the corresponding wheel digest. Use the workspace variant for browser inspection. [Keep the verified installation](INSTALL.md#keep-a-verified-installation) with `--install-venv`.
2. On a dedicated Linux controller, [check the host](APPLICATIONS.md#check-the-application-host) and [prepare a profile](APPLICATIONS.md#prepare-a-guest-profile). After building the fixture, leave the checkout. For all qualification commands use the retained environment's `chameleon` executable in place of `python -m chameleon`. Inspect, import and verify the fixture. Record the program, supervisor, kernel, firmware and QEMU digests. Use a separate private directory for each run root.
3. [Design a schedule](APPLICATIONS.md#use-a-workspace-schedule) or use the [standalone CLI](APPLICATIONS.md#run-a-comparison-campaign) with `--worlds ghost-internet,broken-internet --repeat 3`. Review the actual plan and save its digest independently. Only the explicit CLI authorization starts guests. Keep an independent [export receipt](APPLICATIONS.md#keep-a-separate-export-receipt).
4. Save the final campaign digest and verify the index, JSON comparisons and HTML reports. In [Campaigns](RESEARCH.md#campaigns), select a comparison and follow a finding to the original bytes. An eligible run can export a replay plan pinned to its manifest. This prepares one run and grants no execution permission.
5. For [shared sessions](APPLICATIONS.md#run-a-shared-service-campaign), keep one machine unchanged and vary the other. Use separate campaigns for response and packet shaping. Report each machine against its own baseline. Check [TLS starts and dropped replies](APPLICATIONS.md#interpret-shaping-and-tls) before interpreting a missing observation.

## Upgrade from 0.2

- Keep the previous environment, profiles, sealed evidence, original manifests and trusted digests. Create a new environment and use fresh output directories. Do not edit old receipts or combine independently collected runs into a campaign.
- Static applications retain the version 1 profile. Version 2 adds a [pinned glibc runtime](APPLICATIONS.md#pinned-glibc-runtime) for restricted dynamically linked x86-64 executables with a single libc dependency. Pin the loader and libc independently. Changing the program or runtime requires a new review.
- A schedule describes conditions. The reviewed plan binds the installed guest inputs. Save the new plan digest for each change and verify [campaign capacity](APPLICATIONS.md#coordinate-independent-groups) under the same account and temporary filesystem as competing controllers.

## Interrupted studies

[Diagnose incomplete campaigns](APPLICATIONS.md#diagnose-an-interrupted-campaign) before reusing any run root. Confirm guest retirement and recover pending journals. A verified interruption remains an unsuccessful observation. Preserve partial files. [Rebuild missing reports](APPLICATIONS.md#rebuild-missing-campaign-reports) only from complete, verified exports into an empty destination. On the original filesystem check the volume and inventory digest. For an independent file restore, verify the portable report set against its trusted digest and check unfinished bytes separately.

## Qualification scope

The [application campaign gates](ROADMAP.md#v03-application-campaigns) require repeated static and pinned runtime controls, machine-specific shared comparisons, verified cleanup and refusal of inconsistent evidence. Check both QEMU 10.2.1 and 11.0.0 on the [reference Linux deployment](ENVIRONMENT.md#live-linux-deployments). Reproduce the install, browser inspection and export checks on the exact installed version before relying on results. A local check of the Windows workspace covers offline review only.

The application provider uses diskless guests with no network adapters. Shared services implement a fixed request set through private channels. This version does not provide general network access, arbitrary distribution packages or Windows guest execution. The [recovery procedure](APPLICATIONS.md#interrupt-journal-replay-and-verify-an-independent-restore) covers disposable virtual storage. Qualify physical storage and other host configurations separately.
