# Chameleon 0.2.0rc1

This candidate adds a controlled application workflow for comparing reviewed static Linux programs across isolated environments. It is intended for evaluation with the supplied harmless fixtures. The public stable release remains v0.1.0.

## Start with the candidate

Use Python 3.12 or later. Set `CHAMELEON_VERSION=0.2.0rc1` for the [source archive instructions](INSTALL.md#prepare-a-source-archive). The core and workspace wheels share a distribution name and filename. Keep them in separate directories and use the digest for the selected variant. The workspace includes the browser assets. Install one variant in a new environment with [pinned installation verification](INSTALL.md#install-and-verify).

Run `chameleon application check-host` as the intended operator. The [provider check](APPLICATIONS.md#check-the-application-host) additionally requires a trusted executable digest and the exact version. Run the [deployment checks](ROADMAP.md#qualify-an-application-deployment) before collecting research results. A successful diagnostic grants no permission to start a guest.

## Changes for researchers

- [Inspect and retain](APPLICATIONS.md#inspect-a-file) a digest-pinned application. Review its guest plan before explicitly authorizing a disposable KVM run. The application runs unprivileged in the guest. The host verifies the device inventory and isolation before first start.
- [Compare application traces](APPLICATIONS.md#compare-application-traces) across Blackout, Ghost Internet and Broken Internet. Repeat baselines and verify comparisons against the retained evidence.
- [Share simulated DNS, HTTP and HTTPS](APPLICATIONS.md#shared-services-for-isolated-guests) across a roster of isolated guests. Apply independent response or guest packet shaping. Preserve the group plan, session and each member's receipt.
- [Recover interrupted journals](APPLICATIONS.md#recover-after-interruption), check storage health and verify backups. Rehearse recovery with the enrolled storage layout. A verified interrupted receipt remains an unsuccessful run.

## Deployment limits

Application execution requires native x86-64 Linux, KVM, an unprivileged controller with libseccomp, trusted boot artifacts and a reviewed QEMU 10.2.1 or 11.0.0 binary. Other platforms can use the portable analysis tools. Qualify each physical deployment independently. A successful test on a nested guest covers only its exposed CPU, kernel, runtime and resource limits.

The application provider has no external network or general guest-to-guest routing. Shared services expose fixed simulated endpoints. Protect private keys, application output, traces, receipts and recovery records outside the repository. Review the [trust boundaries](THREAT_MODEL.md#assets-and-trust-boundaries) before use.
