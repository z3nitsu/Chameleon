# Prepare AppArmor confinement for the native QEMU lab

Use an exclusively controlled x86-64 Linux lab and a dedicated unprivileged account in the enrolled loopback-only network namespace. This guide uses Ubuntu's tools and package layout as the reference for the diskless native provider used by the UDP and shared DNS studies. [Host requirements](ENVIRONMENT.md#live-linux-deployments) · [Native lab prerequisites](INSTALL.md#native-udp-peer-probe) · [Launch and recovery boundary](THREAT_MODEL.md#admission-and-negative-controls)

## Review the policy and its inputs

Use a dedicated named, default-deny enforcing profile. The current launcher requires the controller, Python exec guard, and paused QEMU threads to carry the same label. Grant `ix` for the exact reviewed Python interpreter and QEMU executable to inherit that label. AppArmor mediates the resolved executable path even when the guard executes from a held descriptor. Use one account and profile exclusively for this lab. The guard and emulator share the profile's permissions, including any access granted for controller state. The provider separately pins the executable, boot artifacts, process generation, and inherited channels. [AppArmor execute modes](https://manpages.ubuntu.com/manpages/resolute/man5/apparmor.d.5.html) · [Linux exec mediation](https://github.com/torvalds/linux/blob/v7.0/security/apparmor/domain.c#L636-L650) · [Native launcher](../chameleon/qemu_native_launcher.py)

- Limit file permissions to the enrolled runtime and libraries, read-only boot files, private state and rollback journal, serial and evidence paths, the KVM device, and the procfs and sysfs observations used by the launcher. Keep the reviewed policy free of broad abstractions, capability grants, unconfined execution or fallback transitions, and `default_allow`, complain, or debug modes. Review those flags in the source because AppArmor can display `default_allow` as `enforce`. Check that profile resource limits permit the enrolled serial limit and descriptor budget. [AppArmor profile modes, file rules, and limits](https://manpages.ubuntu.com/manpages/resolute/man5/apparmor.d.5.html)
- On Linux kernels that export the nsfs device through `fstatfs`, the native controller holds namespace references as `O_PATH` descriptors. It verifies the namespace device from nsfs, the inode and descriptor flags from the caller's procfs `fdinfo`, and the type from the descriptor's procfs link. Permit these scoped procfs observations. The policy can keep AppArmor's default disconnected-path handling. Older kernels that return a zero device ID still require a readable namespace descriptor and a type ioctl. [Linux namespace filesystem](https://github.com/torvalds/linux/blob/v7.0/fs/nsfs.c) · [Linux fdinfo fields](https://github.com/torvalds/linux/blob/v7.0/fs/proc/fd.c#L21-L66) · [Namespace checks](../chameleon/host_link_identity.py)
- On Ubuntu 26.04.1, the exclusive `flock` requires AppArmor write permission on the enrolled state directory in addition to its lock rule. Scope both to the exact directory. The controller also reads the probe child's process-level `attr/apparmor/current`. Allow that owner-scoped read in addition to the thread-level label checks. [Native state lease](../chameleon/qemu_native_state.py) · [Owned transport probe](../chameleon/qemu_transport_preflight.py)
- Permit directory inspection and read access to the three files in the enrolled firmware directory. Keep other QEMU ROM directories outside the profile's read permissions. QEMU tries a relative ROM name in its working directory before searching data directories. The guard enters the verified directory before exec, and the launcher passes that directory in `-L`. Keep the original directory and ROM files stable while the lab lease is held. [Firmware enrollment](INSTALL.md#enroll-qemu-firmware) · [QEMU firmware lookup](https://github.com/qemu/qemu/blob/v11.0.0/system/datadir.c#L31-L98)
- Limit stream IPC to anonymous Unix socketpairs and the dedicated peer label. Both endpoints inherit the creator's label. The controller also needs raw netlink for its fixed route and socket-diag queries. The documented netlink rule accepts the socket family and type, so Chameleon checks the exact query scope and the loopback-only namespace separately. [AppArmor socket rules](https://manpages.ubuntu.com/manpages/resolute/man5/apparmor.d.5.html) · [Linux socketpair labeling](https://github.com/torvalds/linux/blob/v7.0/security/apparmor/lsm.c#L1227-L1251)
- Scope ptrace mediation to the same peer label. `KCMP_FILE` uses `read` and `readby`, while `pidfd_getfd` uses `trace` and `tracedby` and checks descriptor receipt. The controller independently restricts its calls to enrolled child descriptors. Review same-label `kill` send and receive for both pidfd cleanup and the guard's parent-death signal. Keep DAC, Yama, and other LSM constraints in effect. [Linux ptrace mediation](https://github.com/torvalds/linux/blob/v7.0/security/apparmor/lsm.c#L117-L133) · [Descriptor checks](https://github.com/torvalds/linux/blob/v7.0/kernel/pid.c#L821-L872) · [Parent-death delivery](https://github.com/torvalds/linux/blob/v7.0/kernel/exit.c#L671-L680) · [Linux Yama](https://docs.kernel.org/admin-guide/LSM/Yama.html)
- Permit the installed QEMU build's vCPU wakeup signal within the dedicated profile. QEMU 10.2.1 uses `SIGUSR1` for `cpus_kick_thread`, including during paused startup. Review the same-label send and receive rules when qualifying a different build. [QEMU vCPU wakeup](https://github.com/qemu/qemu/blob/v10.2.1/system/cpus.c#L455-L469) · [QEMU signal definition](https://github.com/qemu/qemu/blob/v10.2.1/include/qemu/main-loop.h#L26-L31)

## Compile without loading

Record the target kernel release and export its feature ABI with `aa-features-abi --extract --stdout`. Use a reviewed policy ABI explicitly declared in the profile and pin its bytes separately from the target kernel ABI. Keep the reviewed source and every include in a private staging tree. Use an explicit reviewed parser config so system defaults cannot change include resolution or compilation. [Feature ABI tool](https://apparmor.net/man/5.0/aa-features-abi/) · [Policy feature ABI](https://manpages.ubuntu.com/manpages/resolute/man5/apparmor.d.5.html)

With the operator-supplied paths set, compile to a new private file as an unprivileged account.

```sh
(
  umask 077
  set -C
  LC_ALL=C apparmor_parser --config-file "$PARSER_CONFIG" \
    --skip-kernel-load --skip-cache --jobs=0 \
    --kernel-features "$TARGET_ABI" \
    --warn=rule-not-enforced --Werror --stdout "$PROFILE_SOURCE" > "$COMPILED_POLICY"
)
```

Use separate runs with the same parser config, kernel ABI, and no-load and no-cache options. Check `--names` for the exact profile name and retain `--preprocess` output for review of the resolved includes. Keep the parser version and digest, command-line options, diagnostics, and SHA-256 for the source, parser config, include files, both ABIs, flattened source, and compiled binary. Compile again to a fresh output and check its digest. Review any incompatibility before approving the binary. [Ubuntu parser manual](https://manpages.ubuntu.com/manpages/resolute/man8/apparmor_parser.8.html)

## Qualify the enrolled host separately

Run `chameleon network check-kvm` from the unprivileged KVM account to check the existing sysfs registration, device access, and system API version. The report covers the current account and scope before any VM is created. The checkout also exercises this check with `CHAMELEON_NATIVE_KVM_API_TEST=1 python3 -B -m unittest discover -s tests -p test_qemu_kvm.py -v`. Use the remaining checks from the exact enrolled scope before native launch.

After separate installation authorization, the lab operator loads the exact reviewed policy. Where the kernel exposes the enrolled profile's `raw_data` or `raw_sha256`, compare the export with the policy payload that the parser sends to the kernel. AppArmor 5.0.2 on Ubuntu can wrap `--stdout` output in a compressed container. Record both the container digest and the decoded policy digest when that format is used. If export is unavailable, record that limit with the operator's installation record. Exclude policy replacements during qualification and runs. [Linux policy export](https://github.com/torvalds/linux/blob/v7.0/security/apparmor/apparmorfs.c#L1357-L1404) · [Linux load hash](https://github.com/torvalds/linux/blob/v7.0/security/apparmor/policy_unpack.c#L1655-L1685)

Start the controller as the unprivileged lab account and verify that `/proc/thread-self/attr/apparmor/current` reports the exact enrolled `NAME (enforce)` label from inside the controller process. Ubuntu can stack the profile with `unconfined` when an unprivileged process requests it with `aa-exec`. Keep the system restriction enabled. One way to obtain the exact label is to use an executable attachment at a dedicated, reviewed, root-owned Python entry point and invoke it as the lab account. Scope the attachment to that path and test both the controller label and inheritance by the guard interpreter. [AppArmor attachment and transitions](https://manpages.ubuntu.com/manpages/resolute/man5/apparmor.d.5.html) · [Ubuntu unprivileged profile restriction](https://discourse.ubuntu.com/t/understanding-apparmor-user-namespace-restriction/58007)

From the enrolled account, namespaces, and profile, run `chameleon network check-unix-diag` to check availability. The standalone `chameleon network check-native-transports --operator-authorized` uses one inert child and an anonymous Unix stream pair to verify reciprocal `SOCK_DIAG` and confirm with `pidfd_getfd` and `KCMP_FILE` that the sampled descriptor refers to the child's socket. Its JSON identifies the stage if an observation fails.

Each native readiness check, paused qualification, and fixture run performs this private transport check once during preparation, before any journal reservation. The launcher checks the enrolled enforcing AppArmor label on the controller thread and the probe child around the observations. A transport refusal blocks preparation and reports the operation in `failed_stage`. Use `chameleon network check-dns-frontend-study` or `chameleon network check-udp-probe-batch` with `--lab "$LAB" --operator-authorized` for the matching study. Paused admission still verifies each live QEMU attachment. Retirement and recovery continue to verify the original guests independently. Record the results for the exact deployment. [Native host checks](INSTALL.md#native-udp-peer-probe) · [Shared DNS procedure](WORLDS.md#run-and-retain-a-shared-dns-study) · [Concurrent UDP procedure](WORLDS.md#qualify-concurrent-native-udp-environments)

Before enrolling `qemu_version` and the executable digest, record the version reported by the reviewed installed QEMU binary. Packages built from the same QEMU version can advertise different accelerators and machine types. Native readiness and launch preparation run bounded, guarded `--version`, `-accel help`, and `-machine help` probes against the same pinned executable before reserving a run. All three use `-no-user-config`. The build must list `kvm` and a non-alias entry for the exact versioned machine. The reviewed mappings are QEMU 11.0.0 to `pc-q35-11.0` and QEMU 10.2.1 to `pc-q35-10.2`. Each probe receives only the executable and private gate and output channels. [QEMU 10.2.1 help handling](https://github.com/qemu/qemu/blob/v10.2.1/system/vl.c#L3215-L3246) · [QEMU 11.0.0 help handling](https://github.com/qemu/qemu/blob/v11.0.0/system/vl.c#L3211-L3244)

The build probes check advertised support. `check-kvm` checks access to `/dev/kvm` and the kernel API. The paused qualification observes startup and enrolled attachments on live QEMU processes. Guest execution and containment require their live qualification checks. During qualification, a `failed_stage` of `launch-preparation`, `guard-startup`, `qemu-startup`, or `qmp-admission` identifies where the original start failed. The journal still determines whether the run needs recovery. [Native journal status](RESEARCH.md#native-qemu-run-journals)

### Use the readiness enrollment in qualification

Successful native readiness reports include `enrollment_sha256`. The digest binds the selected enrollment, including the host boot and namespace, journal, QEMU policy and firmware, topology, and each guest's boot and console pins. Preserve the report with the private lab record. For example, save a UDP batch readiness report to a new private path.

```sh
(umask 077; set -C; chameleon network check-udp-probe-batch --lab "$LAB" --operator-authorized > "$READINESS")
```

Pass its digest to the paused or full qualification. A malformed or mismatched pin is refused before run reservation or guest startup.

```sh
ENROLLMENT_SHA256=$(python3 -c 'import json, sys; print(json.load(sys.stdin)["enrollment_sha256"])' < "$READINESS") &&
chameleon network qualify-udp-probe-batch-paused --lab "$LAB" --operator-authorized \
  --enrollment-sha256 "$ENROLLMENT_SHA256"
```

The single UDP probe and the DNS and isolation studies use the same option with their matching readiness command. Version 2 paused receipts for the batch, DNS, and isolation studies carry the same digest in `paused_observation.enrollment_sha256`. The readiness report describes launch prerequisites with `live_containment_verified: false`. Use the live qualification results to assess startup, traffic, and retirement. [Retained paused receipts](WORLDS.md#verify-a-retained-native-paused-receipt)

### Verify interruption recovery

The UDP resume interruption check runs the worker under the enrolled profile and sends SIGKILL only to that owned controller. The profile must permit the supervisor's signal to its worker and Linux parent-death signal delivery to QEMU. A trusted system reaper must reap the orphaned QEMU children. Recovery waits within a bounded deadline for exact kernel absence of the original PIDs. A still-visible PID keeps recovery pending. [UDP recovery qualification](WORLDS.md#qualify-recovery-after-controller-death)

The Linux exec-guard regression runs the real shim with an inert child and verifies kernel parent-death delivery after descriptor-based exec. It checks the adopted child's exit status after signaling only its owned controller. Run it with `python -B -m unittest discover -s tests -p 'test_qemu_exec_guard*.py'` on unprivileged x86-64 Linux. Qualify the enrolled QEMU process and AppArmor policy separately.
