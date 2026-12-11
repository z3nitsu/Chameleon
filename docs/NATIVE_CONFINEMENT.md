# Prepare AppArmor confinement for the native QEMU lab

Use an exclusively controlled Ubuntu x86-64 lab and a dedicated unprivileged account in the enrolled loopback-only network namespace. This guide covers the diskless native provider used by the UDP and shared DNS studies. [Native lab prerequisites](INSTALL.md#native-udp-peer-probe) · [Launch and recovery boundary](THREAT_MODEL.md#admission-and-negative-controls)

## Review the policy and its inputs

Use a dedicated named, default-deny enforcing profile. The current launcher requires the controller, Python exec guard, and paused QEMU threads to carry the same label. Grant `ix` for the exact reviewed Python interpreter and QEMU executable to inherit that label. AppArmor mediates the resolved executable path even when the guard executes from a held descriptor. Use one account and profile exclusively for this lab. The guard and emulator share the profile's permissions, including any access granted for controller state. The provider separately pins the executable, boot artifacts, process generation, and inherited channels. [AppArmor execute modes](https://manpages.ubuntu.com/manpages/resolute/man5/apparmor.d.5.html) · [Linux exec mediation](https://github.com/torvalds/linux/blob/v7.0/security/apparmor/domain.c#L636-L650) · [Native launcher](../chameleon/qemu_native_launcher.py)

- Limit file permissions to the enrolled runtime and libraries, read-only boot files, private state and rollback journal, serial and evidence paths, the KVM device, and the procfs and sysfs observations used by the launcher. Keep the reviewed policy free of broad abstractions, capability grants, unconfined execution or fallback transitions, and `default_allow`, complain, or debug modes. Review those flags in the source because AppArmor can display `default_allow` as `enforce`. Check that profile resource limits permit the enrolled serial limit and descriptor budget. [AppArmor profile modes, file rules, and limits](https://manpages.ubuntu.com/manpages/resolute/man5/apparmor.d.5.html)
- Permit directory inspection and read access to the three files in the enrolled firmware directory. Keep other QEMU ROM directories outside the profile's read permissions. QEMU tries a relative ROM name in its working directory before searching data directories. The guard enters the verified directory before exec, and the launcher passes that directory in `-L`. Keep the original directory and ROM files stable while the lab lease is held. [Firmware enrollment](INSTALL.md#enroll-qemu-firmware) · [QEMU firmware lookup](https://github.com/qemu/qemu/blob/v11.0.0/system/datadir.c#L31-L98)
- Limit stream IPC to anonymous Unix socketpairs and the dedicated peer label. Both endpoints inherit the creator's label. The controller also needs raw netlink for its fixed route and socket-diag queries. The documented netlink rule accepts the socket family and type, so Chameleon checks the exact query scope and the loopback-only namespace separately. [AppArmor socket rules](https://manpages.ubuntu.com/manpages/resolute/man5/apparmor.d.5.html) · [Linux socketpair labeling](https://github.com/torvalds/linux/blob/v7.0/security/apparmor/lsm.c#L1227-L1251)
- Scope ptrace mediation to the same peer label. `KCMP_FILE` uses `read` and `readby`, while `pidfd_getfd` uses `trace` and `tracedby` and checks descriptor receipt. The controller independently restricts its calls to enrolled child descriptors. Review same-label `kill` send and receive for both pidfd cleanup and the guard's parent-death signal. Keep DAC, Yama, and other LSM constraints in effect. [Linux ptrace mediation](https://github.com/torvalds/linux/blob/v7.0/security/apparmor/lsm.c#L117-L133) · [Descriptor checks](https://github.com/torvalds/linux/blob/v7.0/kernel/pid.c#L821-L872) · [Parent-death delivery](https://github.com/torvalds/linux/blob/v7.0/kernel/exit.c#L671-L680) · [Linux Yama](https://docs.kernel.org/admin-guide/LSM/Yama.html)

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

To exercise the real KVM device check from a reviewed checkout, use the authorized unprivileged account and run `CHAMELEON_NATIVE_KVM_API_TEST=1 python3 -B -m unittest discover -s tests -p test_qemu_kvm.py -v`. The test checks the live sysfs registration and API version under a pinned namespace. It creates no VM. Use the remaining checks from the exact enrolled scope before native launch.

After separate installation authorization, the lab operator loads the exact reviewed policy. Where the kernel exposes the enrolled profile's `raw_data` or `raw_sha256`, compare the currently loaded bytes or load digest with the reviewed artifact. If export is unavailable, record that limit with the operator's installation record. Exclude policy replacements during qualification and runs. [Linux policy export](https://github.com/torvalds/linux/blob/v7.0/security/apparmor/apparmorfs.c#L1738-L1761) · [Linux load hash](https://github.com/torvalds/linux/blob/v7.0/security/apparmor/policy_unpack.c#L1655-L1685)

From the enrolled account, namespaces, and profile, run the metadata check `chameleon network check-unix-diag`, then the owned-child sample `chameleon network check-native-transports --operator-authorized`. The sample covers reciprocal sockets and the scoped descriptor operations. Run `chameleon network check-dns-frontend-study` or `chameleon network check-udp-probe-batch` with `--lab "$LAB" --operator-authorized` for the matching study. Qualification separately verifies paused admission, QEMU's live peer permissions, parent-death delivery and retirement of the owned child, and explicit pidfd cleanup in its own fault case. Record the results for the exact deployment. [Native host checks](INSTALL.md#native-udp-peer-probe) · [Shared DNS procedure](WORLDS.md#run-and-retain-a-shared-dns-study) · [Concurrent UDP procedure](WORLDS.md#qualify-concurrent-native-udp-environments)

Before enrolling `qemu_version` and the executable digest, record the version reported by the reviewed installed QEMU binary. The selected version controls the exact Q35 machine profile. During qualification, a `failed_stage` of `launch-preparation`, `guard-startup`, `qemu-startup`, or `qmp-admission` identifies where the original start failed. The journal still determines whether the run needs recovery. [Native journal status](RESEARCH.md#native-qemu-run-journals)

The UDP resume interruption check runs the worker under the enrolled profile and sends SIGKILL only to that owned controller. The profile must permit the supervisor's signal to its worker and Linux parent-death signal delivery to QEMU. A trusted system reaper must reap the orphaned QEMU children. Recovery waits within a bounded deadline for exact kernel absence of the original PIDs. A still-visible PID keeps recovery pending. [UDP recovery qualification](WORLDS.md#qualify-recovery-after-controller-death)

The Linux exec-guard regression runs the real shim with an inert child and verifies kernel parent-death delivery after descriptor-based exec. It checks the adopted child's exit status after signaling only its owned controller. Run it with `python -B -m unittest discover -s tests -p 'test_qemu_exec_guard*.py'` on unprivileged x86-64 Linux. Qualify the enrolled QEMU process and AppArmor policy separately.
