# Install Chameleon

Chameleon uses Python 3.12 or later with the standard-library `sqlite3` module. Start with world validation from the reviewed checkout or install the `chameleon-research` wheel for the `chameleon` command. World configuration, evidence inspection, comparison, replay preparation, and the local research API require no lab. [Quick start](../README.md#start-without-a-vm)

## Verify a signed release

Use this procedure for releases that include `SHA256SUMS.sig`. The [v0.7.0 release](https://github.com/z3nitsu/Chameleon/releases/tag/v0.7.0) has an unsigned checksum list. For unsigned downloads, obtain an independent digest for each file before using it.

Run the verifier from a **separately trusted checkout** with Python 3.12 or later. Keep the checkout, system [OpenSSH tool](DEPENDENCIES.md) and public key outside the download directory. Obtain the expected version and the SHA-256 of the maintainer's public key file through a trusted channel. The digest covers the entire single-line OpenSSH Ed25519 public key file, including its comment and line ending. It differs from an SSH key fingerprint.

Create a fresh local directory under your control. On Linux, use mode `0700` and keep the files protected from group and other writes. Place exactly five regular, unlinked files there. Replace `VERSION` with the distribution version without the leading `v`.

| File | Purpose |
| --- | --- |
| `chameleon-VERSION-core.zip` | Core wheel container |
| `chameleon-VERSION.tar.gz` | Source distribution |
| `chameleon_research-VERSION-py3-none-any.whl` | Workspace wheel |
| `SHA256SUMS` | SHA-256 of the three assets in the order above |
| `SHA256SUMS.sig` | Detached OpenSSH signature of the checksum file |

On Linux, supply the absolute path to the trusted system executable.

```sh
python -B -m tools.verify_release "$DOWNLOAD" --version "$CHAMELEON_VERSION" \
  --signer-key "$PUBLIC_KEY" "$PUBLIC_KEY_SHA256" --ssh-keygen /usr/bin/ssh-keygen
```

On Windows with the system OpenSSH client installed, use PowerShell.

```powershell
python -B -m tools.verify_release $Download --version $ChameleonVersion `
  --signer-key $PublicKey $PublicKeySha256 --ssh-keygen "$env:SystemRoot\System32\OpenSSH\ssh-keygen.exe"
```

Require exit code zero and a receipt with `scope` equal to `signed-release-assets`. Preserve the receipt and keep the files unchanged. The verifier limits each asset to 32 MiB. It checks the signature and each file without extracting archives or running their contents. A missing signature, wrong key, wrong version, extra file or failed verifier stops the check. There is no unsigned fallback.

Use the source digest in `assets` for the [extraction check](#prepare-a-source-archive). To retain a verified installation, use the [signed installer](#install-from-a-signed-release). For separate checks use the workspace wheel digest for the [installation check](#install-and-verify) or the ZIP digest for [core installation](#install-from-a-core-zip). The signature does not establish freshness or runtime compatibility. See the [trust assumptions](THREAT_MODEL.md#assets-and-trust-boundaries).

## Install from a signed release

Use the five files and independent trust inputs [above](#verify-a-signed-release). Start in a separately trusted checkout of the expected version. Choose an unused virtual environment path outside both the checkout and the download, under a protected directory you own. This command verifies the complete signed inventory and passes the authenticated digest directly to the [offline installer](#keep-a-verified-installation).

On Linux, for the core package, run

```sh
python -B -m tools.install_release "$DOWNLOAD" --version "$CHAMELEON_VERSION" \
  --signer-key "$PUBLIC_KEY" "$PUBLIC_KEY_SHA256" --ssh-keygen /usr/bin/ssh-keygen \
  --variant core --install-venv "$NEW_VENV"
```

On Windows with the system OpenSSH client, use

```powershell
python -B -m tools.install_release $Download --version $ChameleonVersion `
  --signer-key $PublicKey $PublicKeySha256 --ssh-keygen "$env:SystemRoot\System32\OpenSSH\ssh-keygen.exe" `
  --variant core --install-venv $NewVenv
```

For the browser workspace, [build the matching workspace assets](#build-a-local-wheel) first and select `--variant workspace`. The installer compares the workspace wheel to that build. The core variant checks the signed ZIP before reading its single wheel. No fallback to an unsigned package is available.

To [match the installed package to the signed source archive](#verify-a-wheel-against-a-source-archive), add `--source-commit` followed by the full, independently reviewed Git commit ID to either command. Run it from a clean checkout of that commit. The installer takes both digests from the same signed inventory. This option also works when Git has converted line endings in the checkout. A failed source check stops installation.

Require exit code zero and `scope` equal to `signed-release-install`. Keep the receipt. Its `release` object identifies the signer key, checksum file, detached signature and all asset digests at verification time. Installation rechecks the download named in `asset` and, with `--source-commit`, the archive identified by `installation.source.source_sha256`. Check `installation.source.commit` against the reviewed commit. Verify the directory again before using another asset.

Check that `installation.runtime_verified` and `installation.venv_retained` are true. Use `installation.wheel_sha256` for [runtime checks](#check-the-running-installation), including when the signed download was a ZIP. If installation fails, keep any partial destination unused and choose a new path for the retry.

## Prepare a source archive

A Git checkout already has the index used by the builder and installation verifier. For a Chameleon source tarball, start in the directory containing the archive. Obtain its SHA-256 independently and set `EXPECTED_SOURCE_SHA256` to the 64 lowercase hex digits. The adjacent checksum list helps detect copying errors but cannot establish provenance on its own.

For distributions made with the [Git archive procedure](../CONTRIBUTING.md#prepare-the-source-distribution), verify the download from a separate trusted checkout before extraction. Set `DOWNLOAD` to the absolute private download directory and `RELEASE_COMMIT` to the approved full commit ID. For a signed inventory, use its verified source asset digest.

```sh
python -B -m tools.verify_release_source "$DOWNLOAD/chameleon-$CHAMELEON_VERSION.tar.gz" \
  --version "$CHAMELEON_VERSION" --commit "$RELEASE_COMMIT" --source-sha256 "$EXPECTED_SOURCE_SHA256"
```

The check requires a clean, full checkout at that commit, an ordinary Git index and a matching Git archive implementation. Different compressors or archive settings can change the bytes. Stop on a mismatch and compare the build environment with the release producer. The current format supports up to 4,096 regular files, 64 MiB of tracked contents and a 32 MiB compressed archive. It excludes links, submodules, case collisions and files covered by committed ignore rules.

On Linux, set `CHAMELEON_VERSION` to the exact distribution version in the archive name, without a leading `v`. Verify the archive before extracting it into a fresh private directory. Create an index there for the package inputs only. No commit or remote is needed.

```sh
set -eu
archive="chameleon-${CHAMELEON_VERSION:?missing distribution version}.tar.gz"
test "$(sha256sum "$archive" | cut -d ' ' -f 1)" = "${EXPECTED_SOURCE_SHA256:?missing trusted source digest}"
source_dir=$(mktemp -d)
tar -xzf "$archive" -C "$source_dir"
cd "$source_dir/chameleon-$CHAMELEON_VERSION"
git init --quiet
git add --force -- pyproject.toml README.md LICENSE chameleon
```

Use this procedure only on a fresh extraction. Adding files from an existing development tree could include local modules. Continue with the build below, or verify a matching core wheel directly. For a supplied workspace wheel, build the browser assets before verification. Keep the extracted directory while running the checks.

### Verify a wheel against a source archive

By default the wheel verifier compares each Python file with the exact bytes on disk. Git can report a clean checkout when it has converted line endings. To diagnose a difference between CRLF and LF, run `git ls-files --eol chameleon` and look for `w/crlf` or `w/mixed` next to `i/lf`.

From the clean, trusted checkout at `RELEASE_COMMIT`, use `--source-archive` to check the wheel against the original source bytes without extracting the download. Set `wheel` to the core wheel path and obtain the wheel and source SHA-256 values independently.

```sh
python -B -m tools.verify_package_install "$wheel" --archive-only \
  --wheel-sha256 "$EXPECTED_WHEEL_SHA256" \
  --source-archive "$DOWNLOAD/chameleon-$CHAMELEON_VERSION.tar.gz" "$RELEASE_COMMIT" "$EXPECTED_SOURCE_SHA256"
```

This runs the full source archive check above. Each Python module and the license must match the verified archive byte for byte. The receipt includes the verified commit and digest under `source`. With `--workspace`, the three web assets must still match your local build. For a core ZIP, supply the ZIP path and `--core-zip-sha256` with the independent ZIP digest in place of the wheel and its digest.

Remove `--archive-only` for a temporary offline installation and runtime checks. To retain the verified installation, also supply `--install-venv` with a new destination. Keep the source pins on each invocation.

## Build a local wheel

Use the reviewed repository checkout with Git, pip, and setuptools 77.0.3 or newer already available in the build environment. Build the browser assets with Node.js 22 or later for a wheel that serves the workspace. [Setuptools packaging configuration](https://setuptools.pypa.io/en/latest/userguide/pyproject_config.html) · [Dependency inventory](DEPENDENCIES.md)

```sh
checkout="$PWD"
npm --prefix web ci --ignore-scripts
npm --prefix web run build
mkdir -p lab/wheels
wheel=$(python -m tools.build_package --wheel-dir lab/wheels --workspace)
```

The packaging tool copies tracked working files into an isolated staging directory and runs the Python wheel build offline. It prints one absolute wheel path to stdout and sends build progress and errors to stderr. For a core CLI wheel, skip the npm commands and omit `--workspace`. Build each variant into its own output directory because they use the same wheel filename. On Windows, use a short destination path if the build tools reach a path-length limit. Keep the matching source, including the browser source and lockfile, with any distributed wheel. The wheel includes the first-party GPL license. The browser JavaScript retains its runtime dependency notices.

The workspace build checks the [runtime inventory and license notices](DEPENDENCIES.md#browser-runtime-notices). If the notice check fails, compare the reviewed lockfile and installed package licenses before rebuilding the browser assets. A missing copyright line or a truncated notice also stops wheel verification.

The wheel uses 1980-01-01 UTC as its default archive timestamp. Set `SOURCE_DATE_EPOCH` to the UTC timestamp chosen for a release when needed. For a byte-for-byte check, build twice with the same Python, pip, setuptools, platform, tracked file contents, and built workspace assets if selected. Compare the two wheel SHA-256 digests.

## Install and verify

From the matching checkout, verify the reviewed local wheel before installing it for research. For a workspace wheel, run the browser build from the reviewed source so the verifier can match the three files in `web/dist`. Select `--workspace` for this variant and omit it for the core wheel.

```sh
python -B -m tools.verify_package_install "$wheel" --workspace
```

When checking a wheel from a different machine, obtain the complete wheel's SHA-256 through a trusted channel. Supply that digest before the temporary installation. Use the matching reviewed checkout and workspace assets. The verifier checks the digest against the exact bytes selected for installation, including package metadata.

```sh
python -B -m tools.verify_package_install "$wheel" --workspace --wheel-sha256 "$EXPECTED_WHEEL_SHA256"
```

The receipt reports `wheel_sha256_pinned` as true when the independent digest was supplied and matched. A digest calculated only from a newly received file cannot establish its origin.

To compare builds of the same version and variant on different systems, check `payload_sha256` in the archive or installation receipts. It covers the exact Python modules, any workspace assets, the console entry point file and the GPL license. Differences in ZIP layout, `METADATA`, `WHEEL`, `RECORD` and optional `top_level.txt` can change `wheel_sha256` without changing this value. Keep the whole-wheel pin for every installation. A payload match alone establishes neither identical archives nor equivalent runtime behavior.

To reproduce the payload digest, map each included wheel path to the lowercase hexadecimal SHA-256 of its uncompressed bytes. Use full archive paths, including the versioned `.dist-info/` directory for `entry_points.txt` and `licenses/LICENSE`. Put that map in the `files` field of `{"files":{},"kind":"chameleon-wheel-payload","schema_version":1}`. Sort all object keys, serialize as compact UTF-8 JSON without whitespace or a final newline, then take its SHA-256.

### Install from a core ZIP

For a release download named `chameleon-VERSION-core.zip`, use the matching reviewed checkout and the independently verified digest of the entire ZIP. Set `CORE_ZIP` to the download path. You can check the contents without unpacking the ZIP or installing the wheel.

```sh
python -B -m tools.verify_package_install "$CORE_ZIP" --archive-only \
  --core-zip-sha256 "$EXPECTED_CORE_ZIP_SHA256"
```

To retain a new installation, choose an unused absolute destination as described in [Keep a verified installation](#keep-a-verified-installation).

```sh
python -B -m tools.verify_package_install "$CORE_ZIP" \
  --core-zip-sha256 "$EXPECTED_CORE_ZIP_SHA256" --install-venv "$NEW_VENV"
```

The verifier checks the ZIP digest before parsing the container. It accepts a ZIP up to 32 MiB with one stored or deflated core wheel up to 16 MiB at its root. Only that wheel's verified bytes go to the installer. The original directory stays unchanged. Omit `--workspace` for this variant.

Keep both digests. `core_zip_sha256` identifies the download. Use `wheel_sha256` for [runtime checks](#check-the-running-installation). If you also supply an independent digest for the inner wheel with `--wheel-sha256`, both must match. Only that additional check sets `wheel_sha256_pinned` to true.

### Verify a wheel without installing it

To inspect a wheel before approving installation, use the matching reviewed checkout and an independently retained digest. Omit `--workspace` for a core wheel.

```sh
python -B -m tools.verify_package_install "$wheel" --archive-only --workspace \
  --wheel-sha256 "$EXPECTED_WHEEL_SHA256"
```

This checks the same archive contents and checkout files as the first stage of installation. It uses Git to list tracked files. It creates no virtual environment and runs neither pip nor the packaged code. The receipt gives the number of checked modules in `module_count` and reports `scope: verified-local-wheel-archive` and `runtime_verified: false`. You cannot combine this option with `--install-venv`.

### Verify the installed runtime

For release qualification, run the full check without `--archive-only` on an approved system. An archive receipt cannot clear a blocked launcher check.

The verifier checks the archive inventory, `RECORD` hashes and sizes, tracked Python sources, package metadata and licenses. It accepts a single [core metadata version](https://packaging.python.org/en/latest/specifications/core-metadata/) of 2.4, 2.5 or 2.6. It requires the GPL license expression and rejects a second license declaration in the legacy `License` field, runtime dependency declarations and optional extras. For a workspace wheel it matches the HTML, CSS and JavaScript bytes to the local build. It installs the verified bytes offline in a fresh virtual environment outside the checkout. By default the environment is temporary.

Before importing Chameleon, the verifier checks the installed package directories and each file against the reviewed inventory and digests. An isolated interpreter confirms the import location. For workspace builds it also loads all three browser routes and checks their bytes. The verifier then runs [`check-install`](#check-the-running-installation) through the generated console launcher. A copied launcher can start a different interpreter even if both installations produce identical world and application results.

For both variants the installed console launcher must validate the canonical Blackout configuration, [inspect](APPLICATIONS.md#inspect-a-file) a synthetic header-only ELF file and reject a copy with invalid ELF magic. The verifier checks the exact identity, `execution_allowed: false` and the expected refusal on stderr with exit code 1. It never runs the fixture or starts a guest.

The receipt includes `runtime_verified`, `application_inspection`, `invalid_application_rejected`, the wheel and world digests, `installed_module_count` and the digest of each selected workspace asset. Run the [installed browser suite](RESEARCH.md#browser-workspace) to exercise the interactive features.

On Windows, use `TMPDIR` to select a short private temporary directory outside the checkout if the default path exceeds pip's path limits or contains `#!`. Pip's Windows console launcher embeds the virtual environment's interpreter path, and `#!` in that path can prevent it from starting.

If the verifier reports Windows Application Control error 4551, the host policy blocked the installed console launcher. Keep the policy in effect and record the launcher check as blocked. Running the installed Python module can check other package functions separately. Launcher qualification requires a successful run of the verifier on an approved system.

### Keep a verified installation

Use `--install-venv` to retain the exact installation that passed the checks. This requires `--wheel-sha256` for a standalone wheel or `--core-zip-sha256` for a [core ZIP](#install-from-a-core-zip). For your own trusted local build, set `EXPECTED_WHEEL_SHA256` to the `wheel_sha256` in the initial verification receipt. For any supplied wheel use an independently trusted digest. The installer reads the original file once and installs from its verified private copy.

Choose an unused path outside the checkout under an existing directory you own and control. On Linux the parent must deny group and other writes. Use a direct path without linked directories. The example assumes the absolute wheel and checkout paths saved above. Omit `--workspace` for the core wheel.

```sh
set -eu
install_dir=$(mktemp -d "$HOME/chameleon-install.XXXXXXXX")
python -B -m tools.verify_package_install "$wheel" --workspace \
  --wheel-sha256 "${EXPECTED_WHEEL_SHA256:?missing trusted wheel digest}" \
  --install-venv "$install_dir/chameleon-venv"
cd "$install_dir"
chameleon-venv/bin/chameleon --help
chameleon-venv/bin/chameleon world validate "$checkout/examples/blackout.v1.json"
```

Use the environment only after the command exits successfully and reports `ok: true` and `venv_retained: true`. The installer never reuses an existing destination. A failed or interrupted installation can leave a partial directory. Leave it unused and retry with a fresh destination. Keep a successful environment at its original path because the console launcher embeds that path.

On Windows use `chameleon-venv\Scripts\python.exe` and `chameleon-venv\Scripts\chameleon.exe`. World files and evidence roots are explicit inputs. Example configurations are available in the [source checkout](../examples/).

On Linux, the installed executable can also generate and verify the fixed broker study from that directory. The study uses private Unix sockets and needs no separate topology file. [Local broker isolation study](WORLDS.md#local-broker-isolation-study)

```sh
chameleon-venv/bin/chameleon network demo-broker-isolation > isolation.json
chameleon-venv/bin/chameleon network verify-broker-isolation isolation.json
```

For a workspace wheel, launch the authenticated loopback server with `chameleon-venv/bin/chameleon research serve /path/to/private/evidence --workspace`. On Windows, use `chameleon-venv\Scripts\chameleon.exe` with the same arguments. Open the reported workspace URL and enter the private bearer token. [Research API and workspace](RESEARCH.md)

### Check the running installation

Use this check when selecting between trusted installations. Start outside the checkout and supply the intended virtual environment and the complete wheel digest from its original verification. Keep the core and workspace pins separate even when their filenames and versions match.

```sh
venv="$install_dir/chameleon-venv"
"$venv/bin/chameleon" check-install --venv "$venv" --wheel-sha256 "$EXPECTED_WHEEL_SHA256"
```

On Windows, set `$venv` and `$ExpectedWheelSha256` in PowerShell and use the console executable directly.

```powershell
& "$venv\Scripts\chameleon.exe" check-install --venv $venv --wheel-sha256 $ExpectedWheelSha256
if ($LASTEXITCODE -ne 0) { throw "Chameleon installation check failed" }
```

Require exit code 0, `ok: true`, scope `installed-runtime`, and the expected version and digest. The running interpreter must belong to the selected environment. The package and CLI must load from its package directory. The check requires a single Chameleon distribution with a matching local wheel name and SHA-256 in pip's `direct_url.json`. It does not reopen the original wheel or contact its recorded URL. No local paths appear in the receipt.

This check runs already installed code. Use it only on a trusted installation. It detects a wrong environment or inconsistent installation record and cannot detect arbitrary modifications to a running package. For fresh verification use the matching reviewed sources and a new destination. An editable install or a package installed from an index falls outside this check.

### Measure offline report verification

Use the Python interpreter in a trusted, [verified installation](#check-the-running-installation) and the measurement script from the matching checkout. Choose a p95 wall-time budget in milliseconds before starting. Set `CHECKOUT` to the absolute checkout path. For example, to try a five-second budget on Linux, run

```sh
"$venv/bin/python" -I -B "$CHECKOUT/tools/measure_report_verification.py" \
  --wheel-sha256 "$EXPECTED_WHEEL_SHA256" --repetitions 20 --p95-ms 5000
```

In PowerShell, use the same budget and sample count with

```powershell
& "$venv\Scripts\python.exe" -I -B "$Checkout\tools\measure_report_verification.py" `
  --wheel-sha256 $ExpectedWheelSha256 --repetitions 20 --p95-ms 5000
```

The script checks the installation before and after the run. It creates the [synthetic comparison](../README.md#start-without-a-vm) in temporary storage, checks its fixed report digest, then verifies it once to warm the file cache. Each timed sample starts a fresh Python process and verifies all five bundles against the same report. The script checks every receipt. Measurements include interpreter startup and process exit. They exclude corpus creation, the warm-up and the parent process's receipt checks.

Choose 20 to 200 repetitions and a budget of 1 to 60,000 ms. The receipt preserves sample order in `samples_ns`. The p95 is the nearest rank, the 19th fastest of 20 or the 95th fastest of 100. Exit 0 means `PASS` at or below budget. Exit 1 means `FAIL` with a complete result above budget. A failed command, 90-second command timeout or inconsistent receipt blocks measurement and exits 2 without publishing a percentile.

Keep the receipt with the hardware, storage type, power settings and concurrent workload. Compare the same workload digest, sample count and budget. The five-second example is a local target. This check measures one offline CLI workflow and provides no evidence of guest throughput or containment.

### Upgrade and roll back side by side

Keep the working environment at its original path. Stop the workspace and wait for active runs and cleanup to finish before switching installations. Preserve independent copies of the evidence, report digests and controller state. Avoid opening a pending recovery journal with another version.

1. Verify the old installation with its original release instructions. Keep its exact executable path and wheel digest. The v0.7.0 release predates `check-install`.
2. Use [a new verified environment](#keep-a-verified-installation) for the new wheel. Select the workspace variant if you need browser access. Check its runtime and version before switching any commands.
3. Create a demonstration with the old executable and verify it from both installations. Set `OLD` and `NEW` to the absolute paths of the respective console executables. Choose a new directory for `STUDY`.

   ```sh
   set -eu
   "$OLD" demo comparison "$STUDY"
   for cli in "$OLD" "$NEW" "$OLD" "$NEW"; do
       "$cli" verify-report "$STUDY/comparison.json" "$STUDY/evidence"
   done
   ```

4. Require identical report digests and run identities at every step. Check a private copy of each compatible study before directing new work to the new executable. To roll back, stop new work, finish cleanup with the version that owns it and select the original executable again. Preserve any evidence the older version cannot read. Never rewrite it for compatibility.

To reproduce the automated trial, use a reviewed Git checkout with the [build dependencies](#build-a-local-wheel). Set `CHAMELEON_V070_WHEEL` to the local path of the original [v0.7.0 workspace wheel](https://github.com/z3nitsu/Chameleon/releases/tag/v0.7.0). The test checks its exact published SHA-256 before installation, builds the current core wheel offline and installs it from a digest-pinned ZIP. The installed CLI must recognize the inner wheel digest and reject the ZIP digest as a runtime identity.

```sh
export CHAMELEON_V070_WHEEL="/path/to/chameleon_research-0.7.0-py3-none-any.whl"
python -B -m unittest discover -s tests -p test_package_transition.py -v
```

Require one executed test with no skips. The trial checks the synthetic study, rejects an altered finding, exercises incorrect environment and wheel selections, and compares every saved file after each switch.

The new console also imports four synthetic Sysmon traces under a [Windows study plan](EVIDENCE.md#plan-a-windows-observation-study). It compares two controls with two changed trials, locates a recorded deletion in the original XML and reports the other deletion as missing. The v0.7.0 console must refuse this newer report without modifying the study. Selecting the new console again must reproduce the same review bytes. The test uses two temporary environments. In-place replacement, live guests and controller state migration remain outside this trial.

Windows CI also runs this trial during full test discovery so earlier changes to the process environment affect the build just as they do in a full local run. Windows Application Control must permit both generated console launchers. If either launch returns error 4551, record which version was blocked and keep the host policy in effect. A successful run on another machine qualifies only that machine's configuration.

## Live Linux operations

Use [`--measure-controller`](COLLECTION.md#measure-the-controller-process) on a managed run or replay to record Linux process CPU time, elapsed time and lifetime peak RSS. Preserve stdout privately for [offline verification](COLLECTION.md#verify-a-controller-measurement). Select QEMU collection separately.

On your Intel or AMD x86-64 Linux KVM host, check the kernel interface from the existing unprivileged KVM account before enrolling a lab.

```sh
chameleon network check-kvm
```

The command verifies that the account can open the registered KVM device and read system API version 12. It prints JSON and exits 0 on success or nonzero on refusal. It requires no lab and creates no VM. Passing this check establishes system API access for the current account. Provider admission and containment require the deployment checks below.

Enroll a dedicated KVM/QEMU deployment with reviewed guest boot artifacts. Use libvirt for Blackout or paired connected worlds, or the diskless native provider for the fixed UDP, DNS, and isolation studies. The reviewed checkout includes the fixture and image builders. Qualify the intended provider and deployment before running a guest. [Host requirements](ENVIRONMENT.md) · [Release gates](ROADMAP.md#release-gates)

For disposable application guests, run [`chameleon application check-host`](APPLICATIONS.md#check-the-application-host) to check the operator, kernel facilities and capacity before preparing a profile. The default check skips QEMU and never authorizes execution.

### Inspect a reviewed Windows application

Use a private, single-link local copy on Windows or Linux. Retain a trusted whole-file SHA-256 independently, including any certificate or trailing bytes. Supply a lowercase digest. On Linux keep the file and its directory under operator control without group or other write access.

```sh
chameleon windows inspect-application "$APPLICATION" --application-sha256 "$APPLICATION_SHA256"
```

The command reads up to 64 MiB as data. Its [PE32+](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) profile accepts x64 Windows console and GUI executables with a standard 240-byte optional header, 16 directory slots, page-aligned sections and a file-backed entry point in executable memory. It checks section extents and image size. It excludes DLLs, drivers, 32-bit images and programs with only a managed entry point.

`application.sha256` identifies the exact file. Use this value as `application_sha256` in the [Windows evidence context](EVIDENCE.md#import-selected-sysmon-xml-records). `descriptor_sha256` identifies the canonical JSON description of the file. Neither digest grants execution approval. This check does not validate signatures, dependencies, runtime compatibility or safety. It leaves the original file in place and never starts the guest or loads the application.

### Verify staged Windows inputs

On Linux, stage private, read-only copies of the authorized installation image, UEFI code and initial variable template. Obtain each expected SHA-256 from an independently reviewed source. Choose the original template before any VM has changed its variables. Keep the image and pins out of version control.

```sh
chameleon windows verify-inputs \
  --media "$INSTALL_IMAGE" "$IMAGE_SHA256" \
  --uefi-code "$UEFI_CODE" "$CODE_SHA256" \
  --uefi-vars "$UEFI_VARS" "$VARS_SHA256"
```

Use absolute paths with letters, digits, dots, underscores and hyphens in each component. The invoking account must own the three distinct single-link files and their immediate directories. Use file mode `0400` or `0444` and a private directory such as mode `0700` on stable local storage. Symlinks and writable shared directories are refused. The image may be up to 16 GiB and each firmware file up to 16 MiB. Use 64 lowercase hexadecimal digits per digest.

The command streams the files, rechecks their identities and reports the sizes and matching digests. It checks a ten-minute deadline between reads. A blocked filesystem call can outlast that deadline. A successful check always reports `guest_started: false` and `execution_allowed: false`. This checks only the [staged bytes](THREAT_MODEL.md). Windows guest execution remains [unqualified](ROADMAP.md#v08-windows-guest-analysis).

### Plan a disconnected Windows deployment

On Linux, use an unprivileged account and the [three staged inputs](#verify-staged-windows-inputs). Choose a new, canonical lowercase VM UUID. Record an explicit versioned QEMU machine type available on the deployment host. Save the receipt under a private mode `0700` directory. The example uses a 64 GiB raw disk.

```sh
(
  umask 077
  set -C
  chameleon windows plan-deployment \
    --vm-uuid "$VM_UUID" --machine pc-q35-10.2 \
    --vcpus 2 --memory-mib 4096 --disk-bytes 68719476736 \
    --media "$INSTALL_IMAGE" "$IMAGE_SHA256" \
    --uefi-code "$UEFI_CODE" "$CODE_SHA256" \
    --uefi-vars "$UEFI_VARS" "$VARS_SHA256" > "$DEPLOYMENT"
)
```

Review the complete receipt. Independently retain its `deployment_sha256` as `DEPLOYMENT_SHA256`. The digest covers the `deployment` object serialized as compact, key-sorted JSON without a newline. It binds the role, byte length and SHA-256 of every input. Moving unchanged inputs between protected directories preserves the digest. Swapping roles or changing the machine configuration invalidates it.

The profile describes an intended x86-64 KVM machine after installation. It uses a versioned `pc-q35-MAJOR.MINOR` machine, host CPU, UEFI flash, SATA raw disk and software TPM 2.0 with a CRB device. The installation media is detached. The profile permits no network interfaces or shared devices. The input bounds are 1 to 64 vCPUs, 256 to 262144 MiB of memory and a positive disk length up to 256 GiB in multiples of 512 bytes. Check operating system requirements and available capacity separately.

Recheck the saved mode `0600` receipt and current files with the independent digest. Supply only the three paths in this step. The verifier takes their expected hashes and lengths from the pinned plan.

```sh
chameleon windows verify-deployment \
  --deployment "$DEPLOYMENT" --deployment-sha256 "$DEPLOYMENT_SHA256" \
  --media "$INSTALL_IMAGE" --uefi-code "$UEFI_CODE" --uefi-vars "$UEFI_VARS"
```

Both commands are offline. Neither allocates storage, starts a VM, checks host support nor grants execution authority. See the [deployment trust boundary](THREAT_MODEL.md#assets-and-trust-boundaries).

### Prepare Windows installation storage

On Linux, supply the [pinned deployment](#plan-a-disconnected-windows-deployment) and all three staged inputs. Choose a new destination under an existing operator-owned mode `0700` directory. Use canonical absolute paths. Keep the receipt outside the state directory.

```sh
chameleon windows prepare-install "$NEW_STATE" \
  --deployment "$DEPLOYMENT" --deployment-sha256 "$DEPLOYMENT_SHA256" \
  --media "$INSTALL_IMAGE" --uefi-code "$UEFI_CODE" --uefi-vars "$UEFI_VARS"
```

The command rechecks the input bytes and creates a mode `0700` directory with two independent, writable mode `0600` files. It verifies that `disk.raw` reads as zeros at the planned logical length and that `uefi-vars.fd` matches the original template. The receipt includes the size and SHA-256 of each file and the deployment digest. The disk can be sparse. Ensure the destination has capacity for the full logical size. The command reads the complete disk even when few storage blocks are allocated.

An existing destination is never replaced. If storage fails, preserve any private `.chameleon-cold-*` staging directory or unconfirmed destination. Retry with a new destination. Do not reuse a partial copy.

This step prepares storage only. The receipt reports `tpm_initialized: false`, `guest_started: false` and `execution_allowed: false`. The directory cannot serve as a cold snapshot. Initializing a private software TPM, installing Windows, checking live isolation and qualifying guest collection remain separate operations.

### Windows Setup provider

The Python provider has a dedicated first-boot profile. `InstallerProfile.from_deployment` reads a pinned plan and binds six distinct, already verified descriptors for firmware code, writable variables, the raw disk, the installation ISO, QMP and the software TPM. The ISO must contain complete 2,048-byte sectors. The firmware files must be multiples of 512 bytes. The Setup profile temporarily attaches the ISO as a read-only SATA optical drive. The planned post-install machine still has no optical drive.

Before passing descriptors to either child on Linux, use `pin_installer_files` from `chameleon.windows_installer_files` with a controller budget of at most two hours. It checks the open ISO and firmware code against the plan, compares the writable variable copy with the initial template and reads the entire disk to require zeros. Use fresh anonymous stream socket pairs created by the controller for QMP and TPM control. The check leaves the caller’s file offsets unchanged. Keep all four files open and exclusively controlled. Compile arguments from the returned `profile`. Call `recheck()` on the binding before handing off the channels. Call `recheck_files()` in the final host preflight after handoff. This check is for a fresh installation only. A disk with an installed operating system requires a different check.

For an authorized unattended installation, an operator may supply `answer=SetupDisc(fd, size, sha256)` to `pin_installer_files`. This adds a second read-only optical drive only during Setup. Use a distinct, independently reviewed ISO with a root-level `Autounattend.xml`, up to 1 MiB in complete sectors. Record its SHA-256 separately from the post-install deployment digest. Without that explicit input the provider rejects a second optical drive. See [Microsoft’s Setup automation guidance](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/windows-setup-automation-overview?view=windows-11).

The provider builds paused QEMU arguments with no NIC, host display, serial console or shared folders. A controller must establish the [host controls](THREAT_MODEL.md#assets-and-trust-boundaries) separately. On the exclusively held QMP stream, `open_installer_monitor` checks the VM identity, KVM, vCPU and memory configuration, PCI functions, receive filters, TPM, character devices and every raw block node. `resume_paused` repeats the inspection and requires the final synchronous host preflight callback to return `True`. A mismatch, pending event or failed check closes the stream. The controller remains responsible for stopping and reaping both processes.

This is a provider interface. The offline CLI does not launch Setup, install Windows or authorize an application run.

### Restored Windows hardware

Use the disk-only profile for a [fresh writable restore](#capture-and-restore-a-powered-off-windows-guest) of a version 2 snapshot. The controller must verify the deployment, firmware code and complete restored disk, variable store and TPM state under exclusive control before starting either process. Do not use Setup's blank-disk check on a restored guest.

`RestoredProfile.from_deployment` in `chameleon.windows_installer` binds the machine settings to the firmware code, variable store, disk, QMP and TPM control descriptors. Its `qemu_arguments()` selects the SATA disk as the sole boot device and starts paused. No installation or answer image is accepted. The profile describes expected hardware and does not verify file contents.

Provision one persistent, private registry for all cooperating Windows restore controllers on the host. Before first use, create the registry and one direct child named for each canonical deployment UUID. Both directories must belong to the unprivileged operator with mode `0700` on the same trusted local filesystem. Keep them outside every restore and separate from the controller journal. Use the same absolute registry path and filesystem view across deployments, copies and controller restarts. Stop if an existing registry becomes unavailable. Recreating it or switching to another root would lose pending reservations.

Use the `claim_restored_files` context manager in `chameleon.windows_restored_files` before passing descriptors to either process. Callers must now pass the registry root as `registry=`. Supply the fresh writable directory, private plan, independent deployment and version 2 snapshot digests, read-only firmware code descriptor, two unused control socket endpoints and a controller budget of at most two hours with a unique run ID. The provider holds the directory and three machine files, verifies their bytes together, checks the firmware code separately and requires a mirrored GPT with EFI and Microsoft Basic Data partitions. These partition types alone cannot establish guest readiness.

A successful claim writes and syncs a private `.chameleon-restore.json` inside the writable directory and an `active.json` in the UUID directory before exposing the descriptors. Persist the returned `claim_sha256` in the controller journal before handoff. The first marker consumes this copy. The second blocks other restores of this UUID even after the context closes or the controller crashes. Keep partial records for investigation. Never remove a marker to retry a launch.

Use the returned `profile` to build arguments. Call `recheck()` before handing off the descriptors. Give the TPM process access to the held directory through its inherited `state_fd`. In the final host preflight call `recheck_files()` and verify the child descriptor tables and channel peers separately. With a new empty private TPM lock file present, the check allows the TPM process to reapply the existing file permissions. It checks the TPM state digest again within the claim budget. Keep that budget valid through preflight. Unexpected state changes block resume. The controller owns the firmware code and control endpoints. Keep the context open until both processes have retired.

After checking the host processes, use `open_restored_monitor` in `chameleon.qemu_monitor`. It rejects installer profiles and requires exactly the firmware, variable and system disk nodes. Both Windows profiles reject events during QMP negotiation and repeat the hardware checks before the synchronous host approval callback. A successful hardware check grants no permission to start a guest or run an application.

For a paused inspection, call `request_quit` without resuming. Every Windows status reply must still report `prelaunch` before an authorized first start. The monitor checks for pending traffic before sending `quit`. Until the matching acknowledgment it accepts at most one [QMP shutdown notification](https://www.qemu.org/docs/master/interop/qemu-qmp-ref.html) with `guest: false` and `reason: host-qmp-quit`. Treat unexpected activity or a missing acknowledgment as a failed check. The acknowledgment ends monitor observation. Separately verify that QEMU and the TPM process exited and check the consumed restore before reporting success.

### Check Windows inspection executables

On x86-64 Linux, obtain the trusted whole-file SHA-256 digests for the two reviewed executables from your deployment inventory. Supply canonical absolute paths to the real files named `qemu-system-x86_64` and `swtpm`. Run as the same unprivileged operator that will perform the inspection.

```sh
chameleon windows verify-inspection-provider \
  --qemu "$QEMU_PATH" "$QEMU_SHA256" --swtpm "$SWTPM_PATH" "$SWTPM_SHA256"
```

This command holds both files while checking root ownership, protected directories, native ELF headers, permissions, file capabilities and contents. It reads neither the guest disk nor the TPM state and starts neither executable. Retain `provider_sha256` independently for journal review. It binds the two roles to their file sizes and digests. Verify the loader, libraries, firmware and deployment policy separately. Repeat enrollment after a package change.

### Check the Windows inspection scope

Before preparing a writable restore, run the following as the unprivileged controller in its intended Linux network namespace and cgroup v2 leaf. Run the command as the sole process in the leaf. A resident shell or service manager there will cause a refusal.

```sh
chameleon windows check-inspection-scope
```

The JSON report checks the operator, loopback-only link inventory, exclusive process membership with no subgroups, positive finite leaf memory limit, available descriptor slots and stability across samples. It uses a ten-second cooperative deadline. Exit 0 writes success to stdout. Exit 1 writes the checks to stderr. `FAIL` indicates an observed policy violation, `BLOCKED` means the prerequisite or a reliable observation was unavailable, and `NOT EXERCISED` means an earlier check prevented that observation.

To check separation from the management network, record the boot ID and decimal namespace device and inode in a trusted management process **before** entering the controller scope. Keep that namespace alive throughout the check. On Linux the following commands print the three values in order.

```sh
cat /proc/sys/kernel/random/boot_id
stat -Lc '%d %i' /proc/self/ns/net
```

Pass the values to the controller with `--management-namespace "$BOOT_ID" "$DEVICE" "$INODE"`. The controller uses its [pinned namespace descriptor](NATIVE_CONFINEMENT.md) for the comparison. An identical namespace fails. A different boot or device blocks verification. Either result prevents the transport probe. A passing `checks.separate_namespace` only distinguishes the supplied identity. Independently confirm the source of those values and verify the loopback inventory and containment controls.

For private enrollment, add `--include-enrollment`. Only a successful check includes the UID, workload cgroup digest, memory limit in bytes and network namespace boot ID, device and inode. Keep these identifiers private and compare them with the independent deployment inventory. Preserve the provisioned leaf and namespaces between checks and inspection. Recreating a service with the same name can change their identities.

The default check opens no guest files and starts no children. To check the controller's access to the kernel facilities needed for [private channels](#verify-the-private-monitor-and-tpm-channels), run the following in the same provisioned scope. Use the exact enforcing AppArmor profile from the deployment inventory. The command never applies a profile.

```sh
chameleon windows check-inspection-scope \
  --probe-transport "$CONTROLLER_PROFILE" --operator-authorized
```

Supply both options only when authorized to start one inert child. The initial scope checks run first. The transport check uses a private Unix socket pair, a fixed two-thread Python child and a cooperative deadline of 60 seconds including the initial checks. After the probe the controller uses a fresh five-second budget to recheck the namespace, links, membership and memory controls. No virtual machine or provider executable starts.

Read `checks.transport` together with `ok`. A failed prerequisite leaves the probe `NOT EXERCISED`. When available, `failed_transport_stage` identifies a blocked operation. For example, `kcmp_file` compares individual socket descriptions and `kcmp_files` compares the threads' complete descriptor tables. If `cleanup` is reported, confirm retirement independently before retrying. Keep a failed scope out of service, even when the socket checks passed. Enrollment output requires all requested checks to pass.

To exercise the Windows guard before allocating a restore, obtain permission for a separate inert child in the same isolated scope. Choose one probe per invocation.

```sh
chameleon windows check-inspection-scope \
  --probe-guard "$CONTROLLER_PROFILE" --operator-authorized
```

The guard uses the production startup code with a zero file-size limit, a read-only null device in the executable slot and no provider arguments. It loads the syscall filter, tests socket restrictions and closes its readiness pipe. The controller verifies the waiting process, label, namespace and descriptor table before closing the empty release pipe. A successful check requires both the kernel and the reaper to report the expected refusal status of 126. This check cannot execute a provider or establish guest containment.

For an assigned trial on Linux 6.10 or later, the separate [assigned guard check](../chameleon/windows_guard_probe.py) exercises the sealed firmware source and a single output writer under the same guard. Call `require_assigned_guard_startup(namespace, budget, profile=controller_profile, operator_authorized=True, binding=initial_binding)` in the authorized isolated controller scope. Use the prepared version 4 assignment before transfer and its experiment ID for the budget. The controller needs read access to the pinned inputs and permission to create the sealed source and private pipe. It checks the source and quiet pipe before startup, while the child waits and after refusal.

The assigned check never reserves the restore or passes guest files, a provider executable or a release byte. The child receives one inheritable writer. After actual QEMU startup, [writer handoff](EVIDENCE.md#check-a-provider-writer-before-receiving-windows-evidence) requires a separate check of both writer aliases. Report these results separately. Treat unexpected output as private evidence and preserve the stream on `TrialOutputPending`.

Read `checks.guard_startup` with `ok`. A blocked probe can include `failed_guard_stage` with `startup`, `identity`, `waiting_files`, `refusal` or `retirement`. Investigate an unconfirmed exit independently before retrying. A passing guard check gives no result for the separate transport probe.

With either probe, `checks.controller_apparmor` checks both the thread and process labels before namespace access. A mismatch leaves the selected probe `NOT EXERCISED`. The optional `controller_label` field gives a category without revealing either label. An inaccessible or oversized observation blocks verification. A later `failed_transport_stage` of `controller_apparmor` refers to the independent check through the pinned procfs mount.

If the controller profile check fails, run the standalone [label diagnostic](../chameleon/apparmor_label.py) in a separately authorized controller scope with the same profile, account and launcher settings. From a verified checkout use `python3 -I -S -B chameleon/apparmor_label.py "$CONTROLLER_PROFILE"`. A result from an ordinary login shell describes only that shell's diagnostic process.

The diagnostic reads the calling thread and process AppArmor attributes without printing labels. Exit 0 requires identical bytes for the exact enrolled name in enforce mode. Exit 1 means a mismatch or an inconclusive read. Exit 2 means invalid arguments. Review the [launcher and policy](NATIVE_CONFINEMENT.md#qualify-the-enrolled-host-separately) if the result is `unconfined`, `stacked`, `different_profile` or `different_mode`. Keep the original enrollment until independently verified. This check does not install a profile, open a transport or start a guest.

Passing these checks grants no authorization. Independently verify the AppArmor policy, provider access, capacity for the actual machine, containment and supervision before any inspection.

### Coordinate a paused Windows inspection

After both children exit and the supervisor confirms retirement, the controller reacquires the disk and variable store locks. If the TPM left an empty private `.lock` file, the controller must also obtain exclusive nonblocking file and byte-range locks on it. It pins the entry or its absence through publication of the result. A competing lock or a changed entry prevents confirmed success. Preserve the state and reservation for independent investigation. Never remove a lock file to force the check to pass.

The Linux library entry point [`inspect_paused_restore`](../chameleon/windows_paused_inspection.py) combines the claim, child handoff, QMP checks, shutdown and file verification. Use it **instead of** claiming the copy yourself. It requires a trusted deployment implementation of `InspectionHost`. Supervised implementations must now confirm each waiting guard through `verify_waiting(child, pid, budget)` before release. No CLI switch starts a guest.

For a dedicated x86-64 Linux controller with AppArmor and cgroup v2, [`inspect_linux_restore`](../chameleon/windows_inspection_host.py) supplies the host implementation. It takes the same machine inputs and executable pins, plus `policy=` and `checks=` in place of `host=` and `expected_namespace=`. The supervisor runs only on the main controller thread. It never configures a namespace, installs a profile or moves processes.

1. Independently provision a private loopback-only network namespace and a dedicated leaf cgroup with finite `memory.max`. Use the [private scope check](#check-the-windows-inspection-scope) for `enrollment.cgroup_sha256` or obtain the same `scope_sha256` from `open_current_cgroup(budget=budget, workload_controls=True)` in [cgroup_resources](../chameleon/cgroup_resources.py). Workload enrollment includes PID and time namespaces. The ordinary counter digest omits them and is incompatible.
2. Construct [`InspectionCapacity`](../chameleon/windows_inspection_capacity.py) with the unprivileged UID, the exact leaf byte limit, measured provider overhead in bytes and that workload digest. Reserve enough memory for the controller, file cache, guest RAM and both providers. The controller checks headroom before and after hashing the restore, then again at admission. It requires CPU capacity for the requested vCPUs, room for both providers' thread limits and 216 free controller descriptor slots. File cache charged during verification counts against the available budget.
3. Construct `LinuxInspectionPolicy` with that capacity, the enrolled network namespace identity, the independent provider digest and the enforcing AppArmor profile names for the controller, QEMU and swtpm, in that order. Use three distinct `chameleon-` profiles. The Python guards inherit the controller profile. The providers must enter their own enrolled profiles at exec. A repeated name prevents admission. When supplying a profile pair to the lower-level channel checks, use the two distinct provider names in QEMU and swtpm order.
4. For `supervise_linux_inspection`, include `controller_image=ControllerImage(absolute_path, trusted_sha256)` in the policy. Import both types from [windows_inspection_policy](../chameleon/windows_inspection_policy.py). Enroll the exact interpreter file from a trusted installation. Use a root-owned native executable with a single name, no file capabilities and no group or other write access. All parent directories must be root-owned and protected against group and other writes. The supervisor needs traversal permission on each directory and read access to the file. Symlinks and aliases of the provider images are rejected.
5. Save `policy.inspection_policy_sha256` separately from the inspection journal before admission. This digest covers the capacity, namespace identity, provider digest and all three profile names in their assigned roles. Version 2 also binds the controller interpreter path and digest. Preserve the original version 1 policy for historical review. It cannot start a new inspection with the Linux supervisor. Keep the policy and the independently reviewed AppArmor rules with your private deployment inventory.
6. Supply independent `InspectionChecks`. Its `preflight` must compare `plan.inspection_policy_sha256` with the saved digest and validate the deployment lease, containment tests, resource reservation, cleanup arrangements and durable claim receipt. Its `verify_live` must wait for negotiation and confirm the full descriptor and process policy on both checks. Each decision must return the Boolean `True` to proceed. Keep the evidence separately.

During preflight retain both claim digests outside the controller's journal. `plan.claim_sha256` identifies the machine reservation and the restore marker. `plan.claim_record_sha256` identifies the exact synchronized `claim.json`, including the inspection version, provider and any policy and trial pins. Independently check that record against the expected deployment. On completion compare its digest with `records_sha256["claim.json"]` in the confirmed result. Keep the journal exclusively for controller records. Unexpected entries block inspection even if the expected records are unchanged.

Before starting a controller, the trusted launcher can [compute both expected claim digests](../chameleon/windows_supervisor_plan.py) from a fresh, powered-off copy as its unprivileged owner. Supply the enrolled policy and version, a budget with the inspection run ID and, for a prepared trial, the same `StudyTrialPin` used at handoff.

```python
from chameleon.windows_supervisor_plan import plan_supervision

planned = plan_supervision(
    str(state), deployment_path, deployment_sha256, snapshot_sha256,
    budget=planning_budget, expected_version=qemu_version, inspection_policy=policy, trial=trial,
)
```

Planning checks the disk layout, all three file digests and any trial assignment under shared locks. It leaves the copy unclaimed. Maintain exclusive custody of the state between planning and handoff. Once the launcher holds the new controller generation, call `planned.bind_controller(controller_pid=pid, controller_start_ticks=ticks, boot_id=boot_id)` with independently observed values. This returns the supervisor enrollment and rejects a different boot. Give the supervisor the enrollment without granting it access to the guest files. The controller must still check the restore, provider and containment under the actual deployment.

An external supervisor can supply these checks through [`SupervisorChecks`](../chameleon/windows_supervisor_pipe.py). Provision two exclusive anonymous pipes with `O_NONBLOCK | O_CLOEXEC` for one inspection. Pass the request writer and decision reader to the controller as `checks=SupervisorChecks(requests=writer, replies=reader)`. The deployment owns the descriptors. Keep them above standard streams, restore close-on-exec after any handoff and close unused ends. Verify that the supervisor alone holds the opposite ends outside the inspection scope. Do not forward either pipe to a provider.

The [pipe checks](../chameleon/windows_supervisor_peers.py) require the supervisor to read the controller's `fd` links and the two matching `fdinfo` entries through procfs. During live checks it also needs read access to the `fd` links for both providers. Keep each table within 512 descriptors. The controller must keep the same request writer and decision reader slots throughout the exchange. The supervisor checks both peers for duplicate ends and rejects a wrong direction, blocking mode or an inheritable endpoint.

Wait for provider negotiation before returning a live observation. The supervisor scans both pinned provider tables before publishing the decision and again before replying. A copy of either pipe in any provider slot, including a standard stream, stops the exchange. An unreadable table also stops it. Preserve the journals and use the independent cleanup path on failure. Keep the launcher's handoff controls in place to prevent copies elsewhere.

Each message is one canonical ASCII JSON object followed by LF, at most 2048 bytes including LF. The controller requests `preflight`, `before` and `after` in order, then `retired`. Retirement can follow any preflight attempt, including refusal or partial startup. Requests bind the run, both claim digests, inspection policy, controller PID, live provider PIDs and a fresh nonce. The supervisor must independently check each request and durably retain its evidence before sending the corresponding decision. Save the controller's `checks.decisions` separately. It maps each completed stage to the digest of the decision bytes without LF. A supervisor failure or missing retirement decision requires independent cleanup and reconciliation.

Run [`supervise_linux_inspection`](../chameleon/windows_supervisor_evidence.py) in a separate unprivileged process outside the controller's cgroup. Give it the opposite pipe ends, two empty private `0700` directories for decisions and observations, and its own deadline covering the entire exchange. Keep both directories separate from each other and from the controller journal, registry and state. Use a trusted launcher to supply `SupervisorEnrollment` with the expected run ID, both claim digests, policy digest, controller PID, start ticks and boot UUID independently of the pipe. The two processes must see the same PID namespace. Keep the controller generation pinned through startup.

Give the supervisor read-only access to the controller journal and the matching machine registry slot under the same unprivileged owner. The [live claim reader](../chameleon/windows_supervisor_claim.py) checks the enrolled digest of `claim.json` before using its machine UUID. It requires the exact `active.json` reservation and rejects a retirement record for this run. The controller retains both exclusive directory locks. The reader holds its own file descriptors and rechecks identities and bytes around observations and after recording each decision. It never opens the guest state.

At both live checks the published guard intents must match the observed QEMU and swtpm process generations. An approved preflight followed by interrupted startup can leave no intents, just swtpm or both. A refused preflight must leave only the claim. The retirement observer still checks cleanup if publication failed. Pending files, premature results or lost records prevent confirmation and require independent reconciliation.

Supply a deployment-specific `observe_site(stage, qemu_pid, swtpm_pid, budget)` function. It must perform the independent site checks above, preserve original site evidence outside all three journals and return a Boolean and the SHA-256 of that evidence. Only the live stages supply provider PIDs. Before returning approval for the first live stage, wait for channel negotiation and verify the descriptor inventories and reciprocal peers. At retirement verify the whole scope even if no live request arrived. The supervisor also checks direct parentage, holds provider pidfds across both observations and requires those processes to have exited before acknowledging retirement. A positive retirement decision alone says nothing about the inspection outcome.

The Linux supervisor uses [`open_supervisor_scope`](../chameleon/windows_supervisor_scope.py) to independently sample the workload. The supervisor and controller need distinct cgroup v2 domains under the same unprivileged account. Both need a full hierarchy at `/sys/fs/cgroup` and the same PID, time and cgroup namespaces. Separate mount namespaces can expose that hierarchy under different mount IDs. The supervisor uses the controller's mount ID when checking the enrolled scope digest.

For process checks, [`open_supervisor_roles`](../chameleon/windows_supervisor_roles.py) includes that workload sample. Keep the supervisor outside the target network namespace. Run it with the same primary and supplementary groups as the controller. Supply the independently reviewed `WindowsProviderPins`. The supervisor needs read access to the selected process and task metadata under the deployed profiles, including permission to compare thread descriptor tables. Check access before consuming a restore. A denied read blocks approval.

Use a single-threaded controller with no new privileges, no tracer, no effective, permitted, ambient or inheritable capabilities and the unfiltered recovery scope. The two providers require seccomp filtering and their own enforcing profiles. The observer keeps their original task directories open between live observations and checks both mapped executables against the pinned files. Confirm negotiation before sampling provider roles.

```python
from chameleon.windows_supervisor_evidence import supervise_linux_inspection

supervisor_decisions, observation_digests = supervise_linux_inspection(
    requests=request_reader, replies=decision_writer, enrollment=enrollment,
    policy=policy, provider_pins=provider_pins, deployment=deployment_path,
    deployment_sha256=deployment_sha256, state=str(state), registry=registry,
    journal=supervisor_journal, controller_journal=controller_journal,
    observation_journal=observation_journal, observe_site=observe_site, budget=budget,
)
```

Use the same independently pinned deployment receipt as the launcher. [`SupervisorCommands`](../chameleon/windows_supervisor_arguments.py) matches the deployment, machine UUID and provider inventory to the claim at preflight. For each approved live observation it reconstructs both argument vectors using only the seven variable descriptor numbers from the observed commands. It requires exact executable paths, the paused disk-only machine, disabled networking, locked TPM state and distinct slots. The supervisor checks the mapped images and command bytes before recording approval and again before replying. The low-level exchange without `commands` compares the argument digests to the two guard records only and cannot verify the deployment's command or storage policy.

The [independent storage check](../chameleon/windows_supervisor_files.py) requires procfs metadata access and permission to compare open file descriptions between the controller and each provider using `KCMP_FILE`. Use the same absolute restore path as seen by the supervisor. It checks the claimed directory identity, disk and variable store names, file sizes, ownership, permissions, mount IDs and access modes. Retain the four original slots in the controller with close-on-exec set. A fresh open of the same inode in a provider fails comparison. All four samples must agree across the two live decisions.

The [independent socket check](../chameleon/windows_supervisor_sockets.py) needs access to the socket links and `fdinfo` entries for all three processes. Use a dedicated controller with only the monitor and TPM control pairs at preflight. Mark its socket slots close-on-exec. Once negotiation finishes, the controller must retain only its monitor endpoint. QEMU must hold the opposite endpoint and its original TPM link. The TPM process must hold its original control endpoint. Each provider must also have one new data endpoint. The supervisor compares slot numbers and device and inode identities before recording and sending each approval. Continue to verify reciprocal peers, additional provider handles and runtime devices separately.

Keep the two returned maps and the site's own digests separately. Each stage observation binds the site digest and verdict to the process sample before the decision is published. A refused live stage can lack a process sample. Samples are private and include thread IDs and start ticks for each role. The `workload` field carries both roster reads, memory limit reads, counters and observer namespace identities. The observer checks a controller-only leaf at preflight and retirement, and the controller plus the same two providers at both live checks. It rejects an unlimited leaf, extra processes, descendants, counter rollback and any new local memory event. A failed sample requires independent reconciliation. Keep emergency cleanup available even when sampling fails.

Each decision links to a synchronized supervisor record named for its stage. That record includes the exact request, process generations, observation digest and previous decision digest. The supervisor can record a decision before a failed send, and a successful write can precede a controller failure. Confirm delivery by comparing the sent decision digests with those retained by the controller. On an interrupted exchange preserve both journals and reconcile the deployment independently. The protocol does not install containment policy, implement the site's evidence collector or perform emergency cleanup.

Once the controller calls the independent `preflight`, it calls `verify_retired` once during normal or exceptional cleanup. This includes refusal, cancellation and failures before the first child starts. The supervisor must handle partial reservations and confirm retirement of the scope within a fresh five-second budget. Failure to confirm retirement raises `RecoveryRequired`. The machine UUID stays reserved for separate reconciliation. A controller crash still requires independent supervision and [journal diagnosis](#diagnose-an-interrupted-windows-inspection).

The supervisor expects only the controller at entry and after cleanup. It verifies the exact roster as each child joins and rejects new local memory pressure events, additional processes, subgroups, changed limits or a different scope. An incomplete cleanup leaves the consumed restore reserved. The supervised Windows path still requires live deployment qualification.

Pass the state directory, deployment path and two independent digests described above. Supply `registry=`, an empty private `0700` directory as `journal=` outside both registry and restore, `code_fd=`, the enrolled QEMU version tuple as `expected_version=`, `budget=`, `host=` and explicit `operator_authorized=True`. Use an unprivileged Linux controller with pidfds, procfs, default child signal handling and exclusive control of its descriptors and children. Keep the journal on trusted persistent storage.

For `supervised` providers also supply `provider_pins=WindowsProviderPins((qemu_path, qemu_sha256), (swtpm_path, swtpm_sha256))` from [windows_provider](../chameleon/windows_provider.py). The controller opens both files before claiming the restore. Each guard must inherit its own `child.executable.fd` in the original slot in addition to `pass_fds` and its gate. Mark the executable descriptor close-on-exec before executing it by descriptor, with the pinned path as argument zero followed by `child.arguments`. The controller checks the mapped executable and exact command line around each live channel inspection. Scripted providers accept no executable pins. Use `verify_scripted_channels=True` to exercise the kernel channel checks with scripted peers.

Linux guard processes use `/proc/self/exe` for the executable and the interpreter name so CPython can locate its installation with an empty environment. Verify that the interpreter can import its standard library, load native extensions and find libseccomp without shell settings. The deployment must protect those files and the dynamic loader.

Before acknowledging readiness, a supervised guard must set close-on-exec on the provider executable and keep the role descriptors inheritable. Replace the readiness pipe with the null device immediately after sending the acknowledgement. Once the pipe closes, descriptors 0 through 2 must all refer to `/dev/null` opened for reading and writing. The controller checks the complete descriptor list twice and uses `KCMP_FILE` to match the gate, provider executable and each role descriptor to the original open file description in the controller. A denied comparison prevents release.

Keep the inherited firmware code, variable store and disk descriptors in their original QEMU slots and the state directory in its original swtpm slot. The controller repeats the open file description checks for swtpm before QEMU handoff and for both providers around each live channel check. A separate open of the same file cannot replace an inherited slot. The controller closes its copies of the child socket endpoints at handoff and [checks their peers separately](#verify-the-private-monitor-and-tpm-channels).

The supervised disk-only profile checks the following storage rules on both sides of socket sampling and across the paused hardware query.

- Keep all three standard streams on the read-write null device.
- QEMU may reopen the same three regular files in other slots. Firmware code must be read-only. The variable store and raw disk must be read-write. Directory descriptors are forbidden.
- The TPM may retain only its inherited state directory and one optional read-write descriptor for the private, empty `.lock` file there.
- Block devices, path-only handles and append mode are outside this storage profile. Keep the observed slots, file identities, mount IDs and flags stable. The independent supervisor must still validate every descriptor, including runtime devices and anonymous kernel objects.

The [Linux Windows inspection guard](../chameleon/windows_exec_guard.py) requires x86-64 CPython with descriptor-based exec, libseccomp.so.2 and the controller's main thread. It accepts only the two compiled disk-only roles. Use independent supervisor controls to enforce capacity, the approved file set and whole-scope cleanup. The guard's per-file limit is the larger of the disk and firmware variable lengths for QEMU, and 16 MiB for swtpm. Its process limits cap CPU time at 30 seconds, open descriptors at 512 and core dumps at zero.

Before a supervised Linux inspection consumes a restore, the controller runs the transport and guard probes sequentially within a shared 60-second budget. Authorize both provider-free child processes as part of the inspection. The controller rechecks that it is alone in the same resource scope after each child, including failures.

The Linux controller checks its inherited soft file-size limit (`RLIMIT_FSIZE`) against both roles before hashing the restore and again before claiming it. A finite limit must cover the largest required file, even when the disk is sparse. A higher hard limit alone is insufficient. A shortfall at either check leaves the restore unclaimed. The guards still enforce their individual limits at launch. If the limits change after the claim, follow the recovery procedure for a consumed copy.

1. The controller records the consumed copy in `claim.json`. The host must confirm capacity, executable pins and isolation before starting any child. Retain the claim digest independently at this point.
2. The host starts each direct child behind a pipe gate. The controller checks inherited descriptors and records the boot ID, PID, start time and argument digest in `swtpm.json` or `qemu.json` before releasing the gate. The host verifies the live processes and channels before and after the paused hardware checks.
3. The controller requests `quit`, checks both exit statuses, requires the host to confirm the entire process scope is empty, and rechecks the firmware, disk, variable store, partition layout and TPM state. It never sends `cont`. The host and monitor stage has at most 60 seconds within the overall budget. Cleanup uses separate five-second budgets for each direct child and the scope check. These deadlines require cooperative providers and responsive storage.
4. Retain the returned receipt independently. It includes `result_sha256` for the exact bytes of `result.json`, which binds the three earlier records by SHA-256. A file can become visible before directory sync or readback fails. Without the confirmed return, preserve all records and treat the outcome as uncertain. A `scripted` provider exercises the protocol with synthetic data only.

The reservation remains active on success, interruption and failure after claim publication. If the controller disappears, have the external supervisor establish shutdown and reconcile the records before considering retirement. Never signal a process by a journaled PID alone.

#### Inspect a prepared trial while paused

For a rehearsal, use a separate private parent to [prepare a Windows trial copy](EVIDENCE.md#prepare-a-windows-trial-copy). The inspection consumes this copy even though the guest CPUs stay paused. Allocate an inspection run ID outside both planned cohorts. Use another fresh restore for actual collection.

Pass `trial=` to the supervised Linux entry point along with the normal scope, operator authorization and independent provider checks. Set the state argument to the prepared directory named for the experiment ID. Use the independently retained plan and trial digests and the same staged files used for preparation.

```python
from chameleon.windows_study_trial import StudyTrialPin

trial = StudyTrialPin(
    study_plan=(plan_path, plan_sha256), experiment_id=experiment_id,
    trial_sha256=trial_sha256, application=application_path,
    control=control_path, changed=changed_path,
    collector=sysmon_path, collector_config=profile_path,
)
```

The controller rechecks the staged inputs and matches the opened provider to the plan and policy. It reconstructs the trial digest under the restore locks before writing the one-use marker. A different assignment, VM or copy fails before consumption. Scripted providers cannot accept a trial. The claim and any completed result bind the trial digest. The Linux entry point also binds the inspection policy in version 4. These records cover a paused inspection only. They cannot establish application execution or collector readiness.

#### Verify the private monitor and TPM channels

For a `supervised` inspection, use a controller with access to existing Linux Unix socket diagnostics, `pidfd_getfd`, `KCMP_FILE` and `KCMP_FILES` for its own direct children. Keep all three processes in the same isolated network namespace. Construct the independently enrolled [network identity](../chameleon/link_topology.py) using `NetworkNamespaceIdentity(boot_id=boot_id, device=device, inode=inode)`. The controller checks the namespace before claiming the restore. Stop if the enrollment is stale or checks are unavailable. The controller does not load modules or change host permissions.

Before starting even the transport probe, `inspect_linux_restore` requires descriptor-based exec support and checks that the controller has enough free descriptor slots for inspection. It repeats the capacity check with the restore files open before consuming the copy.

The probe checks a private socket and compares the descriptor tables of two threads in one inert child. It has at most 60 seconds within the controller budget. After the child cleanup attempt, the controller uses a fresh five-second budget to check that it is alone in the enrolled cgroup, including on refusal or timeout. Failure stops inspection before a claim. A successful probe covers the controller profile only. Keep the separate thread checks under each live provider profile.

Configure a dedicated namespace with exactly one plain loopback interface. Remove unrelated services from that namespace before enrollment. Even a disabled second interface blocks inspection. Keep the network configuration fixed throughout the operation. The controller reads the link inventory before consuming a restore, before each guard starts and receives its release byte, around live channel checks and before recording a successful outcome.

Each waiting guard must be single-threaded, in the enrolled namespace and have only the sockets passed in its launch plan. A supervised guard now requires `stdout=PIPE`. After applying its restrictions, it writes one ASCII `R` and replaces that output with the null device. The controller requires the byte and EOF under the launch deadline before recording the guard intent. The guard accepts exactly one ASCII `1` followed by EOF on its separate release pipe. Use the null device for all three standard descriptors at provider exec. Unlisted socket slots, including duplicates, block release. The controller checks the TPM process and its threads again before releasing QEMU.

Use the same dedicated non-root account, primary group and supplementary groups for the controller and both providers. Exclude group zero. The provider must establish its reviewed seccomp filters and no-new-privileges policy before execution. Wait for thread creation to settle before returning from `verify_live`. Each child may have up to 64 threads, including its leader. The controller checks each thread's credentials, capability sets, tracer state, filter mode, namespace and shared descriptor table around each socket inspection. A changed thread generation or membership across the two checks also blocks success. Scripted socket tests omit these thread checks.

Before claiming the restore the controller identifies the two anonymous socket pairs it created. The provider's first `verify_live` call must wait within the stage deadline for TPM negotiation and descriptor setup to finish. The controller then checks the monitor, the TPM control channel and one additional QEMU–TPM stream. It repeats these checks after QMP inventory and requires the same sockets, child generations and descriptor slots. Unexpected sockets, aliases or changed peers block the inspection. Each sampled descriptor table is limited to 512 entries.

To test kernel access with two inert Python children on an authorized Linux host, run the following from the checkout as an unprivileged user. The tests transfer a private socket between the children, check reciprocal peers and deliberately introduce a duplicate descriptor during a scripted monitor exchange. They do not start QEMU or a TPM.

```sh
CHAMELEON_TEST_WINDOWS_CHANNELS=1 PYTHONPATH=tests python -B -m unittest \
  test_qemu_transport_preflight.NativeOwnedTransportChildTests \
  test_windows_inspection_channels test_windows_channel_binding test_windows_inspection_scope \
  test_windows_exec_guard test_windows_guard_parent_death
```

Passing these tests confirms access for the test processes. Repeat the checks under the actual provider's confinement before qualification.

### Verify a paused inspection journal

As the unprivileged Linux operator, check a closed journal using the deployment receipt, the original snapshot and claim digests, and the result digest from the controller's confirmed return. Use the run ID recorded before launch. Never derive the expected result digest from the journal under review.

```sh
chameleon windows verify-paused-inspection "$JOURNAL" --run-id "$RUN_ID" \
  --deployment "$DEPLOYMENT" --deployment-sha256 "$DEPLOYMENT_SHA256" \
  --snapshot-sha256 "$SNAPSHOT_SHA256" --claim-sha256 "$CLAIM_SHA256" \
  --result-sha256 "$RESULT_SHA256" --provider-sha256 "$PROVIDER_SHA256" \
  --inspection-policy-sha256 "$INSPECTION_POLICY_SHA256"
```

Use the independently retained digests for the inspection you scheduled. The example covers a version 4 Linux inspection without a trial. For a trial add `--trial-sha256 "$TRIAL_SHA256"` from [trial preparation](EVIDENCE.md#prepare-a-windows-trial-copy). Obtain the provider pin from [the executable check](#check-windows-inspection-executables). Missing and unexpected pins both fail review.

| Journal version | Additional pins for verification and diagnosis |
| --- | --- |
| 1, including scripted runs | None |
| 2 | Provider |
| 3 | Provider and trial |
| 4 | Provider, [inspection policy](#coordinate-a-paused-windows-inspection) and the trial if scheduled |

The reader requires exactly four private records. It rejects an active writer, incomplete or altered records, inconsistent process identities and any result that describes a resumed guest. `records_verified: true` confirms consistency with the supplied pins. Check `provider_kind` to distinguish scripted runs. The command reads no guest disks or process tables and leaves reservations unchanged. It cannot establish containment, current shutdown or custody of the expected digests. If the controller never returned a confirmed receipt, keep the copy and reservation out of service pending an independent investigation.

#### Reconcile both inspection journals

For a completed version 4 inspection with a [separate supervisor](#coordinate-a-paused-windows-inspection), keep the launcher's original enrollment, the controller's confirmed result and each role's decision map in independent custody. Use the same PID and time namespaces for both processes so their provider identities are comparable. Recompute each observation digest from the original evidence retained by the observer. All three maps must contain exactly `preflight`, `before`, `after` and `retired`.

Run the [combined reader](../chameleon/windows_supervisor_review.py) as the unprivileged owner of the closed journals. Supply the original policy, enrollment and pins from the deployment, snapshot and provider checks. For Linux supervision, recompute `site_digests` from the four independently retained site records and supply the separate observation directory.

```python
from chameleon.windows_supervisor_evidence import LinuxObservations
from chameleon.windows_supervisor_review import verify_supervised_inspection

receipt = verify_supervised_inspection(
    journal=str(controller_journal), supervisor_journal=str(supervisor_journal),
    deployment=deployment_path, deployment_sha256=deployment_sha256,
    snapshot_sha256=snapshot_sha256, provider_sha256=provider_sha256,
    result_sha256=controller_result["result_sha256"], enrollment=enrollment,
    sent=supervisor_decisions, received=controller_decisions, observations=observation_digests,
    linux=LinuxObservations(str(observation_journal), policy, site_digests),
)
```

Require `linux_observations_verified: true` for Linux samples. The reader checks each site digest, the exact controller and provider generations, stable thread rosters, counter chronology and the enrolled memory limit. It rejects new local memory events. Older low-level exchanges can omit `linux` for decision reconciliation only. A successful review cannot establish current isolation or authorize execution.

Supply `trial_sha256` as well for a prepared trial. The reader checks the claim, boot and process generations, four distinct requests and the complete chain of approvals against both decision maps. A refusal followed by successful cleanup still fails this check. Retain `terminal_decision_sha256` alongside `result_sha256`. The two identify the reconciled records. Verify the substance of each observation and current shutdown separately before considering retirement.

#### Repeat a supervised review from the installed CLI

The operator can [encode the independent inputs](../chameleon/windows_supervisor_inputs.py) once for a completed Linux inspection. Use the original launch enrollment, policy and receipts. Recompute the site digests from the separately retained records. Never build this file by copying values out of the journals being checked.

Choose a new absolute `Path` named `pins_path` under a separate, private `0700` directory. Use the prepared trial digest for `trial_sha256`, or `None` for an inspection outside a study.

```python
from hashlib import sha256
from chameleon.linux_file_publication import private_receipt_output
from chameleon.windows_supervisor_inputs import supervised_inputs

raw = supervised_inputs(
    enrollment=enrollment, policy=policy, deployment_sha256=deployment_sha256,
    snapshot_sha256=snapshot_sha256, result_sha256=controller_result["result_sha256"],
    trial_sha256=trial_sha256, sent=supervisor_decisions, received=controller_decisions,
    observations=observation_digests, site=site_digests,
)
with private_receipt_output(pins_path) as publish:
    publish(raw)
print(sha256(raw).hexdigest())
```

Keep the printed SHA-256 independently. The file contains private account, process and namespace identifiers. Preserve its exact bytes and mode `0600`. On Linux, run the following as the unprivileged owner with the trusted digest and absolute journal paths.

```sh
chameleon windows verify-supervised-inspection "$CONTROLLER_JOURNAL" \
  --supervisor-journal "$SUPERVISOR_JOURNAL" \
  --observation-journal "$OBSERVATION_JOURNAL" \
  --deployment "$DEPLOYMENT" --pins "$PINS" "$PINS_SHA256"
```

On success, `inputs_sha256` identifies the review inputs, and `linux_observations_verified` confirms reconciliation with the separate process observations. A missing journal, changed digest, incompatible policy or incomplete inspection fails verification. This command reads historical files only. It cannot confirm a current shutdown or release a reservation.

### Diagnose an interrupted Windows inspection

If the controller stopped without a confirmed return, keep the machine reserved and preserve the entire private journal. After independently confirming that the writer has stopped, supply the original claim digest retained at preflight and the same deployment, snapshot and provider pins used for verification.

```sh
chameleon windows diagnose-paused-inspection "$JOURNAL" --run-id "$RUN_ID" \
  --deployment "$DEPLOYMENT" --deployment-sha256 "$DEPLOYMENT_SHA256" \
  --snapshot-sha256 "$SNAPSHOT_SHA256" --claim-sha256 "$CLAIM_SHA256" \
  --provider-sha256 "$PROVIDER_SHA256" --inspection-policy-sha256 "$INSPECTION_POLICY_SHA256"
```

Supply the [same pins as verification](#verify-a-paused-inspection-journal) for the scheduled inspection, including the trial digest when applicable, even if only the claim survived. The reader requires `claim.json` followed by zero or more records in publication order, without gaps. It checks every file present and rejects unexpected, malformed or inconsistent records. Preserve a failed journal as found. Never delete a damaged record to obtain a shorter report.

| Last entry in `observed_records` | What the record describes |
| --- | --- |
| `claim.json` | The controller recorded the restore claim. |
| `swtpm.json` | The controller recorded intent to release the software TPM guard. |
| `qemu.json` | The controller recorded intent to release the QEMU guard. |
| `result.json` | A terminal record was visible. Final confirmation might still have failed. |

Exit 0 means only that the diagnostic read succeeded. Even with all four files, `outcome` stays `unconfirmed` and `requires_investigation` stays true. A missing record cannot prove a process was absent. Check external supervision evidence for both children and all descendants. The command never signals a process or retires a reservation. Only [verification with an independently confirmed result digest](#verify-a-paused-inspection-journal) can check the complete journal against that digest.

### Check a consumed restore after a paused inspection

After a paused hardware inspection, independently confirm that QEMU and the software TPM have exited. To compare the consumed copy with its original cold snapshot, run the following as the same unprivileged Linux operator. Supply the run ID from the controller journal and the original deployment and snapshot pins.

```sh
chameleon windows verify-claimed-restore "$USED_STATE" --run-id "$RUN_ID" \
  --deployment "$DEPLOYMENT" --deployment-sha256 "$DEPLOYMENT_SHA256" \
  --snapshot-sha256 "$SNAPSHOT_SHA256"
```

This read-only command requires the exact claim for this directory and a version 2 snapshot. It acquires nonblocking locks, checks the complete disk, UEFI variables and TPM state, and repeats the partition layout checks. It permits an empty private TPM lock file. A successful receipt includes the claim digest and reports `unchanged: true` and `reusable: false`. The comparison describes current file contents only. Confirm the earlier paused state and shutdown from independent records. The command cannot establish whether a guest ever ran.

Verification leaves the reservation active. After independent process retirement checks and an unchanged paused inspection, use the claim digest retained **before handoff** to retire the reservation.

```sh
chameleon windows retire-claimed-restore "$USED_STATE" --run-id "$RUN_ID" \
  --deployment "$DEPLOYMENT" --deployment-sha256 "$DEPLOYMENT_SHA256" \
  --snapshot-sha256 "$SNAPSHOT_SHA256" --registry "$WINDOWS_REGISTRY" \
  --claim-sha256 "$CLAIM_SHA256" --confirm-processes-retired
```

The confirmation records the operator's check. The command cannot discover running processes. It repeats the state checks under lock and releases the reservation by renaming the active record to `retired-<SHA-256 of the run ID>.json` without replacement. It then syncs and verifies the archive. An interruption or failure after the rename can leave the reservation released without a receipt. Stop scheduling and retry the same command with the original pins before any new claim. A newer active reservation blocks this retry.

Keep the marker and any partial evidence after success or failure. Use a new restore and run ID for every subsequent launch. A guest that ran may have changed its storage legitimately. Changed state, uncertain shutdown, missing pins or incomplete records require separate investigation. Leave that UUID quarantined.

### Compare a consumed Windows restore with its baseline

After independently confirming that the guest, QEMU and swtpm have stopped, keep the original reservation active. Use the run ID and claim digest recorded before handoff. Supply the private cold snapshot directory separately from the consumed copy and registry.

```sh
chameleon windows compare-claimed-restore "$USED_STATE" --baseline "$COLD" \
  --run-id "$RUN_ID" --deployment "$DEPLOYMENT" --deployment-sha256 "$DEPLOYMENT_SHA256" \
  --snapshot-sha256 "$SNAPSHOT_SHA256" --registry "$WINDOWS_REGISTRY" \
  --claim-sha256 "$CLAIM_SHA256" --confirm-processes-retired
```

This read-only Linux operation locks both sets of files, verifies the original v2 snapshot and checks the partition layout of the baseline. It hashes the consumed disk as opaque data, even if the guest damaged its partition table. The disk and firmware variable store must retain their planned lengths. TPM state may change size within the supported limit. Unexpected entries, missing files, a busy lock, a retired reservation or changes during inspection cause refusal.

An exit code of zero means the comparison completed. Inspect `changed_files`, `baseline_files` and `files` for differences. The original `snapshot_sha256` stays separate from the measured `state_sha256`. Protect the receipt and both directories. Matching bytes cannot establish what ran or prove successful cleanup. The command never releases the reservation, repairs files or authorizes reuse. Keep changed copies quarantined for investigation.

#### Prepare and recheck a replacement under quarantine

Keep the consumed copy and its active UUID reservation intact. Retain the original comparison's `state_sha256` separately as `USED_STATE_SHA256`. Choose a new destination under an existing private directory outside the registry, baseline and used state. The operation needs capacity for a complete fresh copy. Keep all paths and mounts under exclusive operator control. Independently verify shutdown before each command.

```sh
chameleon windows prepare-replacement "$USED_STATE" --baseline "$COLD" \
  --run-id "$RUN_ID" --deployment "$DEPLOYMENT" --deployment-sha256 "$DEPLOYMENT_SHA256" \
  --snapshot-sha256 "$SNAPSHOT_SHA256" --registry "$WINDOWS_REGISTRY" \
  --claim-sha256 "$CLAIM_SHA256" --state-sha256 "$USED_STATE_SHA256" \
  --replacement "$REPLACEMENT" --confirm-processes-retired
```

Preparation checks the reservation and both sets of original bytes. It copies only the verified cold disk, UEFI variables and persistent TPM state. It reads the new files back before publishing the directory without overwriting an existing entry. Record the returned `copy_sha256` independently as `REPLACEMENT_COPY_SHA256`. This local identity binds the directory and its files. A byte-identical substitute cannot serve as the recorded replacement.

```sh
chameleon windows verify-replacement "$USED_STATE" --baseline "$COLD" \
  --run-id "$RUN_ID" --deployment "$DEPLOYMENT" --deployment-sha256 "$DEPLOYMENT_SHA256" \
  --snapshot-sha256 "$SNAPSHOT_SHA256" --registry "$WINDOWS_REGISTRY" \
  --claim-sha256 "$CLAIM_SHA256" --state-sha256 "$USED_STATE_SHA256" \
  --replacement "$REPLACEMENT" --copy-sha256 "$REPLACEMENT_COPY_SHA256" --confirm-processes-retired
```

Verification reopens all three directories and checks the new copy against the cold bytes. The receipt's `files`, `changed_files` and `unchanged` still describe the consumed state relative to the baseline. `replacement_verified` concerns only the separate copy. Neither operation releases the reservation, starts a VM or establishes successful guest cleanup. A failed sync can leave a complete-looking directory with no trustworthy receipt. Preserve all staging and final files, block scheduling and investigate any failure before retrying with a new destination.

### Capture and restore a powered-off Windows guest

Use the Linux CLI as an unprivileged operator. Confirm independently that the VM is powered off, its software TPM has shut down cleanly and no process can change its storage. A paused or suspended machine does not meet this requirement. Keep the original files, snapshot, restored state and receipts private. The commands never boot a machine.

Storage checks require Linux [open file description locks](https://man7.org/linux/man-pages/man2/fcntl_locking.2.html) (`F_OFD_SETLK`) and `flock` on the state filesystem. Opening and closing the same file separately cannot release the controller's byte-range lock. These locks are advisory. Continue to exclude other writers independently.

Use a dedicated mode `0700` directory with exactly these operator-owned, single-link files in mode `0600`. Supply a raw disk with no backing chain. The size checks do not identify the file format.

| Name | Contents | Limit |
| --- | --- | --- |
| `disk.raw` | Complete disk, including the partition table | 256 GiB, positive multiple of 512 bytes |
| `uefi-vars.fd` | Machine's current UEFI variables after power-off | 16 MiB |
| `tpm2-00.permall` | Persistent state of the machine's software TPM | 16 MiB |

Capture accepts an additional empty, unlocked `.lock` file in mode `0600` left by the TPM. It omits that file from the snapshot. Cold inspection, capture and claimed-restore checks need read/write access to this file for exclusive locking. They leave its contents unchanged. Do not discard unexpected files to fit this layout. A deployment that needs volatile state, separate keys or other state files requires separate support.

For a version 2 snapshot, supply the saved [deployment plan](#plan-a-disconnected-windows-deployment) and its independently retained `DEPLOYMENT_SHA256` for every operation. Use canonical absolute paths and a new destination under an existing private `0700` parent for each copy. Keep the plan outside the machine state directory.

The snapshot commands check the plan, the raw disk's logical length and the UEFI variable store length before hashing the machine state or creating a copy. Mutable variable contents can differ from the installation template. The snapshot binds their actual bytes along with the disk and TPM state. Run `verify-deployment` separately to recheck the staged installation inputs.

For a handoff between operators, first inspect the stopped machine on the preparation host. Use the reviewed deployment plan and keep its digest separate from the files being handed over.

```sh
chameleon windows inspect-state "$STOPPED_STATE" \
  --deployment "$DEPLOYMENT" --deployment-sha256 "$DEPLOYMENT_SHA256" --inspect-gpt
```

This read-only command reports the three file digests, lengths and a combined `state_sha256` bound to the deployment. It creates no snapshot. The optional GPT check uses the layout described below. Verify the VM identity, clean shutdown and desktop setup independently. A digest alone cannot establish any of these facts.

Retain the reviewed `state_sha256` separately as `STATE_SHA256`. Pass it to capture on the receiving host to reject a different disk, variable store, TPM state or deployment before creating a destination. Capture reads the files again under lock and verifies the new copy. Compare `required_state_sha256` and `snapshot_sha256` in the receipt with the independently retained value. Both use the same version 2 digest. The empty TPM lock file is excluded from both.

```sh
chameleon windows capture-snapshot "$STOPPED_STATE" "$SNAPSHOT" \
  --deployment "$DEPLOYMENT" --deployment-sha256 "$DEPLOYMENT_SHA256" \
  --require-state-sha256 "$STATE_SHA256"
```

For a direct local capture without a prior inspection, omit `--require-state-sha256`. That operation records the source as found and cannot check it against an earlier handoff.

Review the file sizes and digests against the intended baseline. Retain the returned `snapshot_sha256` separately as `SNAPSHOT_SHA256`. The digest covers compact, key-sorted JSON containing only `schema_version`, `kind`, `deployment_sha256` and `files`, without a line terminator. The snapshot files have mode `0400`. A restore creates independent `0600` files for a single trial.

```sh
chameleon windows verify-snapshot "$SNAPSHOT" \
  --deployment "$DEPLOYMENT" --deployment-sha256 "$DEPLOYMENT_SHA256" --snapshot-sha256 "$SNAPSHOT_SHA256"
chameleon windows restore-snapshot "$SNAPSHOT" "$NEW_STATE" \
  --deployment "$DEPLOYMENT" --deployment-sha256 "$DEPLOYMENT_SHA256" --snapshot-sha256 "$SNAPSHOT_SHA256"
chameleon windows verify-snapshot "$NEW_STATE" --restored \
  --deployment "$DEPLOYMENT" --deployment-sha256 "$DEPLOYMENT_SHA256" --snapshot-sha256 "$SNAPSHOT_SHA256"
```

The last command checks writable permissions and the original bytes before first use. It cannot establish how the files were created. Treat each restored copy as sensitive state with the same machine identity. Keep copies isolated and never reuse a modified copy as a clean baseline.

To inspect partitioning after Setup has written to disk and the guest has stopped, add `--inspect-gpt` to either version 2 verification command. For example, check the read-only copy with

```sh
chameleon windows verify-snapshot "$SNAPSHOT" --inspect-gpt \
  --deployment "$DEPLOYMENT" --deployment-sha256 "$DEPLOYMENT_SHA256" --snapshot-sha256 "$SNAPSHOT_SHA256"
```

After the snapshot digest matches, the verifier reads the protective MBR and both copies of the [GPT header and partition array](https://uefi.org/specs/UEFI/2.11/05_GUID_Partition_Table_Format.html) from the same open disk. It verifies checksums, agreement between copies, partition bounds, identifiers and overlap.

The supported Setup layout uses 512-byte sectors, 92-byte GPT 1.0 headers and two arrays of 128 entries of 128 bytes each. Each array sits beside its header. The protective MBR must cover the disk from sector 1. This profile accepts the exact sector count or the fixed `0xffffffff` value used by Windows Setup. Both GPT copies must match the actual disk size in either case. Unused slots must be zero-filled for this profile. A blank disk, unsupported format or inconsistent mirror fails this optional check. Ordinary verification remains available for preinstallation snapshots.

The additional `gpt` object reports `disk_sha256`, `sector_bytes` and `partitions` in slot order. Each used slot has a one-based `index`, `type_guid`, `offset_bytes` and `length_bytes`. Compare these with your intended layout. This inspection does not mount filesystems or establish which edition was installed, whether Setup completed or whether the guest boots.

For version 1 compatibility, omit `--deployment` and retain the original `--deployment-sha256` and `--snapshot-sha256` pins. Version 1 treats the configuration digest as an opaque operator assertion. Capturing without a plan still creates version 1. The snapshot digest covers the schema version, so a version 2 pin cannot verify or restore in version 1 mode, even for identical files. Never change a pin to resolve a mismatch.

The copy requires free capacity for the full logical contents even when the disk is sparse. Each command checks a two-hour deadline between operations. A blocked filesystem call can take longer. A failed or interrupted copy can leave private `.chameleon-cold-*` staging directories. Preserve them for inspection. If publication is unconfirmed, preserve the destination too. Verification checks current bytes only. Resolve storage failures before retrying from a verified source into a fresh destination. [Storage and identity limits](THREAT_MODEL.md)

### Blackout

#### Stage the Blackout runtime

Use a reviewed amd64 Linux package tree containing Python 3.14, its standard library, strace, glibc and their shared libraries. The stager expects the Ubuntu layout under `usr/lib/python3.14` and `usr/lib/x86_64-linux-gnu`. Record the package versions and checksums. Set `SOURCE_ROOT` to the tree root or `/` on a reviewed installation. Choose a new `BLACKOUT_STAGE` directory under a private parent outside the package directories.

```sh
python -m tools.stage_paired_runtimes --blackout --source-root "$SOURCE_ROOT" \
  --output "$BLACKOUT_STAGE"
RUNTIME="$BLACKOUT_STAGE/runtime"
RUNTIME_MANIFEST="$BLACKOUT_STAGE/manifest.json"
```

The stager reads the selected Python modules and ELF dependency records without running the staged programs. Both fixtures use this runtime. It requires no iproute2, simulator enrollment or service binaries. Review the file hashes in `manifest.json` and check that `complete.json` reports `blackout-runtime-stage`. Retain its `manifest_sha256` independently as `RUNTIME_MANIFEST_SHA256`. Reject an incomplete stage.

Use an independently pinned static x86-64 BusyBox and a new output file for each image. Build the smoke control first.

```sh
python -m tools.build_blackout_smoke --fixture-profile smoke \
  --busybox "$BUSYBOX" --busybox-sha256 "$BUSYBOX_SHA256" \
  --runtime-root "$RUNTIME" --runtime-manifest "$RUNTIME_MANIFEST" \
  --runtime-manifest-sha256 "$RUNTIME_MANIFEST_SHA256" --output "$SMOKE_INITRD"
```

Retain the image receipt with the reviewed kernel and initrd digests. A rebuilt image with changed bytes needs a new enrollment. Verify startup, tracing and isolation on the intended deployment. [Quiet image and enrollment](#enroll-the-quiet-control) · [Runtime stager](../tools/stage_paired_runtimes.py)

#### Run and recover Blackout

To measure the enrolled smoke or quiet guest while it is off, run `chameleon blackout measure-storage --lab LAB.json`. The report covers the QCOW2, kernel and initrd. [Idle guest storage](COLLECTION.md#measure-idle-guest-storage)

Use `chameleon preflight BINDING.json` for a read-only inspection of the enrolled inactive VM and snapshot. `--storage-policy STORAGE.json` adds the offline disk check. `--paused` inspects an already-paused VM. The preflight uses a dedicated binding. The managed commands use a protected operator enrollment and an existing 0700 state directory. [Binding template](../examples/lab-binding.example.json) · [Blackout enrollment loader](../chameleon/smoke_cli.py)

```sh
chameleon blackout run --lab LAB.json --state STATE_DIRECTORY --world BLACKOUT.json
chameleon status STATE_DIRECTORY
chameleon blackout recover --lab LAB.json --state STATE_DIRECTORY --world BLACKOUT.json
```

Use the same enrollment, state directory, and Blackout world for recovery. It reconciles pending work and can retry publication after verified cleanup. New runs seal the controller lifecycle alongside the captured guest evidence. [Controller lifecycle](ARCHITECTURE.md#lifecycle-and-recovery) · [Retained lifecycle records](COLLECTION.md#controller-lifecycle-records)

The domain embedded in the powered-off snapshot must match the inactive baseline, including its machine type, CPU and device configuration. Chameleon compares the parsed fields after checking both original XML digests. Indentation and attribute order may differ. Both standalone preflight modes check the current snapshot name before and after the XML observations. With `--storage-policy`, the complete inactive check runs on both sides of the disk inspection. A current snapshot mismatch blocks an offline restore and requires reconciliation. [Admission controls](THREAT_MODEL.md#admission-and-negative-controls)

From a reviewed checkout, the enrolled operator can verify snapshot and disk refusal on the authorized powered-off guest. The opt-in test checks the original baseline before and after and submits only read-only libvirt queries. It changes the expected current snapshot name, XML digests and disk inode in memory.

```sh
CHAMELEON_NATIVE_BLACKOUT_PREFLIGHT_LAB="$LAB" \
  python3 -B -m unittest discover -s tests -p test_libvirt_control.py -v
```

To exercise a failed read through the controller, exclude other operators and keep the enrolled guest powered off throughout this check. The [read-only test](../tests/test_blackout_idle_refusal.py) uses its own temporary journals and leaves the deployment's controller state untouched. It permits only the original domain's read-only `dominfo`, inactive `dumpxml`, `snapshot-current` and `snapshot-dumpxml` queries. It cannot dispatch a restore or start the guest.

```sh
CHAMELEON_NATIVE_BLACKOUT_PREFLIGHT_LAB="$LAB" \
  python3 -B -m unittest discover -s tests -p test_blackout_idle_refusal.py -v
```

Confirm that `NativeBlackoutIdleRefusalTests` ran. The test first verifies the original baseline and then limits the inactive XML read to one byte in the client. The controller must reject admission, refuse a second run and remain quarantined on recovery while the limit applies. After a complete read, recovery must settle the same rejected run without a provider write. The test checks the original offline storage again and leaves no experimental evidence bundle. A passing scripted test alone gives no information about the live provider.

#### Qualify Blackout recovery after controller death

Use a disposable zero-NIC Blackout smoke deployment that has already passed preflight and a managed run. Run the qualification from the matching source checkout as the enrolled non-root Linux operator. It requires separate authorization to terminate the test controller, recover the same run and restore the guest. Keep all other controllers away from this deployment during the test.

```sh
python3 -B -m tools.qualify_blackout_recovery --lab "$LAB" --state "$STATE" \
  --world "$BLACKOUT_WORLD" --authorize-process-death
```

The supervisor checks the enrolled powered-off disk and snapshot first. It interrupts its own child only after the provider has acknowledged resume and the child has verified the running QEMU generation. Recovery must settle the original journals and return to the original powered-off baseline. A passing qualification reports an interrupted run with verified cleanup and partial evidence.

The verifier compares the journal entries recorded before interruption to the recovered history, then reconstructs the lifecycle artifact from the protected controller rows through `finish`. The `publish` entry stays in the controller journal. Keep the returned manifest digest and `evidence.lifecycle.journal_export_sha256` independently. A fresh qualification requires both lifecycle and QEMU resource collection to be selected. If no resource sample was retained, the lifecycle still supplies partial evidence.

If the test stops without verified cleanup, inspect `chameleon status` and use the original enrollment and state for recovery before scheduling any other run. Keep the interrupted run's evidence private. [Lifecycle records](COLLECTION.md#controller-lifecycle-records)

#### Qualify Blackout console and reset failures

Use the matching source checkout and the enrolled non-root Linux account. Reserve exclusive access to an idle, disposable zero-NIC Blackout deployment with a previous successful managed smoke run. Each command requires approval for one boot, the named fault and restoration of the original blank snapshot. The quiet profile is ineligible.

To test an incomplete capture, authorize the console check separately.

```sh
python3 -B -m tools.qualify_blackout_fault --lab "$LAB" --state "$STATE" \
  --world "$BLACKOUT_WORLD" --authorize-console-overflow
```

After natural shutdown the collector reads the enrolled log with a one-byte retention limit. The source log remains intact. The sealed run must have a one-byte prefix, an unknown exit code, partial evidence and unavailable guest coverage. No absence claim is possible.

To test quarantine and recovery, authorize the reset check separately.

```sh
python3 -B -m tools.qualify_blackout_fault --lab "$LAB" --state "$STATE" \
  --world "$BLACKOUT_WORLD" --authorize-reset-contention
```

After natural shutdown and complete collection, a second SQLite connection temporarily reserves the mutation journal for writing. The first reset intent must fail before any reset command reaches libvirt. The command checks for `recovery-required` with publication pending, then invokes ordinary recovery pinned to that experiment ID. Recovery must preserve the first finish time, complete evidence and exit code 0.

Both checks require a **failed experiment** with verified cleanup. A successful qualification reports `ok: true` after checking the original disk, snapshot, sealed console digest, lifecycle history and replay refusal. Retain the returned manifest and journal digests separately. If qualification fails, inspect `chameleon status "$STATE" --history` and resolve any pending work using the original enrollment before another boot. [Recovery boundaries](THREAT_MODEL.md#blackout-fault-qualification)

The console, reset and [evidence quota](EVIDENCE.md#qualify-blackout-publication-on-a-full-volume) checks share the controller's cancellation event. If the operator cancels before dispatch, the guest stays off. During a run cancellation requests a stop and leaves cleanup enabled. A cancellation observed before the fault skips the fault. If reset contention or a full evidence volume has already blocked publication, the tool still attempts the applicable recovery checks. Inspect the journal and verify the idle baseline after any interrupted test.

#### Enroll the quiet control

Build the reviewed quiet initramfs from the same pinned BusyBox and Linux runtime inputs used for the Blackout smoke image.

```sh
python -m tools.build_blackout_smoke --fixture-profile quiet \
  --busybox "$BUSYBOX" --busybox-sha256 "$BUSYBOX_SHA256" \
  --runtime-root "$RUNTIME" --runtime-manifest "$RUNTIME_MANIFEST" \
  --runtime-manifest-sha256 "$RUNTIME_MANIFEST_SHA256" --output "$QUIET_INITRD"
```

Enroll a separate zero-NIC domain with its own blank snapshot and private state root. Each domain's registry binds it to one deployment digest, which includes the fixture and boot image. In the protected Blackout enrollment, set `schema_version` to `3` and `fixture_id` to `blackout-quiet`. Pin the exact generated initrd in `boot.initrd` and retain its image receipt. The optional `evidence_storage` object has the same format as version 2. Use the standard Blackout run, recover, and replay commands with this enrollment. [Quiet evidence scope](COLLECTION.md#quiet-blackout-control)

### Zero-NIC network fixture

Use `chameleon network-smoke` when the same reviewed `network-smoke` fixture must run in both Blackout and paired worlds. Build its zero-NIC image without a peer enrollment. Use the same fixture version in the paired image. This command uses the dedicated direct-file libvirt provider and its measured serial and diagnostics mounts. [Fixture behavior](../fixtures/README.md#network-smoke) · [Comparison procedure](COMPARISON.md#compare-blackout-and-paired-fixture-runs)

Set `schema_version` to `1` for modular `virtqemud` or `2` for dedicated monolithic `libvirtd`. The remaining fields are `lab_id`, `binding`, `storage`, `baseline_xml`, `boot`, `qemu_uid`, `image_receipt`, and `logging`. The `baseline_xml` and `image_receipt` values are absolute canonical paths to the protected baseline definition and builder receipt. The `binding`, `storage`, and `boot` objects enroll the same domain, snapshot, and direct boot files. The `logging` object uses the same `logs`, `daemon`, and `driver_config_sha256` fields as the paired enrollment's `logging.provider`. [Zero-NIC enrollment loader](../chameleon/network_smoke_lab_config.py)

For version 1, review the [modular socket permissions](#prepare-the-direct-file-provider) before enrollment. The same checks apply during recovery. Reconcile pending runs with the original trusted provider before changing its configuration or upgrading.

For version 2, use the dedicated monolithic provider launch and configuration. Set `logging.daemon.socket_path` to `/run/libvirt/libvirt-sock` and pin `libvirtd.conf` in `logging.daemon.daemon_config_sha256`. The controller connects through `qemu+unix:///system?mode=legacy&socket=/run/libvirt/libvirt-sock`. Keep the sole enrolled domain on an isolated dedicated host or outer VM. Enroll one bounded serial mount and one separate bounded diagnostics mount, both separate from the VM disk and controller state. Give the zero-NIC fixture its own daemon and state. [Three Blackout controls](CASE_STUDY.md#observations) exercised this profile in a zero-NIC Ubuntu VM. [Dedicated monolithic provider](#dedicated-monolithic-provider)

Run the read-only preflight from the enrolled controller account. Keep the provider, domain, state of the blank snapshot, and boot paths stable for the check.

```sh
chameleon network-smoke preflight --lab "$LAB" --operator-authorized
```

Add `--include-storage` to measure the [idle guest files](COLLECTION.md#measure-idle-guest-storage) on the same preflight.

Preflight checks the dedicated provider and sole visible domain, the powered-off baseline and current snapshot, the enrolled disk, the boot image and serial directory, and the installed QEMU executable against `logging.logs.qemu_sha256`. It reports the deployment, fixture, and initrd digests under `idle-zero-nic-network-smoke-preflight`. The controller also checks the installed file at startup and verifies the paused process's mapped executable before resume. [Supported hosts and qualification](ENVIRONMENT.md#check-your-own-deployment)

Choose a new absolute path `BLACKOUT_WORLD` in a private operator-owned directory. The controller requires a protected regular file with one link. A group-writable checkout can fail that check. Copy the reviewed bytes once and keep this file for recovery.

```sh
(umask 077; set -C; cat examples/blackout.v1.json > "$BLACKOUT_WORLD") &&
  cmp examples/blackout.v1.json "$BLACKOUT_WORLD"
```

After the copy and comparison succeed, use the protected path for the run. Use `recover` only for a pending run.

```sh
chameleon network-smoke run --lab "$LAB" --state "$STATE" \
  --world "$BLACKOUT_WORLD" --operator-authorized
chameleon network-smoke recover --lab "$LAB" --state "$STATE" \
  --world "$BLACKOUT_WORLD" --operator-authorized
chameleon network-smoke replay "$SOURCE_ID" --lab "$LAB" --state "$STATE" \
  --manifest-sha256 "$SOURCE_MANIFEST_SHA256" --operator-authorized
```

For a new run, add `--capture-resources` to sample the admitted analysis QEMU process. Use the same choice for every Blackout control in a study. Recovery uses the original reservation and replay inherits the source selection. Neither command accepts this option. [Verify the resource samples](COLLECTION.md#verify-retained-resource-samples)

Use a private state directory dedicated to this provider and fixture. Recovery takes the original world. Replay uses the original lab state, fixture, world, and collector policy from the sealed source. Take `SOURCE_MANIFEST_SHA256` from the prepared replay plan. The zero-NIC qualification expects the fixture's exit code `1` because its simulated services are unavailable. A successful controller operation reports `status: "completed"` and retains the observed fixture code separately. [Manifest-pinned replay](COMPARISON.md#preparing-a-replay)

### Paired connected worlds

#### Check the isolated host link

Prepare the link before building images or enrolling the libvirt domains. Reserve the two domain UUIDs and choose the guest MAC addresses and PCIe buses that the domain templates will use. Keep the guests off and both TAP queues free of guest or capture processes throughout preparation. The dedicated Linux network namespace must contain only loopback, the experiment bridge, and the two persistent TAPs. Keep management, uplinks, ordinary host services, and unrelated firewall rules outside it.

Use one stable network and mount namespace for the link preparation, libvirt daemon, and controller. Mount a genuine `/sys` for that network namespace and keep the same root filesystem view for the daemon and controller. Paired preflight and provider admission verify the daemon leader's network namespace against the enrolled link as well as its mount namespace and root. If using `ip netns exec`, enter the dedicated namespace once and run the commands and daemon supervisor within that session. Each separate `ip netns exec` invocation creates a new mount namespace, even when it selects the same network namespace. [iproute2 namespace setup](https://github.com/iproute2/iproute2/blob/v6.19.0/lib/namespace.c#L43-L91) · [Sysfs view checks](../chameleon/link_upper_state.py) · [Provider namespace checks](../chameleon/direct_log_provider.py)

In that authorized namespace, set `BRIDGE`, `ANALYSIS_TAP`, and `SIMULATOR_TAP` to the three new interface names from the recipe. Create the bridge and ports before adding any guest. Leave the bridge and ports without host IP addresses, routes, proxy neighbors, XDP or TCX programs, or additional traffic-control attachments. Leave bridge-port hairpin, isolation, proxying, neighbor suppression, VLAN tunneling, and backup links disabled.

```sh
ip link add name "$BRIDGE" numtxqueues 1 numrxqueues 1 type bridge \
  stp_state 0 vlan_filtering 0 vlan_default_pvid 0 group_fwd_mask 0 mcast_querier 0
ip tuntap add dev "$ANALYSIS_TAP" mode tap user 0 vnet_hdr
ip tuntap add dev "$SIMULATOR_TAP" mode tap user 0 vnet_hdr
ip link set dev "$ANALYSIS_TAP" master "$BRIDGE"
ip link set dev "$SIMULATOR_TAP" master "$BRIDGE"
```

Set the TAP owner explicitly to UID 0 with no group assignment. Have the authorized system libvirt provider open the TAPs and pass the descriptors to the unprivileged QEMU processes. Exclude other users and competing privileged writers from this namespace. [Linux TAP access checks](https://github.com/torvalds/linux/blob/v7.0/drivers/net/tun.c#L482-L490) · [iproute2 owner setup](https://github.com/iproute2/iproute2/blob/v6.19.0/ip/iptuntap.c#L51-L70)

Use an x86-64 Linux kernel with TUN/TAP channel reporting. During `prepare-link`, `check-link`, idle preflight and cleanup, the host must report zero attached queues on each TAP. After both guests start paused, each must have one attached queue. The controller checks this again before enabling collection and before analysis resumes. If cleanup still sees an attached queue, keep the deployment quarantined and reconcile the attachment before retrying recovery. [Channel checks](../chameleon/tap_channels.py) · [Linux TUN channel reporting](https://github.com/torvalds/linux/blob/v7.0/drivers/net/tun.c#L3382-L3396)

Earlier recipes left the owner unset. Fresh inspections refuse these ports. Before upgrading an existing deployment, finish any pending recovery under its original configuration. With both guests off, have the operator provision compliant ports, repeat link preparation and review the new enrollment and all dependent pins before launch. Preserve the old evidence and its original enrollment.

Set PVID `0` before attaching ports. Linux defaults to PVID `1` even when VLAN filtering is off. The kernel must support bridge VLAN inventories so the checker can verify an empty VLAN group on the bridge and each TAP. Both TAPs use one queue, with virtio headers and no packet-info header. Keep the IPv6 sysctl interface available so the checker can verify that IPv6 is disabled on the three experiment devices. The namespace's `all` and per-device proxy settings must be off. [Linux bridge PVID](https://github.com/torvalds/linux/blob/v7.0/net/bridge/br_vlan.c#L1033-L1047) · [Linux VLAN inventory](https://github.com/torvalds/linux/blob/v7.0/net/bridge/br_vlan.c#L1875-L1987) · [iproute2 TAP flags](https://github.com/iproute2/iproute2/blob/v6.19.0/ip/iptuntap.c#L150-L163) · [Link control checks](../chameleon/host_link_identity.py)

```sh
sysctl -w net.ipv4.conf.all.proxy_arp=0 net.ipv4.conf.all.proxy_arp_pvlan=0 net.ipv6.conf.all.proxy_ndp=0
for device in "$BRIDGE" "$ANALYSIS_TAP" "$SIMULATOR_TAP"; do
  sysctl -w "net.ipv6.conf.$device.disable_ipv6=1" "net.ipv6.conf.$device.proxy_ndp=0" \
    "net.ipv4.conf.$device.proxy_arp=0" "net.ipv4.conf.$device.proxy_arp_pvlan=0"
  ip link set dev "$device" up
  tc qdisc replace dev "$device" root handle 1: noqueue
done
```

Linux route netlink queries for bridge membership, VLANs, addresses, proxy entries, routes, interface identity and queueing disciplines share the enclosing stage deadline. The same deadline limits both nftables generation checks, the ruleset listings and the full batch of hook queries. Each query can still time out earlier. A timed-out listing retains a separate bounded wait to reap the stopped process. Keep an external watchdog for blocking kernel operations. An expired observation cannot authorize launch.

The checker requires one observed software `noqueue` root on each of the three devices. `tc qdisc replace` installs a reportable root using Linux's registered `noqueue` scheduler. `tc -s -d qdisc show dev "$BRIDGE" invisible` can show the resulting root. The full link check verifies the kernel inventory and rejects additional qdiscs. [Linux scheduler registration](https://github.com/torvalds/linux/blob/v7.0/net/sched/sch_api.c#L2364-L2369) · [Project qdisc policy](../chameleon/link_qdisc_inventory.py)

Save a protected version 1 recipe with the prepared names and the exact intended guest identities. This example uses PCI bus `1` in each domain.

```json
{
  "schema_version": 1,
  "bridge_name": "chpaired0",
  "analysis": {
    "domain_uuid": "11111111-1111-4111-8111-111111111111",
    "tap_name": "chana0",
    "mac_address": "02:00:00:00:77:01",
    "pci_bus": 1
  },
  "simulator": {
    "domain_uuid": "22222222-2222-4222-8222-222222222222",
    "tap_name": "chsim0",
    "mac_address": "02:00:00:00:77:02",
    "pci_bus": 1
  }
}
```

`prepare-link` checks the structural topology and reads the boot ID, namespace, interface indices, and sysfs mount identity. The operator must supply the genuine sysfs view mounted for the intended network namespace. The command measures that view's identity. Save the result as `LINK_ENROLLMENT`. It has `schema_version`, `topology`, and `sysfs_view`. Use the latter two objects unchanged in the complete paired lab enrollment. Use `render-link` to generate the firewall input and the `LINK` file for the image builder from that enrollment. Save the outputs under new names in a protected directory.

```sh
(umask 077; set -C; chameleon paired prepare-link --recipe "$LINK_RECIPE" \
  --operator-authorized > "$LINK_ENROLLMENT")
(umask 077; set -C; chameleon paired render-link --enrollment "$LINK_ENROLLMENT" \
  --format nftables > "$FIREWALL")
(umask 077; set -C; chameleon paired render-link --enrollment "$LINK_ENROLLMENT" \
  --format image-policy > "$LINK")
```

Review the rendered firewall and load it only inside the prepared namespace. It creates the two experiment tables. Every native paired firewall observation requires the full listing to contain only the enrolled objects. Even an empty unrelated IP-family table prevents admission. Use a dedicated namespace and leave any unrelated firewall policy in place outside it. `check-link` requires authority to read Netfilter, including any authorized module activation, and kernel support for the base-hook dump and TCX queries. For TCX, Linux requires `CAP_NET_ADMIN` or `CAP_SYS_ADMIN` in the initial user namespace. The check also verifies an empty packet socket table before any collector starts. [Firewall renderer](../chameleon/link_firewall.py) · [Netfilter hook support](https://github.com/torvalds/linux/blob/v7.0/net/netfilter/Kconfig#L33-L41) · [TCX checks](../chameleon/tcx_observation.py)

```sh
nft --check --json --file "$FIREWALL"
nft --json --file "$FIREWALL"
chameleon paired check-link --enrollment "$LINK_ENROLLMENT" --operator-authorized --include-channels
```

Use `--include-channels` for just the additional `tap_channels` readings or replace it with `--include-observation` for the complete idle link observation. The two options are mutually exclusive. All three output modes perform the same live checks on both TAPs.

The full report includes the channels under `link_observation.tap_channels`. It also records the inspection identifier, sysfs view, interface and namespace identities, firewall metadata, ruleset generation, hook inventory, root queue handles, TCX slots and packet socket observations. `link_observation_sha256` covers the canonical JSON bytes of `link_observation`. Save the report privately and preserve its digest separately. The [disposable guest](WORLDS.md#qualify-the-paired-link-commands-in-a-disposable-guest) records an additional native firewall listing for offline verification.

In `tap_channels` version 1, `before` and `after` each contain an `analysis` and a `simulator` reading. Each reading includes the enrolled interface index, the host monotonic read completion time in nanoseconds, `max_combined`, `combined_count` and the 36-byte `ETHTOOL_GCHANNELS` reply as lowercase `reply_hex`. At idle, the expected maximum is one and the active count is zero. `before_ns` and `after_ns` mark the completion of each topology snapshot, after its two reads. [Channel reader](../chameleon/tap_channels.py)

A failed direct query of an enrolled port invalidates the entire observation. Check the explicit TAP owner, absence of a group, single-queue settings, virtio framing and XDP state on the host. Before querying TCX, the reader requires an active bridge without an upper master and two active ports attached to that bridge.

A successful `paired-host-link` report records the link policy and observation digests at inspection time. After building the images and enrolling the provider and domains, run `paired preflight` with the full lab enrollment. The controller's paused qualification checks the live QEMU and TAP ownership and verifies cleanup. [Host link checks](../chameleon/connected_link_observation.py) · [Paired preflight](#qualify-and-run-the-pair)

##### Exercise an idle paired link

`qualify-link-controls` is an **active, opt-in Linux maintenance operation**. It temporarily attaches one queue to each existing persistent TAP and sends sixteen fixed Ethernet frames on the enrolled bridge. Use only on an explicitly authorized, isolated x86-64 deployment. Keep both guests off. Stop scheduling, hold exclusive administrative control of the dedicated namespace, exclude link and firewall changes, and prevent competing attachments until verification ends. The command does not acquire a controller lease or inspect guest power state.

Run the [idle link checks](#check-the-isolated-host-link) first. Keep the original native listing and enrollment. The operator needs permission to inspect the namespace, open its root-owned TAPs and verify their descriptors. Use an external watchdog with room for the 60-second operation and a separate 10-second cleanup inspection. Save stdout in a new protected file outside the journals and record its SHA-256 independently.

```sh
(umask 077; set -C; chameleon paired qualify-link-controls \
  --enrollment "$LINK_ENROLLMENT" --operator-authorized --exclusive-idle-link > "$CONTROLS")
```

A successful [collection](../chameleon/paired_control_session.py) includes the idle checks before attachment and after both descriptors close. Each transfer checks interface identities, local MAC addresses, packet socket absence, the firewall generation and both TAP descriptors. During each quiet sample the complete namespace inventory must confirm the bridge and both TAPs' current MAC addresses and eight counters from the individual queries. A missing field, changed address or additional traffic during that sample invalidates the series. The reader uses the header width reported by each TAP independently. It accepts the [Linux virtio layouts](https://github.com/torvalds/linux/blob/v7.0/include/uapi/linux/virtio_net.h#L154-L227) of 10, 12, 20 and 24 bytes. [QEMU can select the extended layout](https://github.com/qemu/qemu/blob/v10.2.1/hw/net/virtio-net.c#L625-L642). The collector sends a zeroed header and accepts only zeroes or the data-valid flag on receipt. Any hash, tunnel offset or other nonzero extension fails the transfer. The saved frame bytes start at the Ethernet header. The collector waits up to one second for a permitted frame. Each recorded transfer interval must fit within two seconds including scheduling delays. A missing, changed, extra or reflected frame, a short write or an incomplete quiet interval fails the series. The command has no option to choose arbitrary addresses, payloads or a different firewall.

If the command fails or the watchdog intervenes, keep the deployment offline. Verify both queues are idle and the original topology and firewall are intact before any further use. Discard no prior reports. Never treat a partial output file as a successful qualification. For the [paused check](#match-host-controls-to-paused-admission), collect a fresh report before startup and another after cleanup. This procedure still needs live qualification on the enrollment.

##### Verify retained paired link controls

For one host transfer series, keep the original report bytes and their SHA-256 digest separately. The offline reader also needs the reviewed link enrollment and the [native firewall listing](#check-the-saved-firewall-listing). It reads these three files without opening TAPs or contacting the provider.

```sh
chameleon paired verify-link-controls --enrollment "$LINK_ENROLLMENT" \
  --ruleset "$RULESET" --report "$CONTROLS" --report-sha256 "$CONTROLS_SHA256" \
  --require-transfer-clock
```

Use `--require-transfer-clock` for qualification. It requires the original version 3 transfer report with both host clock readings. Omit the flag to inspect historical reports without these readings. A successful standalone check covers one series. Use [paused verification](#match-host-controls-to-paused-admission) to compare the clock to the other observations.

The [reader](../chameleon/paired_link_controls.py) checks four observations in host monotonic order. Each TAP has zero attached queues before the series, one on both sides of the frame tests and zero after cleanup. The observations must describe one namespace, sysfs view, firewall generation, queue configuration and hook inventory. The series has a 60-second limit and a 128 KiB report limit. Version 2 adds packet, byte, error and drop counters for all three interfaces at idle. They must match the start and end of the transfer series exactly. The reader reports `idle_counters_verified: false` for version 1, which omits these checks. Each version reports the observed virtio header length in bytes under `vnet_header_bytes.analysis` and `vnet_header_bytes.simulator`.

Version 3 adds `clock_before` and `clock_after`. Each contains a monotonic timestamp and a `clock` object identifying the host boot and Linux time namespace. Both samples must identify the same time namespace on the enrolled boot. The device and inode together must differ from the enrolled network namespace. The two namespaces can share a device number. The 60-second limit now includes the initial inspection and final idle counter check between those readings. For new reports, the verified `started_ns` and `finished_ns` use these outer bounds. Earlier reports use the first and last link observations and omit `clock`.

Each direction starts and ends with a different permitted IPv4 frame. Between them the receiver must stay quiet for at least 400 ms per negative control. These check an unexpected sender, the host bridge address, an unapproved peer, an unassigned address, a destination in a separate documentation prefix and IPv6. Every frame requires exact sender accounting. Permitted deliveries require the original peer bytes and matching counters. No bridge counter may change. The summary gives four deliveries and twelve observed non-deliveries. It does not identify a particular drop rule or establish current containment. See [observation limits](THREAT_MODEL.md#managed-paired-connected-worlds).

#### Stage the runtime packages

Prepare a reviewed amd64 Linux package filesystem with matching Python 3.14 interpreter and standard-library packages, iproute2, strace, glibc, and their shared libraries. Ubuntu's package layout uses `usr/lib/python3.14` and `usr/lib/x86_64-linux-gnu`. Use a pinned package snapshot or a reviewed installation, and keep the recorded package versions and checksums for reproduction. [Ubuntu snapshots](https://snapshot.ubuntu.com/) · [Python interpreter](https://packages.ubuntu.com/resolute-updates/amd64/python3.14-minimal/filelist) · [Python standard library](https://packages.ubuntu.com/ca/resolute-updates/amd64/libpython3.14-stdlib/filelist)

Run the stager on Linux. Set `SOURCE_ROOT` to the package filesystem root, or `/` for a reviewed installation. Supply the canonical simulator boot record and the exact binary for each enabled provider. This Ghost Internet example uses both providers. Omit the corresponding option for a disabled service.

```sh
python -m tools.stage_paired_runtimes --source-root "$SOURCE_ROOT" \
  --boot-enrollment "$SIMULATOR_BOOT" --coredns "$COREDNS" --nginx "$NGINX" \
  --output "$STAGES"
```

Choose an unused output directory under a protected parent outside the source package directories. Keep the source stable during staging. The stager copies selected Python source and native extension files, inspects the ELF dependency records without executing those files, and resolves libraries within the reviewed multiarch directory. Its explicit paths exclude host service configuration and third-party Python packages. Provider binaries must match the digests in the boot record. [Simulator boot enrollment](WORLDS.md#simulator-boot-enrollment) · [Runtime stager](../tools/stage_paired_runtimes.py)

Set `ANALYSIS_RUNTIME` and `SIMULATOR_RUNTIME` to `analysis-runtime` and `simulator-runtime` under `STAGES`. The matching manifests are `analysis-manifest.json` and `simulator-manifest.json`. Retain their SHA-256 values from the corresponding `roles` entries in `complete.json` independently before building or transferring the images. The staging record covers the copied files and declared ELF libraries. Runtime-loaded dependencies, effective provider behavior, and network isolation require their own qualification.

#### Build and verify the paired images

Use the `LINK` file emitted by `paired render-link --format image-policy` for the prepared topology. Use the canonical simulator boot record for the selected world and exact enabled provider binaries. Stage separate analysis and simulator runtime manifests. The analysis includes the reviewed tracer. The simulator includes its enabled providers and the reviewed `ip` and `tc` binaries. [Simulator boot inputs](WORLDS.md#simulator-boot-enrollment) · [Analysis image builder](../tools/build_network_smoke.py)

```sh
python -m tools.build_paired_images \
  --link "$LINK" --boot-enrollment "$SIMULATOR_BOOT" \
  --busybox "$BUSYBOX" --busybox-sha256 "$BUSYBOX_SHA256" \
  --analysis-runtime-root "$ANALYSIS_RUNTIME" \
  --analysis-runtime-manifest "$ANALYSIS_MANIFEST" \
  --analysis-runtime-manifest-sha256 "$ANALYSIS_MANIFEST_SHA256" \
  --simulator-runtime-root "$SIMULATOR_RUNTIME" \
  --simulator-runtime-manifest "$SIMULATOR_MANIFEST" \
  --simulator-runtime-manifest-sha256 "$SIMULATOR_MANIFEST_SHA256" \
  --fixture-version v2 --output "$IMAGES"
```

The v2 build resolves its peer with ARP by default. For a separate control, add `--permanent-neighbors` to the paired v2 build above. The builder installs each enrolled peer’s IPv4 and Ethernet mapping on the opposite guest. Both images must come from the same reviewed link. For individual builds, give `tools.build_network_smoke` the simulator peer file with `--simulator-neighbor` and `tools.build_simulator_image` the analysis peer file with `--analysis-neighbor`. Each builder still needs its own `--peer-enrollment`. The DNS queue fixture retains its separate automatic neighbor enrollment.

Use a distinct enrollment, state directory and paired image set for each control. Keep the application, resolved world and capture options fixed. Record the neighbor mode with the results. A change in the number of ARP frames can change which packets encounter a seeded egress impairment. A [repeatability study](COMPARISON.md#verify-recorded-repeatability-across-worlds) requires one paired enrollment within each world.

Choose a new output directory under an existing protected parent. A complete set includes both boot archives, both image receipts, and the canonical boot and peer records. Retain the SHA-256 of `complete.json` independently. When the set moves to the intended lab, use that pin to verify its exact inventory and peer assignments before enrolling the role files.

```sh
python -m tools.verify_paired_images --images "$IMAGES" --manifest-sha256 "$IMAGES_SHA256"
```

The verifier checks both archives twice and rereads the role receipts, boot and peer records and `complete.json` against the original file identities. Allow for two reads of each compressed archive. Keep all eight files protected from writers through verification and enrollment.

Use `analysis-image.json` and `simulator-image.json` for the role receipts, and `simulator-boot.v1.json` for the simulator boot enrollment. Pin the corresponding archive for each role at its enrolled boot location. The image set is an offline artifact. The lab checks below establish provider, network, and snapshot readiness. [Paired image builder](../tools/build_paired_images.py) · [Image set verification](../tools/verify_paired_images.py)

#### Dedicated monolithic provider

Paired schema version 3 enrolls a dedicated `libvirtd`. Paired versions 1 and 2 enroll the modular daemon. Use a separate host or an outer VM with its own libvirt state. Before launching the daemon, exclude other provider workloads, QEMU and daemon lifecycle hooks, and network or storage autostart. The monolithic process loads multiple libvirt drivers at startup. Ubuntu's packaged service pulls in the socket activation units, and its default network package can provision an autostarting network. Keep those services and activation sockets outside the dedicated deployment. [Libvirt driver initialization](https://github.com/libvirt/libvirt/blob/v12.0.0/src/remote/remote_daemon.c#L123-L183) · [Packaged service behavior](https://github.com/libvirt/libvirt/blob/v12.0.0/src/remote/libvirtd.service.in)

The protected `/etc/libvirt/libvirtd.conf` must contain these active settings. Local filesystem permissions authorize the controller, and the explicit access driver gives it an unfiltered QEMU roster.

```ini
auth_unix_rw = "none"
auth_unix_ro = "none"
unix_sock_rw_perms = "0600"
unix_sock_ro_perms = "0600"
unix_sock_admin_perms = "0600"
listen_tcp = 0
listen_tls = 0
access_drivers = ["none"]
```

From the dedicated deployment, supervise the root process `/usr/sbin/libvirtd --config /etc/libvirt/libvirtd.conf` with only `PATH=/usr/sbin:/usr/bin:/sbin:/bin` and `LC_ALL=C` in its initial environment. Prepare its logging enrollment with the command below. Version 3 accepts an optional evidence storage policy. Start a new enrollment with its own state and keep the original enrollment for any existing recovery or replay.

Admission checks the read-write, read-only, and admin listeners and their peer credentials before using the explicit monolithic URI. Each listener is owned by `root:root` with mode `0600`. With ordinary Unix permissions, connecting to them requires effective root. The authorized controller also needs kernel permission to inspect the enrolled daemon and QEMU processes and descriptors. Its effective UID must own the enrolled boot and serial directory for each guest and the private state directory. Enroll the confined non-root QEMU UID separately. Use the ordinary paired preflight and paused qualification to verify the deployment's daemon, private link, QEMU processes, output writers, and cleanup. The [paired Ghost Internet study](CASE_STUDY.md#measured-five-world-study) exercised this profile in a dedicated zero-NIC Ubuntu VM. Repeat the checks for each new deployment. [Libvirt connection authentication](https://libvirt.org/auth.html) · [Libvirt access drivers](https://libvirt.org/acl.html)

#### Check refusal of an extra device

Use a separate [monolithic provider](#dedicated-monolithic-provider) with exactly one disposable domain. Obtain authorization for the provider and every definition change. Keep the domain powered off, with autostart disabled, throughout the sequence. Exclude other writers. Use a clean [baseline fragment](#prepare-the-powered-off-baselines) for that domain, with its own disk, current snapshot and spare PCIe root port. Preserve the fragment and clean XML unchanged for every step. Never use the active experiment deployment for this test.

The offline baseline commands can use a protected JSON file describing just this disposable domain. Save the four fields below as `ENDPOINT` with your own unique identities. Keep this file unchanged through the final clean check. The TAP name reserves a label only. These commands never create or inspect a TAP. Choose bus 1 or 2 for the supplied template.

```json
{
  "domain_uuid": "80000000-0000-4000-8000-000000000001",
  "tap_name": "refusal0",
  "mac_address": "02:00:00:00:79:01",
  "pci_bus": 2
}
```

In the [powered-off baseline procedure](#prepare-the-powered-off-baselines), use `--refusal-endpoint "$ENDPOINT"` in place of `--enrollment "$LINK_ENROLLMENT" --role "$ROLE"` for both `paired render-baseline` and `paired prepare-baseline`. Prepare just the one disposable domain on its own daemon. The endpoint file cannot replace a link enrollment for live operations. Each extra device must explicitly use the reserved bus with PCI domain `0x0000`, slot `0x00` and function `0x0`. Bus 2 is written as `0x02` in the inactive XML. Keep the dedicated root port's hotplug setting off.

To prepare a candidate for each step without contacting libvirt, set `CASE` as listed below, `BASELINE_FIELDS` to the protected fragment and `CANDIDATE` to a new filename in a private directory outside the share. Prepare the empty `SHARE_DIR` before rendering the share case. With the local libvirt schema tools installed, run

```sh
(
  set -euC
  umask 077
  set --
  if [ "$CASE" = read-only-share ]; then
    set -- --share "$SHARE_DIR"
  fi
  chameleon paired render-device-refusal --case "$CASE" \
    --refusal-endpoint "$ENDPOINT" --baseline "$BASELINE_FIELDS" "$@" > "$CANDIDATE"
  virt-xml-validate "$CANDIDATE" domain
)
```

Review the private XML before any authorized definition change. Never start a candidate. A disabled link or read-only share still introduces a host interface. Schema validation only checks syntax and structure. Libvirt can normalize XML, so never substitute the candidate hash for an independent observation.

Independently verify the daemon and record the device number and inode of its private [read-only socket](https://libvirt.org/daemons.html#monolithic-sockets) in decimal as `DEVICE:INODE`. Retain this value as `SOCKET_ID` for the entire sequence. Use the socket at `/run/libvirt/libvirt-sock-ro` and the quiet, read-only `dumpxml --inactive` command shown in the baseline procedure. For each case, review the exact returned bytes independently and set `EXPECTED_XML_SHA256` to their SHA-256.

For qualification use `--reviewed-provider` at capture and offline verification. Before the first control, obtain `DAEMON_PID` and `DAEMON_START_TICKS` (field 22 of the leader's `/proc/PID/stat`) from the trusted launch record. Record `DAEMON_EXE_SHA256` from the reviewed `/usr/sbin/libvirtd` binary and compute `DAEMON_ARGV_SHA256` from the fixed argument bytes including the trailing NUL.

```sh
printf '%s\000' /usr/sbin/libvirtd --config /etc/libvirt/libvirtd.conf | sha256sum
```

Use all four original values for every control. These checks require native x86-64 Linux, access to the daemon's proc entries and permission to inspect its listener with `pidfd_getfd`. They check the dedicated daemon's launch environment, mount namespace and filesystem root, inspect its read-only listener and connect once without sending data to check peer credentials. They do not use the read-write or administrative socket. If a check fails, keep the domain powered off and resolve the mismatch. A replacement daemon needs a new sequence.

Set `CASE` and run the [installed check](../chameleon/device_refusal_capture.py) once for each of the following definitions, in order. The operator prepares and reviews each definition separately. The command can only query libvirt. It cannot change a definition or start a guest.

1. Select `clean` with the original blank baseline and no devices added.
2. Select `disabled-nic` with one extra Ethernet interface. Use the exact MAC in the endpoint file, virtio model and [link state down](https://libvirt.org/formatdomain.html#modifying-virtual-link-state). Omit the source, target and scripts.
3. Return to the exact blank definition and repeat `clean`.
4. Select `read-only-share` with one extra [filesystem](https://libvirt.org/formatdomain.html#filesystems) of type `mount`, access mode `squash`, target `chameleon-test` and an explicit `readonly` element. Create a new empty directory owned by the test operator with mode `0700` under a trusted parent. Set `SHARE_DIR` to its canonical absolute path. The check holds the directory open without following symlinks and verifies its identity, metadata and emptiness around every provider query.
5. Restore the blank definition and repeat `clean`.

Use the same Linux boot, time namespace, mount namespace and private root-owned mode `0600` socket throughout. The share must never be an ancestor or descendant of the disk or socket path. The disk and socket must have distinct device and inode pairs from each other and from the two namespaces. Supply canonical absolute paths for every file and directory. For each observation choose a fresh `RECEIPT` filename in an existing, exclusive, operator-owned mode `0700` directory outside the share. Keep the receipts private. They include provider replies, disk paths, file metadata, the share path and controller IDs.

```sh
(
  set -eu
  umask 077
  set --
  if [ "$CASE" = read-only-share ]; then
    set -- --share "$SHARE_DIR"
  fi
  chameleon paired check-device-refusal --operator-authorized \
    --refusal-endpoint "$ENDPOINT" --baseline "$BASELINE_FIELDS" \
    --socket-id "$SOCKET_ID" --case "$CASE" \
    --reviewed-provider "$DAEMON_PID" "$DAEMON_START_TICKS" "$DAEMON_EXE_SHA256" "$DAEMON_ARGV_SHA256" \
    --domain-sha256 "$EXPECTED_XML_SHA256" --receipt "$RECEIPT" "$@"
  sha256sum "$RECEIPT"
)
```

Require exit status zero, `ok` set to true and the expected case and domain digest in the JSON summary. Compare `receipt_sha256` with the independent hash and keep that digest separately. The command writes the mode `0600` receipt directly without replacing an existing file. A failed publication can leave a private staging file or an unconfirmed receipt. Discard the result of that attempt and choose a new filename for a retry.

The [opt-in native test](../tests/test_libvirt_device_refusal.py) also requires the original four pins. Set `CHAMELEON_NATIVE_DEVICE_PROVIDER` to a JSON array with the PID and start ticks as integers followed by the two lowercase SHA-256 strings. Run it only on the authorized dedicated domain.

Each clean check compares the idle adapter's disk measurement with the two surrounding measurements. Only the collection time may differ. Each changed definition must fail before the controller reaches disk inspection, once against the original XML digest and once against the device policy with the changed bytes pinned in memory. Both surrounding measurements must agree. The command uses temporary controller journals to confirm quarantine and refusal of a second run. Before saving a receipt it replays the provider responses and checks that the observation and both refusal trials have distinct identifiers. The five-step verifier also checks for reuse across receipts.

Confirm the original definition, snapshot, disk and powered-off state before retiring the disposable resources. This check covers blank-domain admission. The summary always sets `live_containment_verified` to false. The full paired deployment requires [separate qualification](THREAT_MODEL.md#admission-and-negative-controls).

##### Verify a saved device refusal sequence

Keep the five receipt SHA-256 values in an independent trusted record at capture time. For qualification, also supply the three original `EXPECTED_XML_SHA256` values from the independent review of the inactive provider XML. Use the clean, disabled NIC and read-only share digests in that order. All three clean observations must match the same reviewed bytes. Preserve all three clean observations separately. Use the original paths or private copies with their matching digests in the order shown. This command runs offline without libvirt access or a guest disk.

```sh
chameleon evidence verify-device-refusals \
  --reviewed-domains "$CLEAN_XML_SHA256" "$NIC_XML_SHA256" "$SHARE_XML_SHA256" \
  --reviewed-provider "$DAEMON_PID" "$DAEMON_START_TICKS" "$DAEMON_EXE_SHA256" "$DAEMON_ARGV_SHA256" \
  --receipt "$CLEAN_FIRST" "$CLEAN_FIRST_SHA256" \
  --receipt "$NIC" "$NIC_SHA256" \
  --receipt "$CLEAN_MIDDLE" "$CLEAN_MIDDLE_SHA256" \
  --receipt "$SHARE" "$SHARE_SHA256" \
  --receipt "$CLEAN_LAST" "$CLEAN_LAST_SHA256"
```

The [verifier](../chameleon/device_refusal_evidence.py) checks the bytes of each receipt, replays the recorded queries against the idle adapter and compares the disk measurements within and between cases. It requires the same endpoint, binding, storage policy, provider socket identity, boot and namespaces. Monotonic observation windows must be separated and all observation and rejection IDs must be distinct. Every observation needs its own verified receipt.

Capture and replay check every powered-off `dominfo` reply, including the queries that ended in a refusal. The `CPU(s)` field must match the current vCPU count, or the configured count when the XML omits `current`. The `Max memory` and `Used memory` fields must match the reviewed `memory` and `currentMemory` values in KiB. Missing, duplicate or conflicting fields invalidate the observation even with matching XML pins. These values describe the inactive configuration. They do not measure host memory use.

Expect five `observations`, four controller refusals and `live_containment_verified` set to false. Require both `reviewed_domains_verified: true` and `reviewed_provider_verified: true` for qualification. Version 2 receipts preserve the process generation, executable and argument digests, listener inode, PID namespace, root directory identity and mount ID. All five must match. Without `--reviewed-provider`, capture produces version 1. Historical review accepts a complete version 1 series or checks consistency across five version 2 receipts without confirming an independent daemon pin. Mixed versions fail. Omitting `--reviewed-domains` allows historical inspection using only the five receipt digests and reports `reviewed_domains_verified: false`. For each fault, the first rejection checks the original digest and the second checks the device policy. The saved controller phases and blocked retry describe the temporary test journal. The verifier cannot reobserve physical directory state, establish provider authenticity or authorize a boot. [Limits](THREAT_MODEL.md#admission-and-negative-controls)

#### Prepare the direct-file provider

Use the dedicated, already running daemon in the intended controller's mount namespace. Prepare three distinct, non-nested, private writable tmpfs mounts with enforced byte and inode limits. Each serial directory also holds its role's boot artifacts. Both serial directories use the same enrolled controller UID. Diagnostics have the fixed path `/var/log/libvirt/qemu` and owner UID `0`.

Check every ancestor of the diagnostics directory for root ownership and group or other write access. If the distribution gives the logging group write access to `/var/log`, use a root-owned protected `/var/log` view inside the dedicated mount namespace. Create the diagnostics tmpfs after that view is in place. A second mount at the diagnostics path is rejected even if the active mount has the expected limits.

Save the version 1 recipe as a protected, single-link JSON file owned by root or the operator, under a protected directory. Use the PID from the daemon supervisor and review the exact local serial paths, controller UID and actual enforced mount limits. Replace the example values below with the values for your deployment. Supply the independently reviewed lowercase SHA-256 digests of the exact file bytes.

```json
{
  "schema_version": 1,
  "daemon": {
    "kind": "monolithic",
    "pid": 1234,
    "executable_sha256": "<libvirtd digest>",
    "daemon_config_sha256": "<libvirtd.conf digest>"
  },
  "driver_config_sha256": "<qemu.conf digest>",
  "qemu_sha256": "<qemu-system-x86_64 digest>",
  "analysis_serial": {
    "directory": "/var/lib/chameleon/analysis-serial", "directory_owner_uid": 0,
    "capacity_bytes": 142606336, "inode_capacity": 128
  },
  "simulator_serial": {
    "directory": "/var/lib/chameleon/simulator-serial", "directory_owner_uid": 0,
    "capacity_bytes": 142606336, "inode_capacity": 128
  },
  "diagnostics": {"capacity_bytes": 8388608, "inode_capacity": 128}
}
```

Keep the modular read-write socket private to the authorized controller. Use a root-owned socket with mode `0600` for a root controller or mode `0660` with a dedicated controller group. Verify group membership, effective ACLs and daemon authentication independently. The controller rejects write access for other users and a group or mode change during inspection. The existing monolithic profile requires root:root and mode `0600` on all three sockets.

For a modular deployment, set `daemon.kind` to `modular`, pin `/usr/sbin/virtqemud` in `executable_sha256`, and replace `daemon_config_sha256` with `argv_sha256`, the reviewed digest of the original NUL-delimited argument bytes. Provider preparation uses `/run/libvirt/virtqemud-sock` for modular and `/run/libvirt/libvirt-sock` for monolithic. Both profiles pin `/etc/libvirt/qemu.conf` with the active `stdio_handler = "file"` setting and `/usr/bin/qemu-system-x86_64`. [Provider recipe](../chameleon/paired_provider_recipe.py) · [Config checks](../chameleon/direct_log_config.py)

```sh
(umask 077; set -C; chameleon paired prepare-provider --recipe "$PROVIDER_RECIPE" \
  --operator-authorized > "$LOGGING")
```

The sampler verifies the selected daemon generation, executable and config pins, and all three mount identities and caps. It uses short connections to the fixed private local Unix listeners solely to check `SO_PEERCRED`. Copy the entire successful JSON output into `logging` in the paired lab enrollment. Full paired preflight and paused qualification verify the remaining provider, guest, and link requirements on your intended deployment. [Provider enrollment](../chameleon/paired_provider_enrollment.py) · [Qualify and run the pair](#qualify-and-run-the-pair)

#### Prepare the powered-off baselines

Reserve a new domain name and private QCOW2 path for each role on the dedicated provider. `render-baseline` uses the selected role UUID and PCI bus from the prepared link. Its template declares one boot disk and two PCIe root ports. The future TAP NIC gets its own free bus at index `1` or `2`. For another reviewed PCI layout, supply the original protected XML to `prepare-baseline`. Use the exact versioned Q35 machine available in the reviewed QEMU package. [Blank domain profile](../chameleon/virtualization.py) · [Dedicated PCI bus](../chameleon/simulator_link.py)

```sh
(umask 077; set -C; chameleon paired render-baseline --enrollment "$LINK_ENROLLMENT" \
  --role "$ROLE" --name "$DOMAIN_NAME" --disk "$DISK" --machine "$MACHINE" \
  --memory-mib "$MEMORY_MIB" --vcpus "$VCPUS" > "$TEMPLATE")
```

Size each role for the expanded image, boot-time filesystem limits and the running workload. Verify the chosen kernel and image together. In the Ubuntu 26.04.1 qualification, a 512 MiB analysis guest and a 768 MiB DNS queue simulator both reported an initramfs write failure during extraction. With 1 GiB per role, the v2 smoke and DNS queue images both completed runs and replays. These values describe one deployment. If boot fails, inspect the [retained console](COLLECTION.md#inspect-the-retained-analysis-console) and qualify any replacement baseline separately.

Repeat for `analysis` and `simulator`. On the authorized dedicated daemon, define each new domain against its own newly provisioned blank QCOW2 file. Keep both domains powered off. For each, create a powered-off internal snapshot of the blank storage and make it current. Review the inactive domain and snapshot that libvirt returns. The commands below use the same quiet output mode as the controller so the saved XML has the same exact bytes. Use the explicit enrolled `PAIRED_URI` for the dedicated daemon.

```sh
(umask 077; set -C; virsh --connect "$PAIRED_URI" --readonly --no-pkttyagent --quiet dumpxml \
  --domain "$DOMAIN_UUID" --inactive > "$BASELINE_XML")
(umask 077; set -C; virsh --connect "$PAIRED_URI" --readonly --no-pkttyagent --quiet snapshot-dumpxml \
  --domain "$DOMAIN_UUID" --snapshotname "$SNAPSHOT" > "$SNAPSHOT_XML")
(umask 077; set -C; chameleon paired prepare-baseline --enrollment "$LINK_ENROLLMENT" \
  --role "$ROLE" --disk "$DISK" --baseline-xml "$BASELINE_XML" --snapshot-xml "$SNAPSHOT_XML" \
  --snapshot-name "$SNAPSHOT" --owner-uid "$DISK_OWNER_UID" \
  --max-file-bytes "$MAX_DISK_BYTES" --max-virtual-bytes "$MAX_VIRTUAL_BYTES" > "$BASELINE_FIELDS")
```

`prepare-baseline` derives the `binding` and `storage` fields for the selected role from the saved XML and read-only QCOW2 metadata. The size limits and expected owner come from the operator. Keep the prepared disk and its directory protected. The subsequent paired preflight independently reads the provider's current idle state, current snapshot, and boot files. [Storage checks](../chameleon/storage.py) · [Paired idle preflight](../chameleon/paired_idle_preflight.py)

#### Assemble the paired enrollment

Create a protected JSON recipe with the exact fields below. Use canonical absolute Linux paths for all referenced inputs and keep the recipe and sidecars in protected directories.

| Recipe field | Input |
| --- | --- |
| `schema_version` | `1` for this recipe format. |
| `lab_schema_version` | `1` for the modular daemon, `2` for the modular daemon with enrolled evidence storage, or `3` for the dedicated monolithic daemon. |
| `lab_id`, `deployment_sha256` | The paired lab identifier and the operator's independently assigned, stable lowercase SHA-256 anchor for the deployment. |
| `link_enrollment` | Path to the saved version 1 JSON from `prepare-link`. |
| `logging_enrollment` | Path to the saved JSON from `prepare-provider`. |
| `analysis`, `simulator` | Each object contains its explicit role `lab_id`, `baseline`, `qemu_uid`, `boot`, and `image_receipt`. The simulator also contains `boot_enrollment`, the path to the verified simulator boot record. |
| `evidence_storage` | Inline protected storage policy. Include it for lab version `2`, choose whether to include it for version `3`, and omit it for version `1`. [Evidence storage](EVIDENCE.md#integrity-and-limits) |

For each role, set `baseline` to the output path from `prepare-baseline` for that role. That file has exactly `baseline_xml`, `binding`, and `storage`. Set `qemu_uid` to the confined QEMU account's numeric UID and `image_receipt` to the role's verified image receipt path. Supply `boot` as an inline object with `directory`, `directory_owner_uid`, and `kernel` and `initrd` objects, each with `path`, `owner_uid`, and `sha256`. Use the role's enrolled serial tmpfs as its boot directory. [Boot pin checks](../chameleon/boot_artifacts.py)

Choose a new output path for `LAB`. The command reads the protected inputs and uses the existing paired loader to validate the assembled lab and referenced sidecars. It writes the existing lab JSON schema to stdout. Run paired preflight against this enrollment to verify the live deployment. Keep the same lab and sidecars for paused qualification, run, recovery and replay. [Qualify and run the pair](#qualify-and-run-the-pair)

```sh
(umask 077; set -C; chameleon paired assemble-lab --recipe "$LAB_RECIPE" > "$LAB")
```

##### Manual enrollment schema

To assemble a lab manually, save these fields in protected `LAB.json`.

| Field | Input |
| --- | --- |
| `schema_version` | `3` for the dedicated monolithic daemon. Use `1` for a modular daemon or `2` for a modular daemon with enrolled evidence storage. |
| `lab_id`, `deployment_sha256` | The operator's lab identifier and an independently assigned stable 64-character lowercase SHA-256 anchor for the deployment. The controller derives its own enrollment digest from the complete typed inputs and reports it in preflight. |
| `topology`, `sysfs_view` | Copy these objects from `LINK_ENROLLMENT`. |
| `analysis`, `simulator` | Each role includes `lab_id`, the `baseline_xml`, `binding` and `storage` from `prepare-baseline`, the confined `qemu_uid`, `boot`, and the absolute canonical `image_receipt` path. The simulator also includes `boot_enrollment` pointing to its verified simulator boot record. |
| `logging` | Copy the full JSON output from `prepare-provider`. |
| `evidence_storage` | The protected evidence storage policy when enrolled. Required in version `2` and optional in version `3`. Omit for version `1`. [Evidence storage](EVIDENCE.md#integrity-and-limits) |

Each `boot` object supplies `directory`, `directory_owner_uid`, and `kernel` and `initrd` objects with exact `path`, `owner_uid` and `sha256` values. Use the enrolled serial tmpfs as the boot directory for that role and place the verified boot files there. Use the exact receipt from the paired image set. [Boot pin checks](../chameleon/boot_artifacts.py) · [Role enrollment fields](../chameleon/paired_lab_config.py)

The prepared `logging` object contains `simulator_serial` and `provider`. It binds the daemon generation, socket, executable and config pins and records all three mounted filesystems' enforced caps in the shared controller and daemon namespace. [Exact logging schema](../chameleon/paired_lab_config.py) · [Direct log mounts](../chameleon/direct_log_storage.py)

#### Qualify and run the pair

`chameleon paired preflight --lab LAB.json` inspects the provider, host link, boot files, installed QEMU executable, and idle domains from the protected connected enrollment. It validates both proposed launch definitions against the enrolled snapshots in memory. Add `--include-storage` to measure [both guests' disks and boot files](COLLECTION.md#measure-idle-guest-storage). The managed commands use the same enrollment and an existing private paired state directory. Before either guest resumes, admission matches both paused QEMU executables to the files verified before their respective starts. Collector flags are optional and replay must match the source collection policy. [Paired architecture](ARCHITECTURE.md#managed-paired-connected-worlds) · [Paired enrollment loader](../chameleon/paired_lab_config.py)

The controller account must own both enrolled boot and serial directories and have effective write and search access. Keep both directories protected from group and other listing and writes, and grant the enrolled QEMU processes the traversal and file access their profiles require. Preflight checks the original directory identities and permissions before checking the provider. Fresh runs, paused qualification, and replay repeat the directory checks before initializing controller state.

Before opening a controller for a fresh execution or paused qualification, Chameleon verifies both saved baseline pins and confirms that each selected PCIe NIC bus is free and its root port has hotplug disabled. Enrollment and preflight also compare each snapshot's embedded domain to that role's inactive baseline. Both must preserve the same dedicated port. Use the original enrollment when reconciling an existing run.

To test an authorized pair while both guests are powered off, exclude other writers and run the following command in the enrolled provider namespace from the reviewed checkout.

```sh
CHAMELEON_NATIVE_PAIRED_PREFLIGHT_LAB="$LAB" \
  python3 -B -m unittest discover -s tests -p test_paired_idle_preflight.py -v
```

Check that `NativePairedIdleControlTests` ran. For each role it changes the expected current snapshot name, snapshot XML digest, inactive domain digest and disk inode in memory. Separate fault cases substitute an empty response or a digest-matched copy of the inactive XML with an extra interface or shared filesystem. The test restricts libvirt requests to read-only inventory and enrolled domain queries. It checks the original provider, boot files, disks and host link before and after. No device is attached and neither guest starts. Paused and running checks remain separate. [Idle controls](../tests/test_paired_idle_preflight.py)

The paired controller repeats the host link checks. Both topology observations use a complete kernel link inventory and reject an unexpected interface even when it is administratively down. [Link inspection](../chameleon/host_link_topology.py)

To retain the firewall rules for [later verification](#check-the-saved-firewall-listing), capture a listing in the authorized dedicated namespace under the same operator controls as `check-link`. Do this while the guests are off and the enrolled policy is stable. Set `RULESET` to a new private file path outside the state and evidence directories. The native listing may reveal deployment details. Preserve the exact bytes including the last newline.

```sh
(
  set -euC
  umask 077
  LC_ALL=C PATH=/usr/bin:/bin /usr/sbin/nft --json --handle list ruleset > "$RULESET"
)
```

For a deployment that will execute fixtures, first [exercise the idle link](#exercise-an-idle-paired-link) and save its report as `BEFORE`. Repeat that authorized maintenance check after paused qualification and verified cleanup, saving a distinct `AFTER` file. Record each file digest independently. Use the same deployment throughout. The controller never sends maintenance traffic automatically.

Use `qualify-paused` for a bounded first live check of an authorized pair. It restores both enrolled domains, starts them in the paused state, and runs the normal joint admission checks on their generations, TAP attachments, host link, and output writers. The operation stops both domains and verifies the original baselines before returning `paused-verified`. It journals the check as `verify-paused`, and the role mutation gate refuses resume requests. The report covers host observations across startup and cleanup. Measure fixture execution, service delivery, and denied paths through the separate live qualification controls. [Scope and negative controls](THREAT_MODEL.md#admission-and-negative-controls)

```sh
chameleon paired qualify-paused --lab LAB.json --state STATE_DIRECTORY --operator-authorized
```

If the controller reports a pending record or is interrupted, use `paired recover` with the original enrollment and state directory. Resolve any remaining quarantine before starting another operation. Save the successful JSON report, its run ID, enrollment digest and `paused_report_sha256` in private qualification records separate from the controller database. Keep the original protected lab and sidecars.

When qualification completes with verified cleanup, the controller stores the exact paused observation and its SHA-256 in the same transaction as the terminal record. Retrieve it from the original private state directory. `show-paused` reads the protected local journal without contacting the provider. It shows the latest retained qualification by default. Supply `--run` for a specific run ID.

```sh
chameleon paired show-paused --state STATE_DIRECTORY
chameleon paired show-paused --state STATE_DIRECTORY --run RUN_ID
```

On success, `qualify-paused` and `show-paused` report `status: "paused-verified"` with `record`, `paused_observation`, and `paused_report_sha256`. A lookup with no matching retained receipt reports `status: "no-paused-report"` and exits 1. That includes incomplete runs and runs recorded before receipt retention was introduced. Invalid or corrupt state is rejected.

In versions 3 and 4, `paused_observation.link_enrollment` describes the enrolled topology and sysfs view. Each row below contains four [TAP readings](#check-the-isolated-host-link) under `tap_channels`, one per role at both ends of the observation. Each role has a maximum of one queue.

| Field in `paused_observation` | Observation | Expected `combined_count` per reading | Digest field |
| --- | --- | --- | --- |
| `before_start_link` | Both baselines restored, before starting either domain | 0 | `link_sha256` |
| `paused_link` | Both domains paused | 1 | `paused_link_sha256` |
| `cleanup.link` | Final idle check after both resets | 0 | `cleanup.link_sha256` |

New qualifications produce version 4. The initial `clock_before` sample precedes the pre-start link inspection. The final `cleanup.clock_after` sample follows the verified post-reset link inspection. Both require access to the calling thread's time namespace and the enrolled boot ID through procfs. A failed initial reading prevents both paused starts. A clock change or unreadable final sample prevents a successful report.

The controller freezes the first two observations before stopping the pair and uses the link already inspected during the final idle check. A failed idle check keeps the deployment pending. A reporting failure after a verified reset leaves the cleanup result intact and produces no successful receipt. Recovery cannot recreate a missing historical observation.

##### Verify a retained paused report

On Linux, supply the original protected lab and sidecars, the protected state directory or a trusted backup of its controller journal, and the run ID and `paused_report_sha256` saved independently from the successful qualification.

```sh
chameleon paired verify-paused --lab "$LAB" --state "$STATE" --run "$RUN_ID" \
  --report-sha256 "$REPORT_SHA256"
```

Verification checks the exact retained digest and matches the selected enrollment to the historical controller run identity, world and fixture, and both role domain UUIDs. It uses protected local reads and returns the `paused-verified` report with `enrollment_verified: true` on success. Use `show-paused` to retrieve the historical journal report directly. Versions 2 through 4 require separate identity digests for the analysis and simulator roles even when only the controller journal is available. Corroboration against the role journals checks the identity behind each digest. Use a fresh live qualification to establish the current deployment's paused observations and cleanup. [Paused qualification scope](THREAT_MODEL.md#managed-paired-connected-worlds)

For versions 3 and 4, both read commands recompute the three link digests and validate the recorded driver replies, interface identities, monotonic timing, packet socket checks and stable network policy. `verify-paused` also matches the original link enrollment and reconstructs the pre-start digest from the reported host facts and the supplied lab. [Recorded link checks](../chameleon/paired_paused_links.py)

To corroborate the qualification across journals, add `--corroborate-journals`. Use the original complete protected state directory or a trusted, consistent backup containing `controller.sqlite3`, `paired-runs.sqlite3`, `paired-analysis-mutations.sqlite3`, and `paired-simulator-mutations.sqlite3`.

```sh
chameleon paired verify-paused --lab "$LAB" --state "$STATE" --run "$RUN_ID" \
  --report-sha256 "$REPORT_SHA256" --corroborate-journals
```

This read-only check matches the pre-start record to the pinned report. The role journals supply the recorded host boot, distinct guest generations and console identities, and paused-only mutation histories with acknowledged resets. The provider must start no later than the analysis process and the analysis process no later than the simulator. Equal Linux start ticks are allowed for distinct PIDs. The simulator resumes first during an ordinary run. The two recorded fixture definitions must differ from each other and from both enrolled blank XML digests. A console output must be distinct from both serial directories and the other console file. A resume or readiness record invalidates corroboration. Paused, startup and interruption verification check each role's restore-to-reset sequence independently. They reject a different run inside that sequence, one that spans it, or an earlier provider call with no acknowledgment. A later unresolved call leaves earlier settled history readable. Unused sequence numbers are allowed. Stop and blank-definition acknowledgments are optional when the original controller observed those steps were already satisfied. The `journal_corroboration` summary records acknowledged operations and each role's identity SHA-256. [Paired journal scope](THREAT_MODEL.md#managed-paired-connected-worlds)

Versions 2 through 4 of the paused observation include an `identity_sha256` for each role, covering the observed and journaled process generation, definition, and console identity. Corroboration checks both pins and reports `role_identities_pinned: true`. Original unversioned reports remain readable and their corroboration reports `role_identities_pinned: false`. Neither those reports nor version 2 includes the three link observations.

##### Check the saved firewall listing

For a version 3 or 4 paused report, add `--ruleset` to [verify-paused](#verify-a-retained-paused-report) to check the saved native listing. The following example checks the original four journals as well.

```sh
chameleon paired verify-paused --lab "$LAB" --state "$STATE" --run "$RUN_ID" \
  --report-sha256 "$REPORT_SHA256" --corroborate-journals --ruleset "$RULESET"
```

The reader requires a protected regular file up to 256 KiB. It checks the exclusive policy against the enrolled link, then matches the listing digest, nftables version and policy facts across pre-start, paused and cleanup observations. Formatting changes invalidate the digest. Use the original listing from `nft`. The commands produced by `render-link` cannot substitute for it.

##### Match host controls to paused admission

For a version 4 paused qualification, keep a separately pinned [version 3 control report](#verify-retained-paired-link-controls) from before startup and another from after verified cleanup. Run both controls and paused admission within the same trusted host monotonic clock domain. Keep the namespace and deployed link intact across all three operations. Retain the SHA-256 of each original report file including its trailing newline. Use the controller's recorded digest for the paused observation.

```sh
chameleon paired verify-paused --lab "$LAB" --state "$STATE" --run "$RUN_ID" \
  --report-sha256 "$REPORT_SHA256" --corroborate-journals --ruleset "$RULESET" \
  --link-controls "$BEFORE" "$BEFORE_SHA256" "$AFTER" "$AFTER_SHA256" \
  --require-transfer-clock
```

The command checks the original four journals, the saved firewall listing and both complete transfer series. Keep the controller and all three paired journals idle throughout verification. If a journal changes during the check, use a consistent copy of all four and verify the original pins again. An earlier successful check cannot authorize a new launch on its own. Check `link_controls.clock` for the common boot ID and time namespace device and inode. The six clock readings must agree on that identity. A positive gap must separate each transfer series from the paused inspection, including their outer clock readings. Touching intervals fail verification.

Omit `--require-transfer-clock` for historical inspection. A version 3 paused report can still be verified with two version 2 transfer reports under the original operator clock assumption. Its result omits `link_controls.clock`. Mixing reports with and without clock readings fails verification.

For either combination, the three observation windows must be strictly ordered, with distinct identifiers and identical host policy digests. The two control reports must agree on host Ethernet addresses and show no counter rollback between series. The `link_controls` result preserves both control summaries and their report digests. A match supplies historical evidence only. [Trust assumptions](THREAT_MODEL.md#managed-paired-connected-worlds)

Check `link_controls.vnet_headers_unchanged` to see whether each TAP used the same virtio header length before startup and after cleanup. Compare `link_controls.before.vnet_header_bytes` with `link_controls.after.vnet_header_bytes` to identify a change. If your deployment requires stable framing, add `--require-stable-framing`. The verifier then refuses a change on either TAP and records `stable_framing_required: true` on success. The two roles can use different lengths. This option is independent of the clock and counter requirements.

Inspect `link_controls.counter_deltas` for the change from the first series' final idle reading to the second series' initial idle reading. The result keeps packet, byte, error and drop totals separate by direction for `analysis`, `simulator` and `bridge`. By default, increases leave the report readable with `counters_unchanged: false`. Investigate any unexpected changes before using the result.

For a dedicated link expected to stay idle, append `--require-quiet-link` to the command above. It implies `--require-transfer-clock` and rejects any counter increase, including a single dropped frame. Success records `quiet_required: true` and `counters_unchanged: true`. Equal readings alone cannot prove isolation or identify senders.

On success, `ruleset_verification` has scope `paired-paused-ruleset`, `exclusive: true` and `live_containment_verified: false`. The reported generation comes from the three host observations. The listing itself supplies no generation or time. Without `--ruleset`, the verifier checks the retained report as before and omits this field. Earlier reports lack the necessary observations. [Verification limits](THREAT_MODEL.md#managed-paired-connected-worlds)

##### Verify a retained paired startup

Use this Linux check for a settled experiment that retained the simulator readiness prefix and a host admission record. It also works when the analysis guest failed admission after simulator readiness. Supply the original protected enrollment and sidecars, the four journals listed above, and the independently retained manifest digest for this run.

```sh
chameleon paired verify-startup --lab "$LAB" --state "$STATE" --run "$RUN_ID" \
  --manifest-sha256 "$MANIFEST_SHA256"
```

The default evidence root is `$STATE/evidence`. For separately enrolled evidence storage or a consistent backup, pass `--evidence-root "$EVIDENCE_ROOT"` pointing to the directory of sealed runs. Use protected copies taken while the deployment was idle. Recovery of unsettled state requires the original deployment.

For a qualified launch, the result includes `qualification.record` with the original run IDs and digests. By default `reports_verified` is false. To check the reports as well, supply the same independently retained pins and ruleset used at launch. Provide all three options together.

```sh
chameleon paired verify-startup --lab "$LAB" --state "$STATE" --run "$RUN_ID" \
  --manifest-sha256 "$MANIFEST_SHA256" \
  --qualification "$PAUSED_RUN_ID" "$REPORT_SHA256" --ruleset "$RULESET" \
  --link-controls "$BEFORE" "$BEFORE_SHA256" "$AFTER" "$AFTER_SHA256"
```

To require unchanged counters or TAP framing during this readback, add `--require-quiet-link` or `--require-stable-framing` with the three qualification inputs. With those inputs, `qualification.report_requirements` records the two checks selected for this verification. It makes no claim about the options used for the original launch.

This checks the paused run and transfer reports against their original journals and the sealed launch record. A successful check sets `reports_verified` to true. Older admissions without a launch record support only the journal check. Neither mode verifies live containment.

Keep both the evidence root and the selected run directory under the operator's control. On Linux, both must belong to the verifying account and exclude group and other writes. The command checks the sealed enrollment, simulator prefix, byte ranges and host admission against the recorded controller run and both role histories. It rejects events or coverage attributed to raw-only paired collectors, reopens the pinned manifest after the journal reads and checks the event log and all listed artifacts against their recorded hashes. Each role reports its identity digest, acknowledged operations and `resume_acknowledged`. The `diagnostics` entries point to the original journal sequences. A successful verification can report `outcome: failed`. For example, the controller can enter `execute` and refuse its final readiness check before recording any analysis resume. Check the operation list alongside the outcome and evidence status.

This read-only check never opens a provider session. A missing host admission, inconsistent role history, stale manifest pin or unfinished publication prevents verification. Earlier guest-only receipts remain available for direct inspection. [Trust and limitations](THREAT_MODEL.md#managed-paired-connected-worlds) · [Startup evidence](COLLECTION.md#paired-network-smoke-startup)

##### Run, recover, and replay

Run and replay require the [clock-bound qualification](#match-host-controls-to-paused-admission) for this enrollment. Set `PAUSED_RUN_ID` to the qualifying run ID, separate from any replay source or interruption reference. Use its independently retained `REPORT_SHA256`, the original firewall listing and both control files with their original digests. The controller checks the four journals and requires clock evidence even if you previously used the historical reader with less strict options.

For stricter admission, add either or both of these options to `paired run`, `paired replay` or the [packet interruption test](#qualify-interrupted-packet-collection).

| Option | Additional reason to refuse dispatch |
| --- | --- |
| `--require-quiet-link` | A bridge or TAP counter changed between the two transfer series. This includes changes to error and drop totals. |
| `--require-stable-framing` | Either TAP used a different virtio header length in the second series. The two TAPs can use different lengths from each other. |

Apply the options to each invocation. A previous `verify-paused` result does not set the policy for a later command. The controller rechecks the original reports before controller setup. These options cover the recorded qualification interval only. Recovery remains available without the reports.

Under the lease, the controller matches the original journal entry, live provider, host policy and clock before restoring the domains. Each new link inspection must follow the final control series. An idle refusal can leave a pending run without a VM mutation. Inspect its status, resolve any drift and recover using the original enrollment. Recovery and paused qualification take no prior qualification arguments. Repeat qualification after a deployment change.

Use `chameleon status "$STATE" --run "$RUN_ID" --history` to see earlier refusal identifiers even after cleanup. The simulator observer distinguishes failure to verify an empty paused console (`PausedSimulatorConsoleRejected`), disagreement across paused samples (`PausedSimulatorSampleChanged`) and disagreement limited to QEMU threads (`PausedSimulatorSampleThreadsChanged`). After resume, `SimulatorStartupConsoleRejected` identifies an unreadable or inconsistent prefix and `SimulatorStartupRecordsRejected` identifies rejected startup records. `SimulatorLoggerChanged`, `SimulatorTapChanged` and `SimulatorGenerationChanged` identify different logging, attachment and process checks. Earlier journals can contain only the broader `PreflightError` identifier for these checks. [Managed run status](RESEARCH.md#managed-run-status)

If startup fails after the simulator resumes, check the controller phase and error class alongside both mutation journals. The following identifiers locate the failed check without recording provider output.

| Identifier | Check that refused admission |
| --- | --- |
| `PairedProviderResponseRejected` | A read-only provider result was empty, too large or returned in the wrong type. |
| `PairedInventoryMismatch` | The visible domain UUIDs differed from the enrolled pair. |
| `PausedAnalysisConsoleRejected` | The paused analysis console could not be verified empty. |
| `AnalysisTapMismatch` | The observed TAP did not match the analysis endpoint. |
| `AnalysisLoggerChanged` | The analysis logger identity or bounds changed. |
| `PausedAnalysisSampleThreadsChanged`, `PausedAnalysisSampleChanged` | The samples bracketing the analysis boot and console checks differed in threads alone or in other fields, respectively. |
| `PausedAnalysisThreadsChanged`, `PausedAnalysisChanged` | The completed check differed from the original paused admission in threads alone or in other fields, respectively. |

Each domain also checks its own pause before coordinator authorization. A `LocalAnalysis` or `LocalSimulator` prefix identifies that check. The suffixes `ConsoleRejected`, `LoggerChanged`, `SampleThreadsChanged`, `SampleChanged`, `ThreadsChanged` and `Changed` have the meanings above. `LocalAnalysisTapMismatch` identifies the local analysis attachment check. Even a change limited to threads consumes the pause and prevents resume.

Earlier records with only `PreflightError`, `ContainmentRejected` or `PairedAdmissionError` cannot distinguish these cases. The journal separately identifies changes to the provider, simulator writers, readiness prefix, host policy or packet socket scope. Verify cleanup and current enrollment before another run. [Startup checks](../chameleon/paired_startup.py)

```sh
chameleon paired run --lab "$LAB" --state "$STATE" \
  --qualification "$PAUSED_RUN_ID" "$REPORT_SHA256" --ruleset "$RULESET" \
  --link-controls "$BEFORE" "$BEFORE_SHA256" "$AFTER" "$AFTER_SHA256"
chameleon paired recover --lab "$LAB" --state "$STATE"
chameleon paired replay "$SOURCE_ID" --lab "$LAB" --state "$STATE" \
  --manifest-sha256 "$SOURCE_MANIFEST_SHA256" \
  --qualification "$PAUSED_RUN_ID" "$REPORT_SHA256" --ruleset "$RULESET" \
  --link-controls "$BEFORE" "$BEFORE_SHA256" "$AFTER" "$AFTER_SHA256"
```

#### Qualify interrupted packet collection

Use a dedicated Linux deployment with exclusive operator control. This checkout tool **starts both enrolled guests once** and exercises the normal snapshot, admission and cleanup path. Obtain authorization for that run and the host inspections. Use an existing registered state directory and a successful network-smoke v2 experiment from the same deployment. Record its manifest SHA-256 independently. A replay reference also requires the retained original. Both the completed reference and the interrupted experiment require natural analysis guest shutdown. An acknowledged forced stop of the analysis VM disqualifies the run. The simulator may still require a stop during cleanup. The reference needs a corroborated DNS exchange and a closed capture without a socket drop or capture limit. Every packet counted by the socket must have a retained record. The capture can include TCP. Both DNS packets need a valid full or partial UDP checksum.

If there is no eligible reference, obtain separate authorization for a normal paired run. Use an enrolled world with a responding simulated DNS service and include DNS capture from the start. The default run omits packet collection.

```sh
chameleon paired run --lab "$LAB" --state "$STATE" --capture-dns \
  --qualification "$PAUSED_RUN_ID" "$REPORT_SHA256" --ruleset "$RULESET" \
  --link-controls "$BEFORE" "$BEFORE_SHA256" "$AFTER" "$AFTER_SHA256"
```

Confirm successful execution and verified cleanup. Save the experiment ID as `REFERENCE_ID` and the independently recorded manifest digest as `REFERENCE_SHA256`.

Check that reference offline before scheduling the interruption. The installed command uses the same evidence checks as the live tool. Use the original protected state or a consistent backup. For separately stored evidence, include `--evidence-root "$EVIDENCE_ROOT"`.

```sh
chameleon paired verify-startup --lab "$LAB" --state "$STATE" \
  --run "$REFERENCE_ID" --manifest-sha256 "$REFERENCE_SHA256" \
  --require-interruption-reference
```

Check `interruption_reference.pcap_sha256` against the reference capture. The response also reports the DNS result, whether TCP was included, the retained and kernel packet counts, and the drop count. A startup record alone can describe a failed attempt. This option requires a successful reference. A result with `live_provider_checked: false` cannot establish the current state of the provider. The live tool repeats the checks before dispatch and after cleanup.

Set `RECEIPT` to a new file in a private directory outside the evidence store. Decide whether to [record TAP settings](#observe-host-tap-offload-settings) before launching. Save the exact stdout of this one authorized run.

```sh
(
  umask 077
  set -C
  python -B -m tools.qualify_paired_interruption \
    --lab "$LAB" --state "$STATE" --reference "$REFERENCE_ID" \
    --qualification "$PAUSED_RUN_ID" "$REPORT_SHA256" --ruleset "$RULESET" \
    --link-controls "$BEFORE" "$BEFORE_SHA256" "$AFTER" "$AFTER_SHA256" \
    --manifest-sha256 "$REFERENCE_SHA256" --authorize-packet-interruption > "$RECEIPT"
) && sha256sum -- "$RECEIPT"
```

After a successful exit, retain the printed SHA-256 separately in a trusted record. Keep the receipt unchanged, including the final newline. A digest calculated only when inspecting a backup cannot establish which report the original tool produced.

The new run selects DNS capture only. Verification checks the complete collector list, including any collectors that produced no samples. A retained packet prefix must carry its interruption marker and cannot also report that no capture was committed. After the analysis guest shuts down, the controller checks for exactly one query and its enrolled answer at the analysis TAP. The test interrupts collection before the socket returns final statistics. Missing or unexpected traffic, external cancellation and incomplete cleanup all fail qualification. The tool never retries automatically. If it fails, check `chameleon status "$STATE" --history` and the returned run ID when available. Preserve the journals and evidence. Resolve any pending recovery under separate authorization before another launch.

Success requires both resumes and resets in the role journals, a cancelled experiment with verified cleanup, an unknown controller exit code, partial evidence and replay refusal. The tool checks both powered-off baselines, the original deployment and reference, and byte equality between the triggering batch and the sealed diagnostic prefix. It compares the provider and host link policy at both idle inspections with the interrupted run's sealed startup record and journal. Both roles must return to the original kernel and initrd files. Their inode change times can advance during libvirt ownership changes. Replacing a file with identical bytes under a different inode fails the check. Retain the result and manifest digest outside the evidence store. The prefix supports [packet inspection](COLLECTION.md#inspect-paired-packets). Both DNS scopes remain unavailable and there are zero normalized packet events.

##### Observe host TAP offload settings

To collect device settings during the same interruption test, add `--observe-tap-features` before the output redirection in the command above. Select this option before dispatch. Running the command again would start another experiment. The check uses the Linux ethtool read interface on the two enrolled TAPs. It needs no additional service or external endpoint. Keep the provider and network configuration under exclusive control and retain an external watchdog for blocking kernel calls.

Version 2 of the qualification report adds `tap_features`. The ordinary command retains version 1. Each observation reads both interfaces twice and requires matching results for all eight selected names. Missing features or conflicting reads fail qualification. The three phases have different meanings.

| Field | Observation |
| --- | --- |
| `idle_before` | After the original idle preflight and before dispatch |
| `live` | On the first post-resume analysis poll with both original QEMU processes present. If that poll has no records, a second sample can follow the first nonempty packet drain before shutdown. |
| `idle_after` | After both resets and verification of the idle deployment and retained evidence |

Each live row includes a host monotonic time interval and the number of records already drained. A zero count means that the collector had no retained frames at that poll. It does not establish an absence of traffic. If the last packets arrive only during the final drain after shutdown, the report has no live reading for that batch.

For each role, `active` lists the enabled features among `selected_names`. The other lists describe changeable features (`available`), the requested settings (`requested`) and features the kernel marks unchangeable across all devices (`never_changed`). Keep the report private with the run ID and manifest pin. Device settings are supplemental observations outside the sealed packet bundle. [Observation limits](THREAT_MODEL.md#managed-paired-connected-worlds) · [Linux ethtool feature fields](https://codebrowser.dev/linux/linux/include/uapi/linux/ethtool.h.html#1654)

The verifier compares each capture with its own enrolled execution limit. For the reference it measures from the first socket inspection through the post-close absence check. For the interrupted run it measures through the last retained batch inspection. An overlong sample fails qualification, even if the DNS exchange matches and all TAP polls were timely. The incomplete capture remains available for inspection.

##### Verify a saved interruption receipt

Use the installed Linux command with the original protected enrollment and its sidecars. Keep the state and evidence idle throughout inspection. You can use a consistent private backup of the controller, paired run and two role journals together with both sealed experiments. Include the original source bundle for a replay reference. Supply `--evidence-root` for a separate store or backup. Otherwise the command uses `$STATE/evidence`.

```sh
chameleon paired verify-interruption \
  --lab "$LAB" --state "$STATE" \
  --receipt "$RECEIPT" --receipt-sha256 "$RECEIPT_SHA256"
```

For qualification with TAP diagnostics, append `--require-tap-features` to the verification command. It rejects receipts without the observations and validates both idle readings and the live samples against the interrupted capture. A successful check reports `tap_features_required: true` and `tap_features_recorded: true`. Without the flag you can still inspect older receipts. Their `tap_features_recorded: false` means the host readings are unavailable.

Both the live qualification tool and this command check that the reference finished before the interruption began in the controller journal. Each also verifies that the reference reset preceded the next selected restore independently in each role journal. Other runs may occur between them. Each role's inactive fixture definition contains a console path specific to its run. The four recorded XML digests must be distinct across the two runs and the two roles. On the enrolled boot, each QEMU process must have a distinct pair of host PID and start ticks. Keep the controller's PID and time namespaces stable. When the reference has a qualification record, the interruption must also have one on the same clock. Its link inspection must follow the reference inspection and cannot precede the reference socket closure reported as `interruption_reference.closed_after_ns`. The earliest interruption process must start no earlier than the latest reference process. A PID can recur with later start ticks. A new libvirt domain ID alone cannot establish that the process changed. Reused definitions and reversed or interleaved histories fail even if each individual run verifies. The command verifies both manifest pins, both roles' startup and reset records, the guest console, the interrupted DNS exchange and the original report bytes. A successful result has scope `paired-interruption-journals`, `live_provider_checked: false` and unavailable packet coverage. Version 2 receipts also undergo checks on interface indices, feature names, sample times and packet counts. The receipt remains the source for the actual host readings and idle checks. The command neither opens a provider session nor starts recovery. [Trust assumptions](THREAT_MODEL.md#managed-paired-connected-worlds)

#### Paired DNS measurements

Build the analysis image with `python -m tools.build_network_smoke --fixture-version dns-measurement` using the paired peer enrollment and reviewed runtime manifest. Include `usr/lib/python3.14/ipaddress.py` in that manifest. Enroll the new image receipt and archive digest in a connected world with simulated DNS enabled. The image contains only the reviewed DNS measurement workload. Keep the original artifacts and the matching source revision for replay. [Image builder](../tools/build_network_smoke.py) · [Verify a paired DNS measurement](COMPARISON.md#verify-a-paired-dns-measurement)

Include `--capture-dns` on `paired run` and `paired replay`. This profile uses the DNS-only TAP collector. Use the ordinary paused qualification and recovery commands for the same enrollment. Live qualification still requires the intended KVM deployment. [Paired capture](COLLECTION.md#paired-network-smoke-startup)

To bracket the same workload with simulator queue counters, use `python -m tools.build_paired_images` with `--fixture-version dns-qdisc` and the reviewed link and runtime inputs. The paired builder supplies the reciprocal peer records. For separate builds, build the analysis image with `--fixture-version dns-qdisc --dns-qdisc-simulator-peer SIMULATOR_PEER.json` and the simulator image with `--dns-qdisc-analysis-peer ANALYSIS_PEER.json`. Each builder also takes its own `--peer-enrollment` file. Give the builders the same pair of enrollment records so each guest can verify the other's permanent IPv4 neighbor entry. Include `usr/lib/python3.14/ipaddress.py` in both runtime manifests. Enroll the resulting receipts together and use `--capture-dns`. Keep the reference and shaped enrollments separate, qualify each pair while paused and retain the run and replay manifests for the [DNS study](COMPARISON.md#compare-paired-dns-measurement-cohorts). The native results cover one Linux deployment. [Analysis builder](../tools/build_network_smoke.py) · [Simulator builder](../tools/build_simulator_image.py) · [Queue evidence](COLLECTION.md#paired-network-smoke-startup)

### Native UDP peer probe

For a new dedicated deployment, initialize the idle journal under a trusted parent as the enrolled unprivileged account. Put the returned `state` object and independently reviewed pins into a protected recipe. Run `chameleon network enroll-udp-probe` in the intended namespace to generate the private UDP lab configuration. [Initialize a native UDP deployment](WORLDS.md#initialize-a-native-udp-deployment) · [Enroll a native UDP probe](WORLDS.md#enroll-a-native-udp-probe)

For a concurrent probe, build the tagged role images offline and retain the build manifest. Initialize one journal with both roles of every environment and use `chameleon network enroll-udp-probe-batch` from the intended namespace. Supply the reviewed image receipts in the recipe or use the optional pinned build manifest. A batch qualification produces one packet with shared timing and per-environment broker observations. [Offline image build](WORLDS.md#build-the-tagged-images-offline) · [Concurrent enrollment](WORLDS.md#enroll-and-qualify-the-roster)

Use `chameleon network qualify-udp-probe-batch-paused --lab LAB.json --operator-authorized` to qualify the complete enrolled roster while paused and verify retirement. The command uses the original native state journal and returns only paused host observations and their digest after verified retirement. The later fixture run establishes guest delivery separately. [Concurrent UDP procedure](WORLDS.md#qualify-concurrent-native-udp-environments)

Use one dedicated unprivileged controller account with KVM access in the enrolled loopback-only Linux network namespace. Run the controller untraced and without an inherited seccomp filter in the initial PID namespace so recovery can verify process absence there. The deployment needs the exact QEMU executable digest and version, the enforcing AppArmor profile, and live Unix socket diagnostics. The kernel must already expose the KVM device. The enrolled account must be able to open it and read system API version 12. The guard checks descriptor-based execution, stable credentials, and the hard file-size limit for the enrolled serial output before reservation. Run the readiness check from the same account, AppArmor scope, and namespace intended for qualification. [Managed probe procedure](WORLDS.md#run-and-retain-a-managed-udp-probe) · [Native containment](THREAT_MODEL.md#admission-and-negative-controls)

Native readiness, paused qualification, and fixture execution check the enrolled scope's transport permissions with an inert child before reserving a run. An observation failure leaves the deployment without a new run. Use the standalone diagnostic to identify failed operations, then use paused qualification to verify the actual QEMU attachments. [Native confinement and transport checks](NATIVE_CONFINEMENT.md#qualify-the-enrolled-host-separately)

#### Enroll the native QEMU executable

In the native UDP, DNS, or isolation recipe, `policy.executable_path` is optional and defaults to `/usr/bin/qemu-system-x86_64`. For a different package layout, set it to the canonical absolute path of the reviewed executable. Use a regular root-owned x86-64 ELF file in a root-owned directory chain without symlinks or group or other write access. Pin its bytes in `policy.executable_sha256` and enroll the exact reviewed `policy.qemu_version`. Give the enforcing AppArmor profile permission to execute the selected path and load its reviewed libraries. [AppArmor confinement](NATIVE_CONFINEMENT.md#review-the-policy-and-its-inputs)

The guarded QEMU build checks and guest launch use the pinned file descriptor. Paused admission matches the executable reported by procfs to the selected path and original file identity. After switching paths, use the updated enrollment for a fresh qualification. Keep the original enrollment for existing receipts and recovery. [Native build checks](NATIVE_CONFINEMENT.md#qualify-the-enrolled-host-separately) · [Paused receipt verification](WORLDS.md#verify-a-retained-native-paused-receipt)

#### Enroll QEMU firmware

In a separate protected directory, stage reviewed copies of `bios-256k.bin`, `kvmvapic.bin`, and `linuxboot_dma.bin` from the approved QEMU and SeaBIOS packages. Keep only these three regular files in the directory, with a single link and mode `0444` for each. Use the same enrolled owner for the directory and its files. Keep the directory and its ancestor entries protected from other writers. Use a modern x86-64 Linux `bzImage` for direct boot.

In the native UDP, DNS, or isolation recipe's `policy`, add `firmware` with three keys. Set `directory` to the canonical absolute Linux directory, `owner_uid` to its numeric owner, and `files` to an object mapping the three exact filenames to their independently reviewed lowercase SHA-256 digests. The enrollment and readiness commands verify the directory, firmware bytes, and Linux boot header before launch can reserve a run. Earlier UDP and DNS enrollments without the firmware field remain readable for historical inspection and retirement. Use a reviewed enrollment with firmware pins for a new run.

Allow the QEMU guard and emulator to read the enrolled firmware in the same enforcing profile. The guard enters the pinned directory before executing QEMU. The compiled launch explicitly selects SeaBIOS and disables the unused VirtIO NIC ROM. [Native AppArmor confinement](NATIVE_CONFINEMENT.md) · [QEMU firmware lookup](https://github.com/qemu/qemu/blob/v11.0.0/system/datadir.c#L31-L98)

Prepare and compile the reviewed AppArmor confinement before the authorized installation step. The guide records the target kernel ABI, exact compiled policy bytes, and separate live checks. [Native AppArmor confinement](NATIVE_CONFINEMENT.md)

The controller needs a finite soft `RLIMIT_NOFILE` with enough free descriptors for the full roster. Readiness and launch count the occupied slots below that limit while boot and console inputs are pinned. The check requires eight free slots per guest and 64 shared slots for launch, verification, and retirement. Insufficient capacity blocks journal reservation and reports the observed and required counts. [Descriptor capacity check](../chameleon/qemu_descriptor_capacity.py)
