# Contributing

Read the [architecture](docs/ARCHITECTURE.md), [threat model](docs/THREAT_MODEL.md), and [release gates](docs/ROADMAP.md#release-gates) before making a change. Keep changes focused and include tests for state transitions, validation, error reporting, and cleanup when those contracts change.

Use `develop` as the shared integration branch. Open contributions against it and keep each change independently testable. Merge a qualified stable version into `main` at its tested commit. The [release gates](docs/ROADMAP.md#release-gates) apply to the final package versions and files.

Use Python 3.12 or newer. Run portable tests from the repository root.

```sh
python -m unittest discover -s tests -v
git diff --check
```

The [Windows CI job](.github/workflows/ci.yml) checks local file handling, offline trace inspection and evidence comparisons. Run its Python command from the repository root with `PYTHONPATH` set to `tests`. The job uses synthetic records. Windows guest qualification requires the [separate deployment checks](docs/ROADMAP.md#v08-windows-guest-analysis).

The Windows evidence matrix covers CPython 3.12 and 3.13 on Windows and Ubuntu. To reproduce the trial checks, set `PYTHONPATH` to `tests` and run the following command. The portable tests check argument handling. An unprivileged Linux account also exercises [trial preparation](docs/EVIDENCE.md#prepare-a-windows-trial-copy), refusal before handoff and [journal diagnosis](docs/INSTALL.md#diagnose-an-interrupted-windows-inspection) with synthetic inputs and scripted providers.

```sh
python -B -m unittest test_windows_observation_plan test_windows_study_trial test_windows_inspection_diagnosis test_windows_provider
```

Use the release gates to plan checks on authorized, dedicated hosts. Record the command, revision, dependency versions, and outcome in the private test record. Keep lab identities, local configuration, and raw captures outside the published repository. Keep changes coherent and describe design changes in the relevant public specification. [Release gates](docs/ROADMAP.md#release-gates)

## Prepare the source distribution

Use a trusted full checkout at the reviewed commit. Choose a fresh directory outside the checkout for `DOWNLOAD`. Supply the approved 40-character Git commit ID in `RELEASE_COMMIT` and the distribution version without a leading `v` in `CHAMELEON_VERSION`.

```sh
set -eu
umask 077
version=${CHAMELEON_VERSION:?missing version}
archive="${DOWNLOAD:?missing directory}/chameleon-$version.tar.gz"
test ! -e "$archive"
git -c tar.umask=0002 archive --format=tar.gz --prefix="chameleon-$version/" \
  --output="$archive" "${RELEASE_COMMIT:?missing reviewed commit}"
source_sha=$(sha256sum "$archive" | cut -d ' ' -f 1)
python -B -m tools.verify_release_source "$archive" --version "$version" \
  --commit "$RELEASE_COMMIT" --source-sha256 "$source_sha"
```

Require a successful receipt with `scope` equal to `verified-release-source`. Check the file count, commit and digest before recording the result. The command reproduces the exact archive, compares the member names, modes and contents to Git, and applies the committed ignore rules. Review tracked changes for sensitive data and licensing separately. The digest computed here records the build output. For an independent [download check](docs/INSTALL.md#prepare-a-source-archive), use the digest from the authenticated inventory.

## Sign a release inventory

Only the authorized release maintainer signs the reviewed assets. Use a dedicated offline Ed25519 signing key and distribute the exact public key file digest through a separate trusted channel. Keep private keys outside the checkout, builds, CI and downloads.

Start with the three final [release assets](docs/INSTALL.md#verify-a-signed-release) in a fresh, protected directory. Set `CHAMELEON_VERSION` to the distribution version without `v`. On Linux, create the checksum file with lowercase SHA-256, two spaces, the exact filename and LF for each row. Sign these bytes using [OpenSSH file signing](https://man.openbsd.org/ssh-keygen).

```sh
set -euC
version=${CHAMELEON_VERSION:?missing version}
sha256sum "chameleon-$version-core.zip" "chameleon-$version.tar.gz" \
  "chameleon_research-$version-py3-none-any.whl" > SHA256SUMS
ssh-keygen -Y sign -f "${SIGNING_KEY:?missing signing key}" -n chameleon-release-v1 SHA256SUMS
```

Run the [offline verification](docs/INSTALL.md#verify-a-signed-release) from an independent trusted checkout before distribution and again on the downloaded assets. The signature covers the final checksum list. Changing any asset requires a fresh review and signature. Test keys never authorize a release.
