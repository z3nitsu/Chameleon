# Contributing

Read the [architecture](docs/ARCHITECTURE.md), [threat model](docs/THREAT_MODEL.md), and [release gates](docs/ROADMAP.md#release-gates) before making a change. Keep changes focused and include tests for state transitions, validation, error reporting, and cleanup when those contracts change.

Use `develop` as the shared integration branch. Open contributions against it and keep each change independently testable. Merge a qualified stable version into `main` at its tested commit. The [release gates](docs/ROADMAP.md#release-gates) apply to the final package versions and files.

Use Python 3.12 or newer. Run portable tests from the repository root.

```sh
python -m unittest discover -s tests -v
git diff --check
```

The [Windows CI job](.github/workflows/ci.yml) checks local file handling, offline trace inspection and evidence comparisons. Run its Python command from the repository root with `PYTHONPATH` set to `tests`. The job uses synthetic records. Windows guest qualification requires the [separate deployment checks](docs/ROADMAP.md#v08-windows-guest-analysis).

Use the release gates to plan checks on authorized, dedicated hosts. Record the command, revision, dependency versions, and outcome in the private test record. Keep lab identities, local configuration, and raw captures outside the published repository. Keep changes coherent and describe design changes in the relevant public specification. [Release gates](docs/ROADMAP.md#release-gates)
