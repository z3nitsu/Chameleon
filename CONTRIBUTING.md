# Contributing

Read the [architecture](docs/ARCHITECTURE.md), [threat model](docs/THREAT_MODEL.md), and [current status](docs/STATUS.md) before making a change. Keep changes focused and include tests for state transitions, validation, error reporting, and cleanup when those contracts change.

Use Python 3.12 or newer. Run portable tests from the repository root as soon as an implementation packet includes tests.

```sh
python -m unittest discover -s tests -v
git diff --check
```

Use the [experiment qualification plan](docs/experiments/) for live-host checks. Record the command, revision, host versions, and outcome of each check. Keep lab identities, local configuration, and raw work products outside Git. Prefer one meaningful commit per coherent change and record design changes under `docs/adr/`.
