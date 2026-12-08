# Reviewed fixture candidates

## Blackout smoke

| Field | Value |
| --- | --- |
| Fixture ID | `blackout-smoke` |
| Source | [`blackout_smoke.py`](blackout_smoke.py) |
| Source format | UTF-8 with LF line endings |
| Candidate SHA-256 | `cad5434f660e6a19f28fe762d29e24f6139c1ce52266b45499e9fda2811bd11d` |
| Guest integration | Pending |

The expected launch is the candidate source under the pinned guest Python, with no application arguments. The fixture creates a private scratch directory under the Linux guest's `/tmp`, creates an eight-byte `activity.txt`, appends another eight bytes, launches one child using the same interpreter and source, and deletes the file and scratch directory. The child runs with fixed arguments and a five-second timeout. The parent exits with status `0` on completion, `1` on failure, or `2` on invalid arguments. `--child` is reserved for the subprocess. An interrupted run may leave scratch state for the guest reset to remove.

The fixture emits UTF-8 JSON Lines to stdout. Every line carries `schema_version: 1`, `source: "fixture"`, `fixture_id: "blackout-smoke"`, and an event name. A successful run emits `file_created`, `file_modified`, `child_completed`, `child_exited` with status `0`, `file_deleted`, and `parent_completed` with status `0`. The parent relays the expected child receipt after collecting its output. Scratch names vary by run, so the file receipts identify the artifact by its relative name.

For a positive control after containment qualification, independently observe the parent and child start and exit, their process relationship, and creation, modification, and deletion of `activity.txt` in the experiment window. Compare that telemetry with the fixture's stdout and the launcher's exit status. Keep stdout as a fixture-origin artifact and record the scope and completeness of each independent collector. Use the separate containment probes for network coverage. [Threat model](../docs/THREAT_MODEL.md) · [Experiment qualification](../docs/experiments/)

The digest above describes the current source bytes. During image construction, bind that digest to the reviewed fixture and baseline image provenance in the fixture inventory. Verify the installed bytes with SHA-256, and recalculate and review the digest for every source change. Guest launcher, image installation, live fixture execution, and collector validation remain pending. [Architecture](../docs/ARCHITECTURE.md)
