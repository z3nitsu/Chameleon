# Local research API

`chameleon.research_api.ResearchAPI` is the Python read interface for a private evidence root, for example the `evidence` directory under an operator's enrolled controller state. It takes a local `Path` selected by the operator. A caller supplies experiment and event IDs to look up records. All operations work offline and leave the evidence and controller state unchanged.

| Operation | Result and limits |
| --- | --- |
| `list_runs(after_run_id=None, limit=20)` | Lists direct run directories in ascending experiment ID order. It validates sealed manifests and initial metadata and reports unavailable runs without metadata. It scans at most 512 directory entries and returns up to 20 rows. |
| `events(run_id, event_type=None, collector_id=None, after=0, limit=32)` | Returns up to 64 verified events in stored order, matching coverage records, collector versions, execution and cleanup outcomes, and an offset in the filtered stream for the next page. Use the same filters for subsequent pages. Interpret timestamps using each event's clock basis and domain. |
| `inspect(run_id, event_id)` | Verifies the bundle and returns the raw artifact ID, byte offset, length, and Base64 encoding of the original span. The event determines the locator. |
| `compare(baseline, candidate)` | Verifies and compares up to eight distinct run IDs per cohort, within the comparison engine's combined evidence limits. Comparison findings retain their raw evidence references. |
| `prepare_replay(run_id)` | Reads the verified source and returns its recorded lab, fixture, world, collector and coverage requirements. The [Blackout controller](COMPARISON.md) owns execution and admission. |

Each result exposes `to_dict()` for JSON serialization. `ResearchAPIError.problem` carries a stable error code for invalid requests, unknown run or event IDs, unavailable evidence, budget limits, and incompatible operations. Inventory labels its verification scope as `manifest-only`. Event pages and inspection verify the event log and raw artifacts, so their I/O cost depends on the full run even for a small page.

Keep the root, its ancestors, and evidence writers under trusted operator control. Bundle hashes verify integrity against stored metadata. Evidence and replay provenance can contain private data. Display observed payloads and inspected bytes as data in any client. An eventual local service must authorize clients and bound concurrent work before exposing this interface to them.
