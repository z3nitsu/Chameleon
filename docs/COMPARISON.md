# Research comparisons and replay

Use sealed bundles from the same fixture identity and hash, lab binding and baseline, collector versions, required collection policy, and configured timeout. Each cohort uses one effective world hash. Repeated runs of the same world characterize observed variability. A candidate world can use a different hash to describe a controlled contrast.

```sh
python -m chameleon compare runs --baseline ID1 ID2 ID3 --candidate ID4 ID5
```

The command verifies stored evidence before comparing it. It groups normalized observations by collector, event class, and comparison key. The report shows per-run occurrence counts, cohort denominators, whether counts varied across comparable repeated runs, and raw evidence references. An observed absence requires a completed experiment and complete controller UTC observation windows with matching start offsets and durations. Missing coverage, incompatible clocks or windows, and ambiguous normalization make absence indeterminate. When another observation could match on its known fields, the report retains both observations and withholds the absence claim. Report classifications describe the supplied runs and support later interpretation by a researcher.

Process keys use observed parent relationships and preceding lifetimes within the same source. Ambiguous or missing lineage remains visible in the scope report. Blackout fixture scratch paths have an explicit normalization rule. DNS names are matched across ordinary case and qualification differences. HTTP responses and connection outcomes require attributable request or attempt references for matching. The original normalized event and raw locator remain available through `chameleon evidence inspect`.

The comparison includes observed exit status, recorded experiment wall duration, and available resource extrema with raw references. The wall duration includes orchestration. Resource extrema describe available non-process samples. Each finding has bounded reference examples and omitted-reference counts. Each cohort may contain up to eight runs. The combined comparison budget is 20,000 events, 32 MiB of event logs, and 512 MiB of raw artifacts. The canonical report has a 2 MiB limit and reports truncation of its bounded sections. The CLI adds a small JSON success envelope. See the [evidence contract](EVIDENCE.md) for coverage and integrity semantics.

## Preparing a replay

```sh
python -m chameleon replay prepare runs SOURCE_ID
```

Replay preparation verifies a completed, fully observed, cleaned-up source experiment. The plan preserves its fixture digest, effective world and timeout, baseline identity, required coverage, and collector versions. It links to the source experiment and describes the immutable inputs needed by the scheduler. Preparation reads the sealed source and exports the plan.

## Executing a Blackout replay

```sh
python -m chameleon replay execute SOURCE_ID --lab /path/to/lab.json --state /path/to/private-state
```

The command reads the source from the enrolled state's evidence directory and verifies the original manifest, event log, and raw artifacts. It checks the recorded fixture, VM, snapshot, baseline digest, collector versions, and required coverage against the available Blackout backend. Execution uses the recorded effective world and timeout. The controller allocates a fresh run ID, verifies paused admission, and records `replay_of` in the new evidence bundle. Keep the deployment and private state root enrolled for the whole replay, including cleanup. [Blackout operator procedure](experiments/blackout-controller.md)

To share just the world, run `python -m chameleon world export examples/ghost-internet.v1.json`. Its output is a standalone effective world document and can be loaded by `world validate` or `world compile`.
