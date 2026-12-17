# Why did HTTP succeed when DNS timed out?

The same [reviewed application](../fixtures/README.md#network-smoke) reported a DNS timeout and an HTTP 200 response in each of two Slow Internet runs. The HTTP request went directly to the simulator's IP address. It did not need a successful DNS lookup. The fixture tried both operations, with a separate two-second deadline for each.

This case study follows that result from the application receipts to host packet records and the simulator access log. It also shows how to repeat one part of a study without counting the original control runs twice.

## Observations

The original and follow-up studies each contained nine selected KVM runs. They shared seven runs and replaced the two Slow Internet runs, giving **11 distinct runs**. Each study verified 137 normalized events and all selected runs recorded verified cleanup. The two studies used the same five effective worlds, the same `network-smoke` v2 fixture and the same 60-second experiment limit.

| Condition | Selected runs | DNS observation | HTTP observation | Fixture exit |
| --- | ---: | --- | --- | ---: |
| [Blackout](../examples/blackout.v1.json) | 3 | Unavailable | Unavailable | 1 |
| [Ghost Internet](../examples/ghost-internet.v1.json) | 2 | Address reply | 200 | 0 |
| [Broken Internet](../examples/broken-internet.v1.json) | 1 | NXDOMAIN | 503 | 0 |
| [Custom](../examples/custom.v1.json) | 1 | Disabled and unavailable | 503 | 1 |
| [Slow Internet](../examples/slow-internet.v1.json), dynamic neighbors | 2 | Timeout in both runs | 200 | 1 |
| Slow Internet, permanent neighbors | 2 | Address reply in both runs | 200 | 0 |

The fixture exits zero when it observes both responses, including expected errors such as NXDOMAIN and HTTP 503. It exits one when either observation is unavailable. The controller records cleanup and collection results separately. An exit of one in Blackout agrees with the expected world behavior.

**Original study.** Both DNS queries appeared at the analysis TAP. Neither capture contained a linked reply. The fixture timed out both times. The simulator's HTTP access log corroborated the HTTP receipts. The study failed its Slow Internet criterion because the enabled DNS service needed at least one corroborated reply.

**Follow-up.** A separately enrolled pair used permanent neighbor entries in both directions. The TAP captured matching address replies after 150.905 and 150.921 ms, rounded to the nearest microsecond. HTTP returned 200 both times. The follow-up study met all five recorded outcome checks. The original study still fails its DNS criterion.

## How long did the studies take?

The longest interval between selected runs in the follow-up was over 73 minutes. Seven controls were reused from the original study. The time between the earliest and latest selected timestamps therefore gives a misleading estimate of how long the new pair took to run.

| Selection | Sum of controller intervals | Earliest start to latest end | Time outside selected intervals |
| --- | ---: | ---: | ---: |
| Original | 138.188 s | 802.944 s | 664.756 s |
| Follow-up | 137.996 s | 5,282.689 s | 5,144.694 s |

These [recorded windows](COMPARISON.md#measure-recorded-study-duration) come from the original manifest timestamps. Each row rounds independently to milliseconds. Neither selection had overlapping or touching windows. The shortest gap in each was 2.186 seconds. The gaps say nothing about host idleness.

Each selection included six paired runs. The two QEMU sample intervals overlapped by 2.257 to 5.425 seconds in the original and 2.257 to 4.501 seconds in the follow-up. These are discrete host observations with independently verified process identities. The three shared Blackout controls had no resource samples. With [`--require-resource-intervals`](COMPARISON.md#include-resource-observations-in-a-repeatability-study), both studies report those same three missing analysis roles and exit 1. The 12 paired role intervals in each study pass. The follow-up still reports `recorded_outcomes_met: true`. Neither study measures whole-deployment peak memory.

## Measured five-world study

A separate seven-run study at `64b84d3` checked the cost of running and recording the same fixture. It used three fresh Blackout controls and one fresh run per connected world. Slow Internet used the permanent-neighbor deployment. This selection cannot explain the two earlier timeouts or estimate variability within a connected world.

The controller ran in a disconnected Ubuntu 26.04 VM with two vCPUs, 3 GiB of RAM and 2 GiB of temporary encrypted swap. Linux 7.0.0-44, QEMU 10.2.1, libvirt 12.0.0 and Python 3.14.4 hosted the nested KVM runs. The controller used the same 60-second execution limit for every world. All four connected pairs passed [strict paused admission](INSTALL.md#match-host-controls-to-paused-admission) before execution. Each first paused cycle changed the simulator TAP framing from 24 to 10 bytes. Fresh cycles passed with stable framing.

| World | Runs | DNS | HTTP | Controller elapsed (s) | Controller CPU (s) | Analysis RSS (MiB) | Simulator RSS (MiB) | Evidence (KiB) |
| --- | ---: | --- | --- | ---: | ---: | ---: | ---: | ---: |
| Blackout | 3 | Unavailable | Unavailable | 24.419 | 2.506 | 263.8 | No simulator | 656 |
| Ghost Internet | 1 | Address | 200 | 19.508 | 3.961 | 265.4 | 397.9 | 308 |
| Broken Internet | 1 | NXDOMAIN | 503 | 19.896 | 4.144 | 267.6 | 398.0 | 308 |
| Slow Internet | 1 | Address | 200 | 21.419 | 4.078 | 267.3 | 395.9 | 308 |
| Custom | 1 | Disabled | 503 | 20.038 | 3.987 | 267.3 | 277.4 | 304 |

Time and storage are totals per row. The evidence column includes sealed bundles, retained publication inputs and directory allocation. Across the five deployments, journal allocation grew separately by 68 KiB over seven new reservations and 91 lifecycle events. The measured idle disk and boot file allocations were unchanged. These endpoints cannot establish peak storage.

RSS shows the largest observed resident set size per QEMU role. The 39 samples cover 11 admission-bound process intervals. The largest controller lifetime RSS was 51,318,784 bytes. The samples can miss peaks, and maxima from different processes need not coincide. The [capped workload measurements](VALIDATION.md#development-verification) use separate cgroups and a different guest roster.

The version 10 report verified all five protocol outcomes, 11 distinct guest generations and positive gaps for all 21 command pairs through publication. Windows reproduced the protocol, identity, timing and journal checks from the archived inputs. The original Linux deployment supplied the filesystem allocation measurements.

A [strict comparison](#check-the-filesystem-control) of the first two Blackout controls with the third classified all six findings as observed in both cohorts. Four fixture-profile reports compared Ghost with each other world. All five reports passed `verify-report`. The CLI returned the original bytes for 18 trace references, seven fixture replies, six packet references and eight HTTP log references. Multiple events can refer to one log row.

### Repeat the measurements

1. Finish admission and any recovery before measuring a deployment. Record its [idle storage](COLLECTION.md#measure-idle-guest-storage) and [journal storage](COLLECTION.md#measure-managed-journal-storage) before the first selected run and after the last publication. Include every reservation between the journal readings.
2. Use `--measure-controller --capture-resources` on each run and add `--capture-dns --capture-tcp --capture-http` on the connected pairs. Preserve each complete stdout file and digest. Check every manifest independently. A failed attempt remains part of the journal. Start a fresh measurement interval if a new selection is needed.
3. [Prepare a plan](COMPARISON.md#verify-recorded-repeatability-across-worlds) from the seven IDs and verify the manifest digests. Add [controller reports](COMPARISON.md#compare-controller-usage-across-worlds), [idle storage](COMPARISON.md#verify-idle-guest-storage-around-a-study) and [journal pairs](COMPARISON.md#verify-journal-storage-across-a-study) to the verifier. Use `--require-separated-commands --require-resource-intervals --include-timing --include-spool --canonical`. Require exit zero and check all four decisions on protocol outcomes, guest generations, resource intervals and command separation.

The original plan SHA-256 was `757d77cd10d6162b9ecd89bad9c9bcf889916bc89f89156ddec7788aae67ad31`. The full Linux report SHA-256 was `c8789fc396c44cba042629de7467ab7c07452eaebcbf79159ddf662012607631`. These identify the retained private records. New experiments generate different IDs and digests.

## What the evidence can establish

The recorded Slow Internet policy specified 150 ms simulator egress delay, 5% packet loss and seed 1. The TAP intervals measure time between two observations at one interface. They do not measure loss rate. Neither transport capture recorded ARP, and TCP setup timing was ambiguous in both permanent-neighbor runs.

Neighbor policy, VM identity, lab binding and baseline image identity differed together. Two runs per condition cannot establish why the original DNS lookups timed out. Direct observation of neighbor resolution and simulator-side responses would help distinguish explanations.

During preparation of the follow-up deployment, two attempts stopped before the analysis VM resumed. The controller reset both roles. A separate diagnostic run completed. These three attempts remain outside the selected comparison. [Qualification record and exclusions](VALIDATION.md#worlds-and-evidence)

## Reproduce the comparison

The repository includes the fixture sources and world configurations. The original VM evidence remains private. To reproduce the method, collect your own sealed runs on [qualified Linux deployments](INSTALL.md#live-linux-operations). The analysis below runs offline once the bundles are available. Keep plans, reports and raw evidence private.

1. Build the [zero-NIC](INSTALL.md#zero-nic-network-fixture) and [paired](INSTALL.md#build-and-verify-the-paired-images) fixture images with `--fixture-version v2`. Use dynamic neighbor resolution for the first Slow Internet deployment. Use the five world files linked above.
2. Run three Blackout controls, one Broken Internet run and one Custom run. For Ghost Internet and the original Slow Internet pair, retain a source and a [manifest-pinned replay](COMPARISON.md#execute-a-paired-replay). Use `--capture-dns --capture-tcp --capture-http --capture-resources` for each paired run and its replay. Custom disables the DNS service while keeping the transport collector.
3. Build and enroll a separate Slow Internet pair with `--permanent-neighbors`. Use the same capture settings. Retain a source and its replay. [Verify each replay](COMPARISON.md#verifying-a-completed-replay) against the recorded source digest. Record all refusals and exclusions alongside the study.
4. [Prepare the two plans](COMPARISON.md#verify-recorded-repeatability-across-worlds). For each plan, include both Ghost IDs and both applicable Slow IDs by repeating the corresponding `--run` options. Keep the seven shared IDs, pins and any legacy DNS scopes identical. Check each plan against independently retained manifest pins. Save each canonical plan digest separately.

Run `chameleon evidence verify-world-repeatability` with [each plan and its five evidence roots](COMPARISON.md#verify-recorded-repeatability-across-worlds), adding `--plan-sha256 "$PLAN_SHA256" --include-timing --include-resources` with the matching saved digest. Retain the original report even when the protocol check exits 1. Compare each study's totals separately to avoid counting the shared controls twice.

Set `BASELINE_PLAN` and `CANDIDATE_PLAN` to the two plan files and `BASELINE_SHA256` and `CANDIDATE_SHA256` to their saved digests. Supply the five original evidence roots and the replacement Slow evidence root. Choose a new private output path in `COMPARISON`.

```sh
(
  umask 077
  set -C
  chameleon evidence compare-world-repeatability "$BASELINE_PLAN" "$CANDIDATE_PLAN" \
    --plan-sha256 "$BASELINE_SHA256" "$CANDIDATE_SHA256" \
    --root blackout "$BLACKOUT_EVIDENCE" \
    --root ghost-internet "$GHOST_EVIDENCE" \
    --root broken-internet "$BROKEN_EVIDENCE" \
    --root slow-internet "$SLOW_EVIDENCE" \
    --root custom "$CUSTOM_EVIDENCE" \
    --candidate-root "$PERMANENT_EVIDENCE" > "$COMPARISON"
)
```

A verified comparison can contain a failed study. Check each side's `recorded_outcomes_met`, the `configuration_differences` and the per-value counts in `observations`. Follow a contributing run ID to its entry in `baseline.cohort.runs` or `candidate.cohort.runs`. In the original comparison, the HTTP corroboration fraction stayed at two of two while the DNS timeout fraction changed from two of two to zero of two. [Comparison fields and limits](COMPARISON.md#compare-two-studies-with-one-replaced-cohort)

## Check the filesystem control

Did the DNS timeout coincide with a change in local file activity? The [v2 fixture](../fixtures/network_smoke_files.py) exercises a single scratch file before starting its network probes. All eleven selected runs recorded a create, a successful 26-byte write and a delete from one observed process per run. The temporary directory differed in every run. The eleven processes used six distinct PID values.

We ran four [strict comparisons](COMPARISON.md). The first compared the first two Blackout controls listed in the plan with the third. The other three paired each source with its replay in Ghost Internet and the two Slow Internet deployments. The Broken and Custom runs contributed individual traces only. All four reports classified each file operation as `observed-in-both`. The twelve findings retained 27 original references across nine runs. The matching key used the reviewed fixture root and `activity.txt`. Matching literal paths would have missed every pair.

To repeat the check, select a source and its replay from one enrollment. Confirm both manifest digests in the comparison against your saved pins. For the Blackout controls, supply two run IDs after `--baseline` and the third after `--candidate`.

```sh
chameleon compare "$ROOT" --baseline "$SOURCE_ID" --candidate "$REPLAY_ID"
chameleon evidence file-activity "$ROOT" "$SOURCE_ID" --manifest-sha256 "$SOURCE_PIN"
chameleon evidence file-activity "$ROOT" "$REPLAY_ID" --manifest-sha256 "$REPLAY_PIN"
```

For each side, match the finding's event ID and raw locator to the [file activity record](RESEARCH.md#file-activity). Set `FILE_EVENT` to `event.event_id` and `START_EVENT` to `process_start.event_id` for a linked operation. Use the corresponding run ID and pin.

```sh
chameleon evidence inspect "$ROOT" "$RUN_ID" "$FILE_EVENT" --manifest-sha256 "$PIN"
chameleon evidence inspect "$ROOT" "$RUN_ID" "$START_EVENT" --manifest-sha256 "$PIN"
```

In the workspace, open the finding's evidence and choose **Open file history**. **Follow process** selects that particular start within the run.

The three observations are consistent across these traces. The guest trace clock could not establish equivalent controller windows. Each of the 27 references belongs to a run entry with `count_complete` set to false and `comparison_limited_by` set to `clock-domain-unqualified`. Other activity outside this narrow control remains unknown.

## Inspect one DNS result

In the [World study view](RESEARCH.md#world-study), open each selection separately and select **Slow Internet**. Inspect both runs in each selection. Compare the DNS receipt with the TAP query and any retained response, then inspect the simulator access row. The original timeouts count as individual matches while leaving the world's DNS criterion unmet. The follow-up has two corroborated replies. Use the CLI below when the connected evidence spans several roots.

Take `RUN_ID` and `PIN` from the selected run's `experiment_id` and `manifest_sha256`. Use the evidence root for that side. Set `QUERY_EVENT` to the run's `dns.tap_observation.request.event_id` when a request was retained.

```sh
chameleon evidence inspect-fixture-receipt "$ROOT" "$RUN_ID" dns --manifest-sha256 "$PIN"
chameleon evidence inspect "$ROOT" "$RUN_ID" "$QUERY_EVENT" --manifest-sha256 "$PIN"
```

Inspect the response event the same way if present. Follow the [independent HTTP evidence](COMPARISON.md#corroborate-one-network-smoke-run) to the simulator access row. Preserve missing observations as unknown. These checks concern the selected application behavior. External network isolation requires [separate host-side tests](THREAT_MODEL.md#admission-and-negative-controls).
