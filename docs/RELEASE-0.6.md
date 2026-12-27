# Chameleon 0.6.0rc1

This version adds [repetition summaries](COMPARISON.md#summarize-repeated-observations) and [ordered service observations](COMPARISON.md#inspect-application-service-order) to strict comparisons. The [browser workspace](RESEARCH.md#browser-workspace) shows how missing observations affect each finding. In verified campaigns, the list, evidence graph and default timeline anchors follow the scheduled repetitions.

## Reproduce a result

1. [Install the workspace wheel](INSTALL.md#install-and-verify) in a fresh environment. For a [source archive](INSTALL.md#prepare-a-source-archive), set `CHAMELEON_VERSION=0.6.0rc1`. Keep the previous installation, original evidence, enrollment files and independently retained digests.
2. Run the [synthetic comparison](COMPARISON.md#try-a-comparison-without-a-vm). Keep the report digest printed by the generator. Open the comparison and select deletion of `/demo/request.tmp`. All three baseline runs observed the deletion. One candidate observed absence and the other has incomplete coverage. The candidate fraction ranges from 0/2 to 1/2.
3. Run `summarize-report` with that digest and the evidence directory. The deletion change ranges from −6/6 to −3/6. Follow the finding's `source` pointer into the original report. Check the two candidate runs separately. The graph links recorded events to their original bytes and explains limitations where no event is available.
4. On a qualified Linux deployment, [schedule a temporary HTTP outage](APPLICATIONS.md#schedule-a-temporary-http-outage). Compare three repetitions of each condition for each machine. Check the order of the HTTP codes, the guest's file markers and the process exit. Inspect the unaffected machine independently.

## Interpretation and compatibility

The saved comparison and evidence formats are unchanged. Existing reports still require the matching original bundles. Use the SHA-256 of the exact saved file, including any CLI envelope. Changing whitespace changes this pin. Fixture profile reports remain a separate comparison mode.

Run indexes in the summary refer to report order. Exchange ordinals start at one within a run. The service sequence uses recorded source order and preserves clock domains. An earlier same-name DNS query alone cannot show how a program selected a destination. A write on a simulator port cannot prove the guest read a reply. Check partial coverage before interpreting an empty sequence or an apparent absence.

## Qualification scope

The [differential analysis checks](ROADMAP.md#v06-differential-analysis) cover the offline example and isolated Linux application guests. The shared HTTP study on Ubuntu 26.04.1 with nested AMD KVM used QEMU 10.2.1 and 11.0.0. In each deployment, the simulator recorded 200, 503, 200 on the affected port during the outage and 200, 200, 200 on the control port. The simulator's HTTP coverage was partial. Windows coverage is limited to installation and offline review. Other providers and hardware require separate qualification.
