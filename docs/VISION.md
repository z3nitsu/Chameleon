# Vision

Chameleon helps researchers find how the same software behaves under different controlled network conditions. A researcher runs the same reviewed fixture in clean Linux guests, compares the observations across worlds, and traces each reported difference to the configuration and captured evidence. The comparison shows what was observed, which observations varied across repeated baseline runs, and where the evidence is incomplete.

## Research workflow

1. Select a reviewed fixture and a versioned world.
2. Verify containment and restore the recorded clean VM snapshot.
3. Run the fixture and retain the observations, original artifacts, and execution outcome.
4. Repeat under the baseline and alternative worlds.
5. Compare the outcomes through the CLI or research workspace, and open the evidence behind each difference.
6. Replay a recorded configuration as a new experiment with its own result and provenance.

## First release

The first release supports offline research on a portable Python installation and live experiments on independently qualified Linux KVM/QEMU deployments. The reference environment for live qualification is Ubuntu 26.04 LTS on x86-64. Each lab admits one experiment at a time, and supported studies can use multiple guests within an experiment. The reviewed Linux fixtures exercise process creation, filesystem operations, DNS and HTTP behaviors, and bounded timeout handling without a shared folder or host-to-guest command channel. [Supported environments](ENVIRONMENT.md)

The release covers Blackout, Ghost Internet, Broken Internet, and Slow Internet, plus custom combinations of the controls supported by those worlds. Simulated services use reserved test names and synthetic content. World configurations require external access to be disabled.

The [local research workspace](RESEARCH.md#browser-workspace) supports experiment status, side-by-side comparisons, timeline charts, interactive [process trees](RESEARCH.md#process-relationships) and raw evidence inspection. Researchers can edit a world, configure a multi-VM topology and export validated configurations. The workspace prepares replay plans and checks completed replay lineage. An operator starts live experiments and replays through the controller CLI.

The roadmap defines the release criteria, hardware budgets, and required observations for qualification. [Roadmap](ROADMAP.md)

## Later work

Later work includes Windows guests, graphs connecting different kinds of evidence, and synchronization across independent clock domains. Additional telemetry providers can be evaluated against the same evidence and provenance requirements.
