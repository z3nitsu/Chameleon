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

The first release targets an Ubuntu 26.04 LTS host with KVM/QEMU, libvirt, 16 GB of RAM, and sequential Linux experiments. Its fixtures are small, deterministic programs that exercise process creation, filesystem operations, DNS and HTTP behaviors, and bounded timeout handling. They run from a reviewed guest image without a shared folder or host-to-guest command channel.

The release covers Blackout, Ghost Internet, Broken Internet, and Slow Internet, plus custom combinations of the controls supported by those worlds. Simulated services use reserved test names and synthetic content. World configurations require external access to be disabled.

The local research workspace is built after the headless workflow passes its core tests. Its release scope is experiment status, side-by-side comparisons, source evidence inspection, and replay through the controller. The CLI provides the same experiment, comparison, and replay records.

The release criteria and hardware budgets are defined in the [roadmap](ROADMAP.md). Planned evidence and expected observations are recorded in the [experiment catalog](experiments/README.md).

## Later work

Later work includes Windows guests, interactive world editing, specialized process and evidence graphs, and synchronized timelines. Additional telemetry providers can be evaluated against the same evidence and provenance requirements.
