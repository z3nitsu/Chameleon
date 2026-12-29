# Chameleon

**How does the same application behave when the network changes?** Chameleon compares repeated runs in isolated virtual environments. Follow a difference in process, file or network activity back to the bytes that support it.

[Download the latest stable release](https://github.com/z3nitsu/Chameleon/releases/latest) · [Windows quick start](#windows-quick-start) · [Offline demo](#start-without-a-vm) · [Live experiments](#live-experiments) · [Threat model](docs/THREAT_MODEL.md)

![Synthetic Broken Internet run with a DNS error, HTTP 503 and a retry process in the evidence timeline](docs/media/runs.png)

The timeline above uses synthetic evidence. Live experiments run reviewed, harmless Linux applications on a separately qualified deployment.

**[Why did HTTP succeed when DNS timed out?](docs/CASE_STUDY.md)** Follow a five-world KVM study from application receipts to packet records and server logs. Compare two sets of Slow Internet runs while keeping seven control runs fixed.

## Start without a VM

Use Python 3.12 or newer with SQLite support. Run the commands from the source checkout or install the [verified workspace wheel](docs/INSTALL.md#install-and-verify) in a fresh virtual environment. The core wheel provides the CLI and API. The workspace wheel also includes the browser interface.

Try a [guided comparison](docs/COMPARISON.md#try-a-comparison-without-a-vm) in a new directory. It creates three synthetic Ghost Internet baselines and two synthetic Broken Internet candidates. No application, VM or network service runs during generation.

```sh
python -m chameleon demo comparison comparison-demo
python -m chameleon verify-report comparison-demo/comparison.json comparison-demo/evidence
```

With the [workspace assets](docs/RESEARCH.md#browser-workspace) installed or built, run `python -m chameleon research serve comparison-demo/evidence --workspace`. In **Compare**, choose `comparison-demo/comparison.json` under **Saved report** and select **Open saved report**. Follow the HTTP 503 response to its raw record. The missing file deletion trace shows when a difference must remain indeterminate.

<details>
<summary>Watch the comparison and inspect the HTTP response</summary>

![The comparison shows two HTTP 503 responses in the candidate runs and none in the three baselines. The evidence graph opens the raw response.](docs/media/comparison.gif)

</details>

## Windows quick start

With **v0.7.0 stable**, you can run the [offline comparison demo](#start-without-a-vm) in PowerShell. **This v0.8 development checkout** also supports importing [Windows JSON Lines traces](docs/EVIDENCE.md#import-windows-observations-for-comparison) and [selected Sysmon XML records](docs/EVIDENCE.md#import-selected-sysmon-xml-records) for offline comparison. Windows operators can also test the [saved EVTX reader](docs/EVIDENCE.md#read-a-saved-sysmon-evtx-archive-on-windows). [Preview the import](docs/EVIDENCE.md#preview-a-windows-import) to inspect operation counts and source bytes before writing a bundle.

To [review Linux and Windows observations together](docs/COMPARISON.md#linux-and-windows-observations), choose **Linux and Windows observations** in the workspace's Compare view. Each platform has separate counts and links to its original records. Missing records remain unknown.

From PowerShell at the checkout root, use Python 3.12 or later with SQLite support. Generate and verify a synthetic comparison in a fresh directory. The last command shows the Windows trace import options on `develop`. These commands run offline without starting a VM.

```powershell
$demo = Join-Path $env:TEMP ("chameleon-" + [guid]::NewGuid())
python -B -m chameleon demo comparison $demo
python -B -m chameleon verify-report "$demo\comparison.json" "$demo\evidence"
python -B -m chameleon evidence import-windows-trace --help
```

Use an unprivileged Linux account for [Windows deployment checks](docs/INSTALL.md#plan-a-disconnected-windows-deployment) and [installation storage preparation](docs/INSTALL.md#prepare-windows-installation-storage). [Live Windows guest experiments](docs/ROADMAP.md#v08-windows-guest-analysis) remain unqualified.

## How the experiment works

```mermaid
flowchart LR
    W[World and fixture] --> C[Controller]
    C --> P{Host checks}
    P -->|Refused| S[Stop before execution]
    P -->|Admitted| G[Analysis guest]
    G <-->|Connected worlds only| N[Isolated simulator]
    G --> E[Evidence bundle]
    N --> E
    E --> D[Compare verified runs]
    D --> I[Inspect original bytes]
```

Blackout has no guest network interface. Connected worlds use simulated services without an external uplink. The controller checks the host configuration and guest identity before execution and verifies reset afterward. [Architecture](docs/ARCHITECTURE.md) · [Host requirements](docs/ENVIRONMENT.md)

## Configure a world

To validate or compile a world from the checkout, use the example documents.

```sh
python -m chameleon world validate examples/blackout.v1.json
python -m chameleon world compile examples/broken-internet.v1.json
```

World validation prints the effective configuration and its SHA-256. Compilation prints deterministic provider files and shaping parameters for the dedicated simulator. See the [world schema and presets](docs/WORLDS.md).

On Linux, run the local broker demos over private Unix sockets. The enterprise demo exercises shared DNS and HTTP services, independent workstation profiles, and a directed cross-segment rule across concurrent copies of the same network. [Enterprise demo](docs/WORLDS.md#local-enterprise-network-demonstration) · [UDP demo](docs/WORLDS.md#local-broker-demonstration)

<details>
<summary>See the enterprise example in the topology editor</summary>

![Topology preview showing two staff workstations with different profiles, an application server, shared offline DNS and HTTP, and a detached machine](docs/media/topology.png)

</details>

## Inspect evidence

For a sealed local evidence bundle, `python -m chameleon evidence verify <root> <experiment_id>` verifies integrity and prints the manifest. Use `python -m chameleon evidence inspect <root> <experiment_id> <event_id>` to inspect an event and read its original bytes in base64. See the [bundle and coverage format](docs/EVIDENCE.md).

Use `python -m chameleon compare <root> --baseline <id> ... --candidate <id> ...` to compare verified evidence cohorts. The same CLI can export a shareable world document and verify source inputs for replay. See the [comparison and replay commands](docs/COMPARISON.md).

Local clients can list runs, filter verified events, inspect exact evidence bytes, compare cohorts, and prepare replay inputs through the Python research API or the authenticated IPv4-loopback service started with `python -m chameleon research serve <root>`. [Research API](docs/RESEARCH.md)

The browser workspace adds an experiment inventory, evidence timelines, side-by-side comparison and editors for world profiles and multi-VM topologies. Use [World study](docs/RESEARCH.md#world-study) to compare all five worlds and follow each result back to application receipts, packet captures and simulator records. Build it from `web/`, then start the same service with `--workspace` and open the local workspace URL it reports. [Build and launch the workspace](docs/RESEARCH.md#browser-workspace)

## Live experiments

On Linux x86-64, use `python -m chameleon network check-kvm` from the existing unprivileged KVM account to check access to the kernel's KVM system API before preparing a lab. Choose the provider for the experiment and qualify your own deployment before running a guest. [Live Linux operations](docs/INSTALL.md#live-linux-operations)

On an authorized Linux host with a dedicated lab binding, `python -m chameleon preflight <binding.json>` checks the inactive VM and snapshot with read-only libvirt access. A passing result covers static inspection only. Fixture execution requires live qualification. [Binding template](examples/lab-binding.example.json) · [Linux operations](docs/INSTALL.md#live-linux-operations)

On a separately qualified Linux lab, `python -m chameleon blackout run` runs the fixed Blackout smoke fixture after paused host admission, restores the blank snapshot, and publishes a verified evidence bundle. `blackout recover` reconciles pending controller state. [Blackout operation and recovery](docs/INSTALL.md#blackout)

For a dedicated connected lab, use `python -m chameleon paired assemble-lab --recipe /path/to/private-recipe.json` to validate and combine the prepared enrollment inputs. Save the output privately and use it with `paired preflight --lab`, which checks the provider, both idle VM baselines, the boot files, and the host link. Once the deployment is qualified, use `paired run`, `paired recover`, and `paired replay` for the reviewed network fixture. [Assemble the paired enrollment](docs/INSTALL.md#assemble-the-paired-enrollment) · [Paired operations](docs/INSTALL.md#paired-connected-worlds)

## Project status

[Chameleon v0.7.0](docs/RELEASE-0.7.md) adds [guided application intake, reusable campaign schedules and direct evidence links](docs/RESEARCH.md#campaigns). Search a verified timeline across pages, inspect the original bytes and check coverage before interpreting a missing result.

[Chameleon v0.6.0](docs/RELEASE-0.6.md) shows how consistently each finding appeared and how missing evidence affects the result. [Summarize a saved comparison](docs/COMPARISON.md#summarize-repeated-observations) or [inspect application requests in recorded order](docs/COMPARISON.md#inspect-application-service-order).

[Chameleon v0.5.0](docs/RELEASE-0.5.md) adds per-machine bandwidth caps, an offline HTTP proxy and scheduled HTTP outages. Try the [mixed enterprise network](docs/WORLDS.md#local-enterprise-network-demonstration) on private Linux sockets or [repeat an outage in isolated application guests](docs/APPLICATIONS.md#schedule-a-temporary-http-outage).

[Chameleon v0.4.0](docs/RELEASE-0.4.md) adds two Linux runtime profiles and explicit inputs for standalone Blackout guests. Try [summing two numbers with mawk](docs/APPLICATIONS.md#supply-standard-input) or [tracing a single fork](docs/APPLICATIONS.md#observe-one-forked-child). A fork trace identifies both processes and links to the original file events. The file events do not identify the writer.

[Chameleon v0.3.0](docs/RELEASE-0.3.md) can [repeat standalone worlds](docs/APPLICATIONS.md#run-a-comparison-campaign) or [compare shared HTTPS sessions](docs/APPLICATIONS.md#run-a-shared-service-campaign) under different delays, loss rates and service responses. Use [Campaigns](docs/RESEARCH.md#campaigns) to design a schedule, monitor recorded sessions and compare each machine against its own baseline. The operator reviews and launches the plan through the CLI. Guest profiles support static inputs and a [pinned glibc runtime](docs/APPLICATIONS.md#pinned-glibc-runtime) for a limited set of dynamically linked Linux programs.

If a campaign stops early, [inspect its checkpoints, storage and active journals](docs/APPLICATIONS.md#diagnose-an-interrupted-campaign) before recovery. When all exports finished, you can [rebuild missing reports offline](docs/APPLICATIONS.md#rebuild-missing-campaign-reports) using an independently saved export or campaign digest.

Run `python -m chameleon application check-host` as the intended Linux operator to [check application guest prerequisites](docs/APPLICATIONS.md#check-the-application-host). The diagnostic skips QEMU by default. It never starts a guest or authorizes a launch.

[Chameleon v0.2.0](docs/RELEASE-0.2.md) adds disposable application guests, shared simulated services and recovery for interrupted runs.

The CLI can [inspect and import a Linux application](docs/APPLICATIONS.md) and [run a reviewed static example in a disposable KVM guest](docs/APPLICATIONS.md#run-one-reviewed-application). Each authorized run starts from fresh memory with no disk, NIC or shared folder. Use [guest-only DNS and HTTP](docs/APPLICATIONS.md#isolated-application-worlds) to [compare behavior across Blackout, Ghost Internet and Broken Internet](docs/APPLICATIONS.md#compare-behavior-across-worlds). The next authorized launch [checks interrupted runs](docs/APPLICATIONS.md#recover-after-interruption) before provisioning. [Compare application traces](docs/APPLICATIONS.md#compare-application-traces) to review process exits, scratch file activity, CPU time and peak memory against the retained console.

For concurrent experiments, [share a simulated origin across isolated guests](docs/APPLICATIONS.md#shared-services-for-isolated-guests). Each machine has a private channel and independent delay, loss and failure settings. Choose response shaping or [guest packet shaping](docs/APPLICATIONS.md#shape-packets-inside-each-guest). Compare DNS, HTTP and TLS 1.3 HTTPS observations with the application's file and exit behavior.

Save the group preview and independent receipt digests to [verify an entire shared session](docs/APPLICATIONS.md#verify-an-entire-shared-session). The [comparison report](docs/COMPARISON.md#application-network-measurements) separates simulator observations from guest packet counts for each launch.

Before launching independent groups, [check capacity](docs/APPLICATIONS.md#estimate-shared-guest-capacity) with `python -m chameleon application capacity --runs "$private/alpha"` using an existing private run directory. Controllers sharing one Linux account and local `/tmp` [coordinate guest reservations](docs/APPLICATIONS.md#coordinate-independent-groups) across separate stores.

On Linux, use [HTML export](docs/COMPARISON.md#export-a-verified-html-comparison) to save a verified strict comparison as a standalone offline report.

See [supported environments](docs/ENVIRONMENT.md) and [release gates](docs/ROADMAP.md#release-gates) for coverage and limitations. If you downloaded a source archive, [prepare the source directory](docs/INSTALL.md#prepare-a-source-archive) before building or verifying a wheel.

- [Vision](docs/VISION.md), [prior art](docs/PRIOR_ART.md), and [architecture](docs/ARCHITECTURE.md)
- [Threat model](docs/THREAT_MODEL.md), [security policy](SECURITY.md), and [release gates](docs/ROADMAP.md#release-gates)
- [Contributing](CONTRIBUTING.md)

First-party code is licensed under GPL-3.0-or-later. See the [license](LICENSE) and [dependency inventory](docs/DEPENDENCIES.md).
