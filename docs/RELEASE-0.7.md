# Chameleon 0.7.0

The [research workspace](RESEARCH.md#campaigns) now checks application inspection receipts, reopens standalone and shared schedules, and links every verified campaign member to its original evidence. Timeline search covers the full run before pagination.

## Review a study

1. [Install the workspace wheel](INSTALL.md#install-and-verify) in a new environment. For a [source build](INSTALL.md#prepare-a-source-archive), set `CHAMELEON_VERSION=0.7.0`. Keep the previous installation, evidence directories, enrollment files and independent digests.
2. In **Campaigns → Intake**, check a reviewed application's CLI inspection receipt against a trusted build digest. Import and verify the original file on Linux. Only the receipt belongs in the browser.
3. Use **Design** to download a validated schedule. Reopen the JSON and check its digest, order, repetitions and machine policies. [Bind private inputs and preview the plan](APPLICATIONS.md#use-a-workspace-schedule). The CLI requires separate execution approval.
4. [Monitor the campaign](RESEARCH.md#campaigns) and verify its index against the digest saved at completion. Expand a machine and choose **Open run evidence**. Search for `http-response` in the timeline, open a matching event and inspect its original bytes. Check the collector and coverage before interpreting missing results.
5. Compare the same machine across conditions. Follow a finding through its graph and inspect the timeline windows on each recorded clock. Export the comparison, reopen it against the original evidence and check the digest. Use **Prepare replay** on an eligible source. Confirm the exported plan's run ID and manifest SHA-256 before any new admission.

## Compatibility and limits

Keep the browser assets and service at the same version. Existing schedules, evidence and comparison formats are unchanged. Schedule files contain no enrollment or execution permission. Receipt checks run locally in the browser and cannot establish file provenance, storage or safety.

Search matches literal text in recorded event fields. An empty result never establishes absence. For a [temporary HTTP outage](APPLICATIONS.md#schedule-a-temporary-http-outage), distinguish the affected machine from its unchanged control and retain uncertainty where the simulator's coverage is partial.

[Workspace qualification](ROADMAP.md#v07-research-workspace) covers desktop Chrome and a 360-pixel viewport with test fixtures. Check physical mobile devices separately. The Linux guest study exercises the underlying research API on recorded evidence from QEMU 10.2.1 and 11.0.0. Windows support covers offline review and installation subject to local application control. Live application execution requires a qualified Linux deployment.
