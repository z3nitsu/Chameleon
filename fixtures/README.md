# Reviewed fixture candidates

## Windows observation control

[`windows_observation.c`](windows_observation.c) is a harmless x64 console fixture for a disposable, disconnected Windows desktop. Its source SHA-256 with LF endings is `22da2618aea63b76aa1b26b7e1d8eecc16d550912328f21752de692c831dbfb3`. The automated check builds the file twice, compares the executable digests, and uses simulated Sysmon records. Guest execution and collector coverage still require [live qualification](../docs/ROADMAP.md#v08-windows-guest-analysis).

From the repository root in an x64 Visual Studio developer command prompt, run the build check without executing the guest program.

```bat
set "CHAMELEON_BUILD_WINDOWS_FIXTURE=1"
python -B -m unittest discover -s tests -p test_windows_observation.py -v
```

For a private guest build, copy only the reviewed C file to a new private build directory. Use the same pinned MSVC toolset and Windows SDK in each build. Run the following commands in that directory. Retain the compiler version, input digest and independently reviewed output digest. Recheck the exact file with [Windows application inspection](../docs/INSTALL.md#inspect-a-reviewed-windows-application). Keep binaries and build records outside the source tree.

```bat
cl.exe /nologo /std:c17 /W4 /WX /O2 /MT /utf-8 windows_observation.c /link /Brepro /INCREMENTAL:NO advapi32.lib ws2_32.lib
certutil -hashfile windows_observation.exe SHA256
```

Use only inside an authorized guest after external containment and collector readiness checks. Use a fresh restore per trial and a dedicated, unprivileged account. The working directory must be a private `ChameleonFixture` directory directly under a fixed drive root, without links, shares or concurrent writers. Require a hard controller deadline. The program accepts exactly one argument.

The [Sysmon profile](windows_observation_sysmon.xml) targets this fixture on drive C. You can [prepare both launch records and a matching profile](../docs/EVIDENCE.md#prepare-windows-observation-inputs) offline for a chosen drive. Review the profile and [check the staged files](../docs/EVIDENCE.md#check-the-staged-sysmon-files) against your study plan. This template is for an isolated disposable guest. Actual event delivery requires separate verification.

Keep a separate [pinned invocation record](../docs/EVIDENCE.md#verify-a-windows-invocation) for each condition. The two conditions have the same executable digest. Use the [offline trial review](../docs/EVIDENCE.md#review-a-windows-observation-trial) to check the expected argument, working directory and recorded operations. Keep the disposable user's SID digest independently of the Sysmon export. [Review repeated trials](../docs/EVIDENCE.md#review-repeated-windows-observation-trials) to check a saved comparison against both invocation records.

| Condition | Expected observations |
| --- | --- |
| `--control` | Process start, creation of `chameleon-control.tmp`, a ten-byte write and deletion on close, creation of the volatile `HKCU\Software\ChameleonFixtureProbe` key in the 64-bit view, one five-byte UDP datagram between its own loopback sockets to port 43172, then exit |
| `--changed` | The same actions plus creation, write and deletion of `chameleon-changed.tmp` before exit |

The fixture refuses existing file names and fails if the registry key already exists. It leaves the volatile key for inspection until profile retirement. Retire the complete disposable copy even if an operation fails or is interrupted. Verify restoration independently.

On success it emits one JSON line identifying the fixture and condition and exits with code 0. Exit codes 2 through 7 indicate arguments, working directory or control file, registry, loopback exchange, changed file and output failures respectively. An exit or receipt alone cannot prove cleanup or collection. A Sysmon configuration may omit loopback, deletion or other activity. [Match selected events to the reviewed image](../docs/EVIDENCE.md#check-the-recorded-process-against-a-reviewed-executable) and retain partial coverage. An extra observed file in one trace cannot prove its absence from another.

## Blackout smoke

| Field | Value |
| --- | --- |
| Fixture ID | `blackout-smoke` |
| Source | [`blackout_smoke.py`](blackout_smoke.py) |
| Source format | UTF-8 with LF line endings |
| Candidate SHA-256 | `cad5434f660e6a19f28fe762d29e24f6139c1ce52266b45499e9fda2811bd11d` |
| Guest integration | Qualified in a manually supervised Ubuntu/KVM Blackout run |

The expected launch is the candidate source under the pinned guest Python, with no application arguments. The fixture creates a private scratch directory under the Linux guest's `/tmp`, creates an eight-byte `activity.txt`, appends another eight bytes, launches one child using the same interpreter and source, and deletes the file and scratch directory. The child runs with fixed arguments and a five-second timeout. The parent exits with status `0` on completion, `1` on failure, or `2` on invalid arguments. `--child` is reserved for the subprocess. An interrupted run may leave scratch state for the guest reset to remove.

The fixture emits UTF-8 JSON Lines to stdout. Every line carries `schema_version: 1`, `source: "fixture"`, `fixture_id: "blackout-smoke"`, and an event name. A successful run emits `file_created`, `file_modified`, `child_completed`, `child_exited` with status `0`, `file_deleted`, and `parent_completed` with status `0`. The parent relays the expected child receipt after collecting its output. Scratch names vary by run, so the file receipts identify the artifact by its relative name.

For a positive control after containment qualification, independently observe the parent and child start and exit, their process relationship, and creation, modification, and deletion of `activity.txt` in the experiment window. Compare that telemetry with the fixture's stdout and the launcher's exit status. Keep stdout as a fixture-origin artifact and record the scope and completeness of each independent collector. Use the separate containment probes for network coverage. [Threat model](../docs/THREAT_MODEL.md) · [Release gates](../docs/ROADMAP.md#release-gates)

The digest above describes the current source bytes. The image builder and supervisor check the fixture digest against this reviewed value. Retain both the stdout receipt stream and the independent trace for positive observations. [Evidence collection](../docs/COLLECTION.md)

## Blackout quiet

`blackout_quiet.py` is the reviewed quiet control. It prints one `parent_completed` receipt with exit code zero. The quiet image carries this fixture alone, with the same Blackout supervisor and init. The supervisor selects the enclosed fixture and checks its source digest before tracing it under the restricted guest identity. [Image build and enrollment](../docs/INSTALL.md#enroll-the-quiet-control) · [Quiet trace contract](../docs/COLLECTION.md#quiet-blackout-control)

## Network smoke

| Field | Value |
| --- | --- |
| Fixture ID | `network-smoke` |
| Source | [`network_smoke.py`](network_smoke.py) |
| Source format | UTF-8 with LF line endings |
| Candidate SHA-256 | `123c5139036b523dd4801eebf775ccafd42703a6519178bae40b5a9f4283091c` |
| Guest integration | The v2 filesystem fixture invokes this probe. Its zero-NIC and paired KVM runs are documented in the [five-world case study](../docs/CASE_STUDY.md). |

Launch the candidate through the reviewed guest inventory after the dedicated simulator topology passes containment qualification. The fixture accepts zero command-line arguments. It sends one direct IPv4 UDP query for the `fixture.test.` A record to `192.0.2.2:53`. It then opens a separate IPv4 TCP connection to `192.0.2.2:8080` and requests `GET /fixture` with `Host: fixture.test`, regardless of the DNS outcome. Each probe has its own two-second monotonic deadline. The request uses the connected literal-address socket and closes after inspecting the first HTTP status line.

| World | Expected DNS header RCODE | Expected HTTP status |
| --- | --- | --- |
| Blackout | Unavailable | Unavailable |
| Ghost Internet | `0` (NOERROR) | `200` |
| Broken Internet | `3` (NXDOMAIN) | `503` |
| Slow Internet | `0` (NOERROR), when a reply arrives within the deadline | `200`, when a status line arrives within the deadline |
| Custom World | Follows the configured DNS response when the DNS service is enabled | Follows the configured HTTP status when the HTTP service is enabled |

The DNS receipt reports the header RCODE from a response of up to 512 bytes whose transaction ID, opcode and question match the request. Answer records and extended DNS response codes remain outside its observation scope. The HTTP receipt covers the first recognizable HTTP/1.0 or HTTP/1.1 status line in the first 256 bytes. The live qualification should compare the receipts against independent DNS and HTTP evidence and use the separate containment controls to establish network isolation.

Normal invocation emits three bounded JSON Lines with `schema_version: 1`, `source: "fixture"` and `fixture_id: "network-smoke"`. A `dns_reply` or `http_reply` with `outcome: "observed"` includes `rcode` or `status_code` respectively. `outcome: "unavailable"` carries a bounded error category such as `timeout`, `socket-error` or `invalid-reply` and omits the unobserved value. `fixture_completed` carries exit status `0` if both probes produced observations, including NXDOMAIN and 503, and `1` if either result was unavailable. An argument rejection emits `invalid_arguments` and exits with status `2`. Packet loss, disabled services, and unavailable responses are evaluated separately from the fixture exit status and collector coverage.

Build a zero-NIC image with `python -m tools.build_network_smoke` and the reviewed BusyBox and Ubuntu Python runtime pins. Include the socket, HTTP, email, and URL standard-library files in the runtime manifest. Ubuntu's reviewed Python builds in `_socket`. Add `--peer-enrollment` with the canonical record from `enroll_analysis_peer` for a paired image and pin `usr/sbin/ip` in its manifest. The receipt reports the fixed kernel command line and the exact fixture and image digests. [Image builder](../tools/build_network_smoke.py)

Pass `--fixture-version v2` to add the filesystem control in [`network_smoke_files.py`](network_smoke_files.py). Its SHA-256 is `c60e310bb9ba417181d3cdfd2b7ff9a3c613046f7c84767d5a84ee588522f6ac`. The fixture creates a fresh temporary directory in guest scratch space, exclusively creates `activity.txt`, writes 26 fixed bytes, closes and deletes the file, then invokes the exact original network probes. The builder and guest supervisor verify the companion probe source. The default build uses v1. Enroll v2 with its own measured image and use the same version across comparison cohorts. [Trace and coverage](../docs/COLLECTION.md#network-smoke-filesystem-control)

The host loads the build receipt and checks it against the enrolled boot artifact policy. Under the deployment lease, host preparation validates the original blank snapshot and reserves the run-specific output file. Read-only runtime checks verify the matching boot profile and, for paired analysis, the enrolled TAP slot. Execution requires separate lifecycle, console attribution, and containment checks. [Analysis definition](../chameleon/network_smoke_definition.py)

Both images retain independent stdout, trace, and wrapper wait records. The host evidence reader records fixture exit only when the terminal trace, fixture receipt, and wrapper wait agree. Its comparison record links to the original trace bytes. In Blackout, fixture exit `1` is expected when neither service can be reached. Packet and HTTP coverage require independent collectors. Each deployment requires managed admission, collector qualification and cleanup verification. [Evidence reader](../chameleon/network_smoke_evidence.py) · [Threat model](../docs/THREAT_MODEL.md)
