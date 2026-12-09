# Bounded capture ingestion

The collection adapters accept bytes already collected for a known run. They keep the original artifact and check its declared collector against the experiment before writing to the evidence bundle. A collector supplies its own capture readiness, clock alignment, loss, and observation window. Ingestion never sets a run outcome or marks a collection scope complete. [Evidence bundles](EVIDENCE.md)

| Entry point in `chameleon.collection` | Accepted input | Evidence written |
| --- | --- | --- |
| `ingest_dns_pcap` | Classic PCAP 2.4 containing untagged Ethernet and IPv4 UDP traffic on the fixed `fixture.test` simulator DNS path | The raw capture and eligible DNS query/response events. Locators span the original record header and captured frame. |
| `ingest_fixture_stdout` | The selected reviewed fixture's JSON Lines stdout | The original stdout artifact. A typed report points to each statement's exact byte range and identifies it as fixture-origin. |
| `ingest_blackout_smoke_console` | Bounded serial log for the reviewed Blackout smoke guest supervisor | The original serial log. A typed report identifies each decoded stream and its exact byte range in the console. |

The DNS decoder checks packet and wire-format boundaries and matches responses against earlier questions using the transaction, question, and observed endpoint pair. Its current profile supports direct IPv4 A answers and the authorized NXDOMAIN response. Capture completeness remains unknown, even for an empty or wholly decoded file. Malformed or unsupported records, ambiguous transactions, and truncated captures remain identifiable. The decoder does not validate packet checksums or cover IPv6, VLAN tags, reassembly, EDNS, TCP, or HTTP. Timestamp submicroseconds are recorded in health and preserved in the original bytes. [Classic PCAP specification](https://www.ietf.org/archive/id/draft-ietf-opsawg-pcap-09.html) · [DNS format](https://www.rfc-editor.org/rfc/rfc1035.html)

The fixture decoder validates ordering, framing, the selected fixture identity, and bounded field values. A complete receipt stream can describe an unavailable probe. The inspection result retains valid earlier receipts when later bytes are invalid. Fixture exit statements remain self-reports. Process, filesystem, network and controller exit observations must come from independently attributable collectors or the launcher.

## Blackout smoke console

Read the enrolled console after independently confirming guest shutdown. Set the reader limit to 256 KiB and declare collector `blackout-smoke-console` version `1`. The console log retains the guest supervisor frames in their original order and preserves other boot and shutdown output. Each frame is a line with prefix `CHAMELEON_BLACKOUT_SMOKE_V1 `. After `BEGIN`, the supervisor sends `STDOUT`, `TRACE` and `WAIT` in order followed by `END`. Each stream line has two space-separated fields after the name. A payload uses a lowercase SHA-256 digest followed by canonical Base64. An omitted stream uses `OMITTED` followed by `limit` or `unavailable`. The respective payload limits are 3,584 bytes, 128 KiB and 4 KiB.

The decoder retains earlier validated frames when later framing fails and reports an incomplete or overflowing console explicitly. The digest checks transport consistency. The console report records framing and stream presence independently of coverage, containment, or experiment outcome. Interpret stdout, trace observations and launcher status under their respective source and clock limitations.
