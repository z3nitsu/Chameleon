# Bounded capture ingestion

The collection adapters accept bytes already collected for a known run. They keep the original artifact and check its declared collector against the experiment before writing to the evidence bundle. A collector supplies its own capture readiness, clock alignment, loss, and observation window. Ingestion never sets a run outcome or marks a collection scope complete. [Evidence bundles](EVIDENCE.md)

| Entry point in `chameleon.collection` | Accepted input | Evidence written |
| --- | --- | --- |
| `ingest_dns_pcap` | Classic PCAP 2.4 containing untagged Ethernet and IPv4 UDP traffic on the fixed `fixture.test` simulator DNS path | The raw capture and eligible DNS query/response events. Locators span the original record header and captured frame. |
| `ingest_fixture_stdout` | The selected reviewed fixture's JSON Lines stdout | The original stdout artifact. A typed report points to each statement's exact byte range and identifies it as fixture-origin. |

The DNS decoder checks packet and wire-format boundaries and matches responses against earlier questions using the transaction, question, and observed endpoint pair. Its current profile supports direct IPv4 A answers and the authorized NXDOMAIN response. Capture completeness remains unknown, even for an empty or wholly decoded file. Malformed or unsupported records, ambiguous transactions, and truncated captures remain identifiable. The decoder does not validate packet checksums or cover IPv6, VLAN tags, reassembly, EDNS, TCP, or HTTP. Timestamp submicroseconds are recorded in health and preserved in the original bytes. [Classic PCAP specification](https://www.ietf.org/archive/id/draft-ietf-opsawg-pcap-09.html) · [DNS format](https://www.rfc-editor.org/rfc/rfc1035.html)

The fixture decoder validates ordering, framing, the selected fixture identity, and bounded field values. A complete receipt stream can describe an unavailable probe. The inspection result retains valid earlier receipts when later bytes are invalid. Fixture exit statements remain self-reports. Process, filesystem, network and controller exit observations must come from independently attributable collectors or the launcher.
