# SPDX-License-Identifier: GPL-3.0-or-later
"""Read manifest-pinned paired captures through the research API and HTTP handler."""

from base64 import b64decode
import unittest
from unittest.mock import patch

from chameleon.events import RawReference
from chameleon.network_smoke_store import DNS_PCAP_ARTIFACT
from chameleon.paired_packet_inspection import inspect_paired_packets
from chameleon.research_api import ResearchAPI, ResearchAPIError, ResearchProblem
from test_network_smoke_store import RUN
import test_paired_packet_inspection as packet_fixture
import test_research_http as http_fixture


PATH = f"/api/v1/runs/{RUN}/paired-packets"


class ResearchPairedPacketTests(unittest.TestCase):
    def fixture(self):
        fixture = packet_fixture.PairedPacketInspectionTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        return fixture

    def setUp(self):
        self.http = http_fixture.ResearchHTTPTests()
        self.addCleanup(self.http.doCleanups)
        self.http.setUp()
        self.primary = self.fixture()
        self.bundle, _ = self.primary.publish((self.primary.query, self.primary.reply), (9, 129))
        self.pin = self.bundle.manifest.sha256
        self.url = f"{PATH}?manifest_sha256={self.pin}"
        self.api = ResearchAPI(self.primary.capture.root)
        self.http.server._api = self.api

    def assert_problem(self, api, problem, **options):
        with self.assertRaises(ResearchAPIError) as error:
            api.paired_packets(RUN, **options)
        self.assertIs(error.exception.problem, problem)

    def assert_error(self, target, status, code, *, method="GET", **options):
        result = self.http.exchange(method, target, **options)
        self.http.assert_error(result, status, code)
        for private in (str(self.primary.capture.root), self.pin, "raw_base64", "altered.test"):
            self.assertNotIn(private, result[2]["error"]["message"])

    def test_overview_and_selected_bytes_follow_the_pinned_source(self):
        second = self.fixture()
        candidate = second.capture._publish_packet_run(RUN, include_tcp=True, host_admission=second.admission)
        api = ResearchAPI(self.primary.capture.root, candidate_root=second.capture.root)
        self.http.server._api = api
        for bundle, source, number in ((self.bundle, "primary", 1), (candidate, "candidate", 3)):
            pin = bundle.manifest.sha256
            url = f"{PATH}?manifest_sha256={pin}"
            options = {"manifest_sha256": pin}
            if source == "candidate":
                options["source"] = source
                url += "&source=candidate"
            with self.subTest(source=source):
                expected = inspect_paired_packets(bundle, manifest_sha256=pin) | {"source": source}
                self.assertEqual(api.paired_packets(RUN, **options), expected)
                status, _, report = self.http.exchange("GET", url)
                self.assertEqual((status, report), (200, expected))
                self.assertTrue(all("raw_base64" not in row for row in report["records"]))

                original = inspect_paired_packets(bundle, manifest_sha256=pin, record=number, include_raw=True)
                self.assertEqual(api.paired_packets(RUN, record=number, **options), original | {"source": source})
                target = f"{PATH}?manifest_sha256={pin}&source={source}&record={number}"
                status, _, selected = self.http.exchange("GET", target)
                self.assertEqual((status, selected), (200, original | {"source": source}))
                row, = selected["records"]
                raw = b64decode(row["raw_base64"], validate=True)
                self.assertEqual(raw, bundle.inspect(RawReference.from_mapping(row["raw_ref"])))
                if source == "candidate":
                    self.assertEqual(row["tcp_flags"], 0x12)
                    self.assertIsNone(row["kernel"])
                else:
                    self.assertEqual(raw[16:], self.primary.query)
                    self.assertEqual(row["kernel"]["status"], 9)

        for source, pin in (("candidate", self.pin), ("primary", candidate.manifest.sha256), ("primary", "0" * 64)):
            with self.subTest(source=source, pin=pin):
                self.assert_problem(api, ResearchProblem.INCOMPATIBLE, manifest_sha256=pin, source=source, record=1)
                self.assert_error(f"{PATH}?manifest_sha256={pin}&source={source}&record=1", 409, "incompatible")

    def test_bounded_record_numbers_distinguish_invalid_requests_from_absent_packets(self):
        for record in (True, False, 1.0, "1", [], -1, 0, 513):
            with self.subTest(record=record):
                self.assert_problem(self.api, ResearchProblem.INVALID_REQUEST, manifest_sha256=self.pin, record=record)
        for number in ("", "01", "true", "1.0", "-1", "0", "513", "9" * 32):
            with self.subTest(number=number):
                self.assert_error(f"{self.url}&record={number}", 400, "invalid_request")
        for number in (3, 512):
            with self.subTest(number=number):
                self.assert_problem(self.api, ResearchProblem.NOT_FOUND, manifest_sha256=self.pin, record=number)
                self.assert_error(f"{self.url}&record={number}", 404, "not_found")

    def test_unscoped_missing_and_resealed_captures_cannot_return_even_an_unaltered_reply(self):
        missing = self.fixture()
        absent = missing.capture._publish_packet_run(RUN, host_admission=missing.admission, retain_capture=False)
        for kind, bundle in (
            ("unscoped", self.fixture().capture._publish_packet_run(RUN)),
            ("missing", absent),
            ("altered query", self.primary.capture._reseal(self.bundle, change="payload")),
        ):
            api = ResearchAPI(bundle._path.parent)
            self.http.server._api = api
            pin = bundle.manifest.sha256
            for record in (None, 2):
                with self.subTest(kind=kind, record=record):
                    self.assert_problem(api, ResearchProblem.UNAVAILABLE, manifest_sha256=pin, record=record)
                    target = f"{PATH}?manifest_sha256={pin}" + ("" if record is None else f"&record={record}")
                    self.assert_error(target, 503, "unavailable")

    def test_modified_reply_invalidates_an_earlier_overview_and_query_selection(self):
        self.assertEqual(self.http.exchange("GET", self.url)[0], 200)
        path = self.primary.capture.root / RUN / f"artifact-{DNS_PCAP_ARTIFACT}.raw"
        pcap = path.read_bytes()
        path.write_bytes(pcap[:-1] + bytes((pcap[-1] ^ 1,)))
        self.assert_problem(self.api, ResearchProblem.UNAVAILABLE, manifest_sha256=self.pin, record=1)
        self.assert_error(f"{self.url}&record=1", 503, "unavailable")
        self.assert_error(self.url, 503, "unavailable")

    def test_root_replaced_after_packet_verification_invalidates_the_result(self):
        root = self.http.root / "enrolled"
        root.mkdir()
        self.bundle._path.rename(root / RUN)
        api = ResearchAPI(root)

        def replace_after_read(*args, **options):
            result = inspect_paired_packets(*args, **options)
            root.rename(self.http.root / "retired")
            root.mkdir()
            return result

        with patch("chameleon.research_api.inspect_paired_packets", side_effect=replace_after_read) as inspect:
            self.assert_problem(api, ResearchProblem.UNAVAILABLE, manifest_sha256=self.pin, record=1)
            inspect.assert_called_once()

    def test_requires_authentication_and_rejects_overrides_before_inspection(self):
        with patch("chameleon.research_api.inspect_paired_packets") as inspect:
            for pin in (None, True, "", "0" * 63, "A" * 64):
                with self.subTest(pin=pin):
                    self.assert_problem(self.api, ResearchProblem.INVALID_REQUEST, manifest_sha256=pin)
            self.assert_problem(self.api, ResearchProblem.INVALID_REQUEST, manifest_sha256=self.pin, source="other")
            for target in (PATH, f"{PATH}?record=1", f"{PATH}?manifest_sha256=abc", self.url.replace(RUN, "..")):
                self.assert_error(target, 400, "invalid_request")
            for query in (
                f"manifest_sha256={self.pin}", "source=other", "source=primary&source=candidate", "record=1&record=2",
                "root=other", "include_raw=true", "offset=0", "artifact_id=fixture-stdout", "length=1",
                "dns_scope=external", "ifindex=19", "namespace=8",
            ):
                with self.subTest(query=query):
                    self.assert_error(f"{self.url}&{query}", 400, "invalid_request")
            target = f"{self.url}&record=1"
            self.assert_error(target, 401, "unauthorized", authorize=False)
            self.assert_error(target, 401, "unauthorized", extra={"Authorization": "Bearer incorrect"})
            self.assert_error(target, 403, "forbidden", extra={"Host": "foreign.invalid"})
            self.assert_error(target, 400, "invalid_request", body={"record": 1})
            self.assert_error(target, 405, "method_not_allowed", method="POST")
            self.assert_error(target.replace(RUN, "b" * 32), 404, "not_found")
            inspect.assert_not_called()
