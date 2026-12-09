# SPDX-License-Identifier: GPL-3.0-or-later

import unittest
from struct import pack

from chameleon.simulator_dns import (
    DNS_REPLY_LIMIT, SimulatorDnsError, build_dns_readiness_query, verify_dns_readiness_reply,
)


TRANSACTION = 0xA257
ZONE = b"\x07fixture\x04test\x00"
QUESTION = ZONE + b"\x00\x01\x00\x01"
ADDRESS = b"\xc0\x00\x02\x02"
ZONE_POINTER = b"\xc0\x0c"
NS_NAME = b"\x02ns" + ZONE
NS_COMPRESSED = b"\x02ns" + ZONE_POINTER
SOA_SUFFIX = pack("!5I", 1, 60, 60, 60, 30)


def rr(owner, record_type, data, *, record_class=1, length=None):
    return owner + pack("!HHIH", record_type, record_class, 30, len(data) if length is None else length) + data


A_RECORD = rr(ZONE_POINTER, 1, ADDRESS)
NS_RECORD = rr(ZONE_POINTER, 2, NS_COMPRESSED)
SOA_RECORD = rr(ZONE_POINTER, 6, NS_COMPRESSED + b"\x0ahostmaster" + ZONE_POINTER + SOA_SUFFIX)


def response(*, transaction=TRANSACTION, flags=0x8400, question_count=1, question=QUESTION, answers=(), authorities=(), extra=()):
    header = pack("!6H", transaction, flags, question_count, len(answers), len(authorities), len(extra))
    return header + question + b"".join((*answers, *authorities, *extra))


class SimulatorDnsTests(unittest.TestCase):
    def test_builds_one_fixed_question_and_validates_transaction_bounds(self):
        self.assertEqual(DNS_REPLY_LIMIT, 512)
        self.assertEqual(build_dns_readiness_query(TRANSACTION), b"\xa2\x57\0\0\0\x01\0\0\0\0\0\0" + QUESTION)
        self.assertEqual(build_dns_readiness_query(0)[:2], b"\0\0")
        self.assertEqual(build_dns_readiness_query(65535)[:2], b"\xff\xff")
        for transaction in (-1, 65536, True, "42", None):
            with self.subTest(transaction=transaction), self.assertRaises(SimulatorDnsError):
                build_dns_readiness_query(transaction)
            with self.subTest(reply_transaction=transaction), self.assertRaises(SimulatorDnsError):
                verify_dns_readiness_reply(response(answers=(A_RECORD,)), transaction=transaction, expected="address")

    def test_accepts_compressed_and_uncompressed_fixed_address_replies(self):
        ns_rdata_offset = len(response(answers=(A_RECORD,))) + len(ZONE_POINTER) + 10
        compressed_glue = rr(pack("!H", 0xC000 | ns_rdata_offset), 1, ADDRESS)
        for raw in (
            response(answers=(A_RECORD,)),
            response(question=QUESTION.replace(b"fixture", b"Fixture"), answers=(rr(ZONE, 1, ADDRESS),)),
            response(answers=(A_RECORD,), authorities=(NS_RECORD,)),
            response(answers=(A_RECORD,), authorities=(NS_RECORD,), extra=(compressed_glue,)),
            response(answers=(rr(ZONE, 1, ADDRESS),), authorities=(rr(ZONE, 2, NS_NAME),),
                     extra=(rr(NS_NAME, 1, ADDRESS),)),
        ):
            with self.subTest(raw=raw):
                self.assertIsNone(verify_dns_readiness_reply(raw, transaction=TRANSACTION, expected="address"))

    def test_accepts_exact_nxdomain_with_empty_answer_and_optional_fixed_zone_soa(self):
        soa_uncompressed = rr(ZONE, 6, NS_NAME + b"\x0ahostmaster" + ZONE + SOA_SUFFIX)
        for raw in (
            response(flags=0x8403), response(flags=0x8403, authorities=(SOA_RECORD,)),
            response(flags=0x8403, authorities=(soa_uncompressed,)),
        ):
            with self.subTest(raw=raw):
                self.assertIsNone(verify_dns_readiness_reply(raw, transaction=TRANSACTION, expected="nxdomain"))

    def test_rejects_wrong_transaction_question_or_resource_answer(self):
        for raw in (
            response(transaction=TRANSACTION + 1, answers=(A_RECORD,)),
            response(question_count=0, answers=(A_RECORD,)),
            response(question_count=2, answers=(A_RECORD,)),
            response(question=QUESTION.replace(b"fixture", b"outside"), answers=(A_RECORD,)),
            response(question=ZONE + b"\x00\x1c\x00\x01", answers=(A_RECORD,)),
            response(question=ZONE + b"\x00\x01\x00\x03", answers=(A_RECORD,)),
            response(answers=(rr(ZONE_POINTER, 1, b"\xc0\x00\x02\x01"),)),
            response(answers=(rr(NS_NAME, 1, ADDRESS),)),
            response(answers=(rr(ZONE_POINTER, 1, ADDRESS, record_class=3),)),
            response(answers=(rr(ZONE_POINTER, 5, ZONE_POINTER),)),
            response(answers=(A_RECORD, A_RECORD)),
            response(),
        ):
            with self.subTest(raw=raw), self.assertRaises(SimulatorDnsError):
                verify_dns_readiness_reply(raw, transaction=TRANSACTION, expected="address")

    def test_rejects_non_authoritative_recursion_truncation_and_other_response_flags(self):
        for flags in (0x0400, 0x8000, 0x8600, 0x8500, 0x8480, 0x8440, 0x8420, 0x8410, 0x8C00, 0x8402, 0x8403):
            with self.subTest(flags=flags), self.assertRaises(SimulatorDnsError):
                verify_dns_readiness_reply(response(flags=flags, answers=(A_RECORD,)),
                                           transaction=TRANSACTION, expected="address")
        for flags in (0x8400, 0x8402, 0x8405):
            with self.subTest(flags=flags), self.assertRaises(SimulatorDnsError):
                verify_dns_readiness_reply(response(flags=flags), transaction=TRANSACTION, expected="nxdomain")
        with self.assertRaises(SimulatorDnsError):
            verify_dns_readiness_reply(response(flags=0x8403, answers=(A_RECORD,)),
                                       transaction=TRANSACTION, expected="nxdomain")
        for expected in ("", "noerror", True, None):
            with self.subTest(expected=expected), self.assertRaises(SimulatorDnsError):
                verify_dns_readiness_reply(response(answers=(A_RECORD,)), transaction=TRANSACTION, expected=expected)

    def test_rejects_unrelated_authority_glue_and_edns(self):
        unsup_edns = rr(b"\0", 41, b"", record_class=1232)
        for raw, expected in (
            (response(answers=(A_RECORD,), authorities=(rr(ZONE_POINTER, 2, b"\x01x" + ZONE_POINTER),)), "address"),
            (response(answers=(A_RECORD,), authorities=(NS_RECORD, NS_RECORD)), "address"),
            (response(answers=(A_RECORD,), authorities=(NS_RECORD,), extra=(rr(NS_NAME, 1, b"\xc0\x00\x02\x99"),)), "address"),
            (response(answers=(A_RECORD,), authorities=(NS_RECORD,), extra=(rr(ZONE, 1, ADDRESS),)), "address"),
            (response(answers=(A_RECORD,), extra=(rr(NS_NAME, 1, ADDRESS),)), "address"),
            (response(answers=(A_RECORD,), authorities=(NS_RECORD,), extra=(unsup_edns,)), "address"),
            (response(flags=0x8403, authorities=(NS_RECORD,)), "nxdomain"),
            (response(flags=0x8403, authorities=(rr(ZONE_POINTER, 6, NS_COMPRESSED + b"\x01x" + ZONE_POINTER + SOA_SUFFIX),)),
             "nxdomain"),
            (response(flags=0x8403, authorities=(SOA_RECORD,), extra=(unsup_edns,)), "nxdomain"),
        ):
            with self.subTest(raw=raw), self.assertRaises(SimulatorDnsError):
                verify_dns_readiness_reply(raw, transaction=TRANSACTION, expected=expected)

    def test_rejects_truncated_bounds_trailing_bytes_and_invalid_compression(self):
        valid = response(answers=(A_RECORD,), authorities=(NS_RECORD,))
        for length in range(len(valid)):
            with self.subTest(length=length), self.assertRaises(SimulatorDnsError):
                verify_dns_readiness_reply(valid[:length], transaction=TRANSACTION, expected="address")

        answer_offset = len(response())
        for raw in (
            valid + b"\0", valid.ljust(DNS_REPLY_LIMIT + 1, b"\0"), bytearray(valid),
            response(answers=(rr(ZONE_POINTER, 1, ADDRESS, length=3),)),
            response(answers=(rr(ZONE_POINTER, 1, ADDRESS, length=5),)),
            response(answers=(rr(b"\xc0\x0d", 1, ADDRESS),)),  # Inside a question label.
            response(answers=(rr(b"\xc0\x00", 1, ADDRESS),)),  # In the DNS header.
            response(answers=(rr(pack("!H", 0xC000 | answer_offset), 1, ADDRESS),)),  # Self pointer.
            response(answers=(rr(pack("!H", 0xC000 | (answer_offset + 12)), 1, ADDRESS),)),  # Forward pointer.
            response(question=b"\x40" + QUESTION, answers=(A_RECORD,)),  # Unsupported label encoding.
        ):
            with self.subTest(raw=raw), self.assertRaises(SimulatorDnsError):
                verify_dns_readiness_reply(raw, transaction=TRANSACTION, expected="address")
