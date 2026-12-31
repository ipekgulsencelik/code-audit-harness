"""Exercise the advisory boundary with in-memory providers only."""
from dataclasses import replace
import json
import unittest
from unittest.mock import patch

from codeaudit.application.llm_review import ReviewStatus, review_report
from codeaudit.domain.models import Finding, Report, Severity
from codeaudit.domain.review_evidence import ReviewRequest, MAX_REVIEW_FINDINGS
from codeaudit.domain.review_ports import MAX_REVIEW_RESPONSE_BYTES, require_review_response_bytes
from codeaudit.infrastructure.review_response import decode_review_response


def report() -> Report:
    return Report((
        Finding("SEC001", Severity.HIGH, "private/path.py", 12, "private", "private fix"),
        Finding("SEC002", Severity.HIGH, "private/path.py", 13, "private", "private fix"),
        Finding("INT004", Severity.LOW, "private/path.py", 14, "private", "private fix"),
    ), (), 1, Severity.HIGH)


def payload(request: ReviewRequest) -> dict[str, object]:
    return {"schema_version": 1, "request_digest": request.digest,
            "rule_order": ["SEC002", "SEC001", "INT004"]}


class FakeProvider:
    def __init__(self, raw: bytes | None = None, fail: bool = False):
        self.raw = raw
        self.fail = fail
        self.requests: list[ReviewRequest] = []

    def review(self, request: ReviewRequest) -> bytes:
        self.requests.append(request)
        if self.fail:
            raise RuntimeError("private provider detail")
        if self.raw is not None:
            return self.raw
        return json.dumps(payload(request)).encode("utf-8")


class ReviewServiceTest(unittest.TestCase):
    def test_disabled_by_default(self):
        provider = FakeProvider()
        result = review_report(report(), provider, decode_review_response)
        self.assertEqual(result.status, ReviewStatus.DISABLED)
        self.assertEqual(result.ordered_evidence, ())
        self.assertEqual(provider.requests, [])

    def test_incomplete_evidence_never_calls_provider(self):
        provider = FakeProvider()
        invalid_reports = (
            replace(report(), errors=("private",)),
            replace(report(), engine_status=(("mypy", "incomplete"),)),
            replace(report(), engine_status=(("mypy", "unknown"),)),
            replace(report(), findings=()),
            replace(report(), findings=report().findings[:1] * (MAX_REVIEW_FINDINGS + 1)),
        )
        for data in invalid_reports:
            result = review_report(data, provider, decode_review_response, enabled=True)
            self.assertEqual(result.status, ReviewStatus.EVIDENCE_UNAVAILABLE)
            self.assertEqual(result.ordered_evidence, ())
        self.assertEqual(provider.requests, [])

    def test_opt_in_metadata_only_and_order(self):
        provider = FakeProvider()
        data = replace(report(), engine_status=(("builtin", "completed"),))
        before = data.to_dict()
        result = review_report(data, provider, decode_review_response, enabled=True)
        self.assertEqual(result.status, ReviewStatus.COMPLETED)
        self.assertEqual(tuple(row.rule for row in result.ordered_evidence),
                         ("SEC002", "SEC001", "INT004"))
        self.assertEqual(len(provider.requests), 1)
        self.assertNotIn("private", json.dumps(provider.requests[0].to_dict()))
        self.assertEqual(data.to_dict(), before)
        self.assertEqual(data.exit_code, 1)

    def test_failed_provider_does_not_retry_or_change_report(self):
        provider = FakeProvider(fail=True)
        data = report()
        before = data.to_dict()
        result = review_report(data, provider, decode_review_response, enabled=True)
        self.assertEqual(result.status, ReviewStatus.PROVIDER_FAILED)
        self.assertEqual(result.ordered_evidence, ())
        self.assertNotIn("private", repr(result))
        self.assertEqual(len(provider.requests), 1)
        self.assertEqual(data.to_dict(), before)

    def test_malformed_response_does_not_retry(self):
        provider = FakeProvider(b"not JSON: private")
        result = review_report(report(), provider, decode_review_response, enabled=True)
        self.assertEqual(result.status, ReviewStatus.RESPONSE_REJECTED)
        self.assertEqual(result.ordered_evidence, ())
        self.assertNotIn("private", repr(result))
        self.assertEqual(len(provider.requests), 1)

    def test_bounded_payload_before_decoder(self):
        decoded: list[bytes] = []

        def record(raw: bytes) -> object:
            decoded.append(raw)
            return None

        for raw in (b"", b" " * (MAX_REVIEW_RESPONSE_BYTES + 1)):
            result = review_report(report(), FakeProvider(raw), record, enabled=True)
            self.assertEqual(result.status, ReviewStatus.RESPONSE_REJECTED)
        self.assertEqual(decoded, [])

    def test_decoder_failure_is_advisory_failure(self):
        def fail(raw: bytes) -> object:
            raise RuntimeError("private decoder detail")

        result = review_report(report(), FakeProvider(), fail, enabled=True)
        self.assertEqual(result.status, ReviewStatus.RESPONSE_REJECTED)
        self.assertNotIn("private", repr(result))

    def test_semantic_validation_is_mandatory(self):
        def invalid(raw: bytes) -> object:
            document = decode_review_response(raw)
            if not isinstance(document, dict):
                raise ValueError("Invalid fixture.")
            return {**document, "rule_order": ["INT004", "SEC001", "SEC002"]}

        result = review_report(report(), FakeProvider(), invalid, enabled=True)
        self.assertEqual(result.status, ReviewStatus.RESPONSE_REJECTED)
        self.assertEqual(result.ordered_evidence, ())

    def test_free_text_verdict_and_wrong_digest_rejected(self):
        provider = FakeProvider()
        data = report()
        review_report(data, provider, decode_review_response, enabled=True)
        valid = payload(provider.requests[0])
        cases = (
            {**valid, "verdict": "PASS"},
            {**valid, "request_digest": "stale"},
            {**valid, "rule_order": ["SEC001", "SEC001", "INT004"]},
        )
        for case in cases:
            raw = json.dumps(case).encode("utf-8")
            result = review_report(data, FakeProvider(raw), decode_review_response, enabled=True)
            self.assertEqual(result.status, ReviewStatus.RESPONSE_REJECTED)
            self.assertEqual(result.ordered_evidence, ())
        self.assertEqual(data.exit_code, 1)


class ReviewDecoderTest(unittest.TestCase):
    def test_valid_json_and_exact_byte_limit(self):
        raw = b'{"schema_version":1}'
        padded = raw + b" " * (MAX_REVIEW_RESPONSE_BYTES - len(raw))
        self.assertEqual(decode_review_response(padded), {"schema_version": 1})

    def test_containers_inside_quoted_strings_do_not_count(self):
        value = {"a": 'escaped quote " followed by [[[[ and \\'}
        self.assertEqual(decode_review_response(json.dumps(value).encode("utf-8")), value)

    def test_wrong_response_types_rejected(self):
        raw_values: tuple[object, ...] = (None, "{}", bytearray(b"{}"), 3)
        for raw in raw_values:
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                require_review_response_bytes(raw)

    def test_duplicate_keys_at_any_depth(self):
        for raw in (b'{"a":1,"a":2}', b'{"a":{"b":1,"b":2}}',
                    b'{"a":1,"\\u0061":2}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                decode_review_response(raw)

    def test_nonstandard_numbers_and_floats(self):
        for raw in (b"NaN", b"Infinity", b"-Infinity", b"1.0", b"1e99"):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                decode_review_response(raw)

    def test_invalid_encoding_and_trailing_document(self):
        for raw in (b"\xff", b"\xef\xbb\xbf{}", b"{} {}", b"{", b"\"bad\nstring\""):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                decode_review_response(raw)

    def test_oversize_empty_and_deep_nesting(self):
        for raw in (b"", b" " * (MAX_REVIEW_RESPONSE_BYTES + 1),
                    b"[" * 3000 + b"]" * 3000):
            with self.subTest(size=len(raw)), self.assertRaises(ValueError):
                decode_review_response(raw)


    def test_quoted_escape_boundaries_preserve_container_depth(self):
        backslash = chr(92)
        quote = '"'
        for value in ("[{}]", backslash, backslash * 2, quote, backslash + quote,
                      "quoted [ [ [ ] ] ] and " + backslash * 3):
            document = {"first": [value], "following": []}
            with self.subTest(value=value):
                self.assertEqual(decode_review_response(json.dumps(document).encode("utf-8")), document)

    def test_containers_rejected_before_json_parser(self):
        deep = json.dumps({"first": chr(92) + chr(34), "nested": [[]]}).encode("utf-8")
        for raw in (deep, b"]", b'{"a": [[]}]}'):
            with self.subTest(raw=raw), patch("codeaudit.infrastructure.review_response.json.loads") as parser:
                with self.assertRaisesRegex(ValueError, r"^Invalid review response JSON\.$"):
                    decode_review_response(raw)
                parser.assert_not_called()
