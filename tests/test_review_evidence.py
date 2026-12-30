"""Metadata-only LLM review contract; no provider or network required."""
from dataclasses import replace
import json
import unittest

from codeaudit.domain.models import Finding, Report, Severity
from codeaudit.domain.review_evidence import (
    MAX_REVIEW_FINDINGS, build_review_request, validate_review_order, validate_review_request,
)


def item(rule: str, severity: Severity = Severity.HIGH) -> Finding:
    return Finding(rule, severity, "private/customer.py", 137, "private message", "private fix")


def report(*findings: Finding) -> Report:
    return Report(findings, (), 3, Severity.HIGH, head_commit="private commit")


def response(request, *order):
    return {"schema_version": 1, "request_digest": request.digest, "rule_order": list(order)}


class ReviewEvidenceTest(unittest.TestCase):
    def test_only_allowlisted_metadata_leaves_request(self):
        data = report(item("SEC001"), item("SEC001"), item("INT004", Severity.LOW),
                      item("untrusted instruction"))
        request = build_review_request(data)
        self.assertEqual(request.to_dict()["evidence"], [
            {"rule": "INT004", "severity": "low", "count": 1},
            {"rule": "SEC001", "severity": "high", "count": 2},
        ])
        self.assertEqual(request.excluded, 1)
        payload = json.dumps(request.to_dict())
        for text in ("private", "137", "untrusted instruction", "head_commit"):
            self.assertNotIn(text, payload.replace(request.digest, ""))

    def test_exact_ids_and_graph_severities(self):
        data = report(item("ARC002"), item("ARC003", Severity.MEDIUM),
                      item("MOD001"), item("INT004", Severity.LOW),
                      item("SEC001-extra"), item("RUFF-F821"))
        request = build_review_request(data)
        self.assertEqual([row.rule for row in request.evidence],
                         ["ARC002", "ARC003", "INT004", "MOD001"])
        self.assertEqual(request.excluded, 2)

    def test_digest_stable_and_content_bound(self):
        data = report(item("SEC001"), item("SEC002"))
        request = build_review_request(data)
        self.assertEqual(request.digest, build_review_request(
            replace(data, findings=tuple(reversed(data.findings)))).digest)
        self.assertNotEqual(request.digest, build_review_request(
            report(item("SEC001"), item("SEC002"), item("SEC002"))).digest)
        self.assertNotEqual(request.digest, build_review_request(
            report(item("SEC001"), item("SEC002"), item("unknown"))).digest)

    def test_incomplete_report_rejected(self):
        data = replace(report(item("SEC001")), errors=("missing",))
        with self.assertRaises(ValueError):
            build_review_request(data)

    def test_empty_and_unknown_only_rejected(self):
        for data in (report(), report(item("unknown"))):
            with self.subTest(data=data), self.assertRaises(ValueError):
                build_review_request(data)

    def test_oversized_report_rejected(self):
        finding = item("SEC001")
        self.assertEqual(build_review_request(report(*([finding] * MAX_REVIEW_FINDINGS)))
                         .evidence[0].count, MAX_REVIEW_FINDINGS)
        with self.assertRaises(ValueError):
            build_review_request(report(*([finding] * (MAX_REVIEW_FINDINGS + 1))))

    def test_catalog_severity_mismatch_rejected(self):
        with self.assertRaises(ValueError):
            build_review_request(report(item("SEC001", Severity.LOW)))

    def test_valid_advisory_order(self):
        data = report(item("SEC001"), item("SEC002"), item("INT004", Severity.LOW))
        request = build_review_request(data)
        rows = validate_review_order(request, response(request, "SEC002", "SEC001", "INT004"))
        self.assertEqual([row.rule for row in rows], ["SEC002", "SEC001", "INT004"])
        self.assertEqual(data.exit_code, 1)

    def test_cannot_demote_blocking_severity(self):
        request = build_review_request(report(item("SEC001"), item("INT004", Severity.LOW)))
        with self.assertRaises(ValueError):
            validate_review_order(request, response(request, "INT004", "SEC001"))

    def test_missing_duplicate_unknown_rules_rejected(self):
        request = build_review_request(report(item("SEC001"), item("SEC002")))
        for order in (("SEC001",), ("SEC001", "SEC001"), ("SEC001", "SEC003"),
                      ("SEC001", ["SEC002"])):
            with self.subTest(order=order):
                self.check_invalid_order(request, response(request, *order))

    def test_free_text_and_gate_override_rejected(self):
        request = build_review_request(report(item("SEC001")))
        for key, value in (("explanation", "text"), ("verdict", "PASS"), ("patch", "code")):
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate_review_order(request, {**response(request, "SEC001"), key: value})

    def test_stale_content_digest_rejected(self):
        first = build_review_request(report(item("SEC001")))
        next_request = build_review_request(report(item("SEC001"), item("SEC001")))
        with self.assertRaises(ValueError):
            validate_review_order(next_request, response(first, "SEC001"))

    def test_strict_response_shape_and_version(self):
        request = build_review_request(report(item("SEC001")))
        valid = response(request, "SEC001")
        invalid_responses: tuple[object, ...] = (
            None, [], {}, {**valid, "schema_version": True},
            {**valid, "schema_version": 2}, {**valid, "rule_order": "SEC001"},
            {**valid, "request_digest": 1},
        )
        for invalid in invalid_responses:
            with self.subTest(invalid=invalid):
                self.check_invalid_order(request, invalid)

    def check_invalid_order(self, request, invalid):
        # A leaked container/type exception is a failed validation contract.
        with self.assertRaises((ValueError, TypeError, KeyError)) as caught:
            validate_review_order(request, invalid)
        self.assertIsInstance(caught.exception, ValueError)

    def test_original_report_never_modified(self):
        data = report(item("SEC001"), item("SEC002"))
        before = data.to_dict()
        request = build_review_request(data)
        validate_review_order(request, response(request, "SEC002", "SEC001"))
        self.assertEqual(data.to_dict(), before)
        self.assertEqual(data.exit_code, 1)

    def test_completed_engine_required_even_when_report_has_no_errors(self):
        data = report(item("SEC001"))
        complete = replace(data, engine_status=(("mypy", "completed"),))
        self.assertEqual(build_review_request(complete), build_review_request(data))
        with self.assertRaises(ValueError):
            build_review_request(replace(data, engine_status=(("mypy", "incomplete"),)))

    def test_exact_request_count_boundaries(self):
        single = build_review_request(report(item("SEC001")))
        row = single.evidence[0]
        for count, excluded in ((1, 0), (1, MAX_REVIEW_FINDINGS - 1), (MAX_REVIEW_FINDINGS, 0)):
            candidate = replace(single, evidence=(replace(row, count=count),), excluded=excluded)
            self.assertEqual(validate_review_request(candidate), candidate)
        with self.assertRaisesRegex(ValueError, "Review evidence exceeds bounds"):
            validate_review_request(replace(single, excluded=MAX_REVIEW_FINDINGS))

    def test_duplicate_request_rows_are_rejected(self):
        request = build_review_request(report(item("SEC001")))
        with self.assertRaises(ValueError):
            validate_review_request(replace(request, evidence=request.evidence * 2))

    def test_complete_catalog_request(self):
        from codeaudit.domain.rule_catalog import RULES
        findings = [item(rule.code, rule.severity) for rule in RULES.values()]
        findings.extend((item("ARC002"), item("ARC003", Severity.MEDIUM),
                         item("MOD001"), item("INT004", Severity.LOW)))
        request = build_review_request(report(*findings))
        self.assertEqual(len(request.evidence), len(findings))
        self.assertEqual(validate_review_request(request), request)

    def test_request_requires_tuple_and_integer_excluded(self):
        request = build_review_request(report(item("SEC001")))
        for change in ({"evidence": list(request.evidence)}, {"excluded": False}, {"excluded": -1}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                validate_review_request(replace(request, **change))

    def test_rule_and_count_types_are_strict(self):
        class RuleName(str):
            pass

        request = build_review_request(report(item("SEC001")))
        for change in ({"rule": RuleName("SEC001")}, {"count": True}, {"count": 0},
                       {"severity": Severity.LOW}, {"rule": "UNKNOWN"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                row = replace(request.evidence[0], **change)
                validate_review_request(replace(request, evidence=(row,)))

    def test_order_requires_a_list_even_for_a_complete_tuple(self):
        request = build_review_request(report(item("SEC001")))
        data = response(request, "SEC001")
        self.check_invalid_order(request, {**data, "rule_order": ("SEC001",)})

    def test_request_rejects_descending_rule_ids(self):
        request = build_review_request(report(item("SEC001"), item("SEC002")))
        with self.assertRaisesRegex(ValueError, "Invalid review evidence"):
            validate_review_request(replace(request, evidence=request.evidence[::-1]))

    def test_excluded_and_multiple_rows_share_one_limit(self):
        request = build_review_request(report(item("SEC001"), item("SEC002")))
        exact = replace(request, excluded=MAX_REVIEW_FINDINGS - 2)
        self.assertIs(validate_review_request(exact), exact)
        with self.assertRaisesRegex(ValueError, "Review evidence exceeds bounds"):
            validate_review_request(replace(exact, excluded=exact.excluded + 1))

    def test_response_digest_checked_before_order(self):
        request = build_review_request(report(item("SEC001")))
        data = response(request, "UNKNOWN")
        data["request_digest"] = "stale"
        with self.assertRaisesRegex(ValueError, "Review response does not match request"):
            validate_review_order(request, data)

    def test_unhashable_rule_rejected_with_value_error(self):
        request = build_review_request(report(item("SEC001")))
        self.check_invalid_order(request, response(request, ["SEC001"]))
