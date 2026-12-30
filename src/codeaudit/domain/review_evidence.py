"""Metadata-only review contract. No model access, source text or gate authority."""
from dataclasses import dataclass
import hashlib

from .models import Report, Severity
from .rule_catalog import RULES

MAX_REVIEW_FINDINGS = 10_000
_REVIEW_SEVERITIES = {
    **{rule.code: rule.severity for rule in RULES.values()},
    "ARC002": Severity.HIGH,
    "ARC003": Severity.MEDIUM,
    "MOD001": Severity.HIGH,
    "INT004": Severity.LOW,
}


@dataclass(frozen=True)
class ReviewEvidence:
    rule: str
    severity: Severity
    count: int


@dataclass(frozen=True)
class ReviewRequest:
    """Trusted, locally constructed aggregate metadata for advisory ordering."""
    evidence: tuple[ReviewEvidence, ...]
    excluded: int

    @property
    def digest(self) -> str:
        records = [f"{row.rule}:{row.severity.name}:{row.count}" for row in self.evidence]
        content = "\n".join([f"excluded:{self.excluded}", *records]).encode("ascii")
        return hashlib.sha256(b"codeaudit:review-request:v1\x00" + content).hexdigest()

    def to_dict(self) -> dict:
        """Only fixed catalog IDs, severity, counts and correlation digest."""
        return {
            "schema_version": 1,
            "request_digest": self.digest,
            "excluded": self.excluded,
            "evidence": [
                {"rule": row.rule, "severity": row.severity.name.lower(), "count": row.count}
                for row in self.evidence
            ],
        }


def build_review_request(report: Report) -> ReviewRequest:
    """Reject incomplete or oversized reports; omit all noncatalog evidence."""
    if (report.errors or len(report.findings) > MAX_REVIEW_FINDINGS
            or any(status != "completed" for _, status in report.engine_status)):
        raise ValueError("Review evidence unavailable.")
    counts: dict[str, int] = {}
    excluded = 0
    for item in report.findings:
        level = _REVIEW_SEVERITIES.get(item.rule)
        if level is None:
            excluded += 1
            continue
        if item.severity is not level:
            raise ValueError("Inconsistent review evidence severity.")
        counts[item.rule] = counts.get(item.rule, 0) + 1
    if not counts:
        raise ValueError("No eligible review evidence.")
    rows = tuple(ReviewEvidence(rule, _REVIEW_SEVERITIES[rule], count)
                 for rule, count in sorted(counts.items()))
    return ReviewRequest(rows, excluded)


def validate_review_request(request: object) -> ReviewRequest:
    """Recheck canonical minimized evidence at the outbound boundary.

    A digest alone is not approval or proof of report provenance.
    """
    if type(request) is not ReviewRequest or type(request.evidence) is not tuple:
        raise ValueError("Invalid review request.")
    if (not 1 <= len(request.evidence) <= len(_REVIEW_SEVERITIES)
            or type(request.excluded) is not int
            or not 0 <= request.excluded <= MAX_REVIEW_FINDINGS):
        raise ValueError("Invalid review request bounds.")
    total = request.excluded
    previous = ""
    for row in request.evidence:
        _validate_evidence_row(row, previous)
        previous = row.rule
        total += row.count
    if total > MAX_REVIEW_FINDINGS:
        raise ValueError("Review evidence exceeds bounds.")
    return request


def _validate_evidence_row(row: ReviewEvidence, previous: str) -> None:
    if (type(row) is not ReviewEvidence or type(row.rule) is not str
            or len(row.rule) > 8 or row.rule not in _REVIEW_SEVERITIES or row.rule <= previous
            or row.severity is not _REVIEW_SEVERITIES[row.rule]
            or type(row.count) is not int or not 1 <= row.count <= MAX_REVIEW_FINDINGS):
        raise ValueError("Invalid review evidence.")


def _response_order(request: ReviewRequest, response: object) -> object:
    if type(response) is not dict or set(response) != {
        "schema_version", "request_digest", "rule_order",
    }:
        raise ValueError("Invalid review response.")
    if (type(response["schema_version"]) is not int or response["schema_version"] != 1
            or type(response["request_digest"]) is not str
            or response["request_digest"] != request.digest):
        raise ValueError("Review response does not match request.")
    return response["rule_order"]


def _ordered_rows(request: ReviewRequest, order: object) -> tuple[ReviewEvidence, ...]:
    known = {row.rule: row for row in request.evidence}
    if type(order) is not list or len(order) != len(known):
        raise ValueError("Invalid review order.")
    if any(type(code) is not str or code not in known for code in order):
        raise ValueError("Unknown review rule.")
    if len(set(order)) != len(known):
        raise ValueError("Duplicate review rule.")
    return tuple(known[code] for code in order)


def validate_review_order(request: ReviewRequest, response: object) -> tuple[ReviewEvidence, ...]:
    """Accept only a complete permutation of observed rule IDs, severity first.

    A trusted caller supplies the original locally built request and a decoded
    untrusted response. The digest correlates content; it is not authentication.
    No free text, new findings, patches or gate decisions are accepted.
    """
    order = _response_order(request, response)
    rows = _ordered_rows(request, order)
    if any(first.severity < second.severity for first, second in zip(rows, rows[1:])):
        raise ValueError("Review order violates severity priority.")
    return rows
