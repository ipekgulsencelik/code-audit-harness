"""Render aggregate counts from an explicitly supplied CodeAudit pilot run."""
from dataclasses import dataclass
import json

LEGACY = {"evidence": "Review evidence", "budget": "Review budget", "verdict": "Report verdict"}
LABELS = {**LEGACY, "solid": "SOLID · client construction", "ast": "AST · mutable defaults",
          "quality": "Maintainability · nesting and parameters"}


@dataclass(frozen=True)
class Counts:
    killed: int
    survived: int

    @property
    def total(self) -> int:
        return self.killed + self.survived

    @property
    def score(self) -> str:
        return f"{self.killed / self.total:.2%}"


@dataclass(frozen=True)
class MutationSummary:
    rows: tuple[Counts | None, ...]

    @property
    def overall(self) -> Counts | None:
        complete = [row for row in self.rows if row is not None]
        if len(complete) != len(self.rows):
            return None
        return Counts(sum(row.killed for row in complete), sum(row.survived for row in complete))

    def table(self):
        labels = LEGACY if len(self.rows) == len(LEGACY) else LABELS
        yield from zip(labels.values(), self.rows, strict=True)
        yield "Combined", self.overall


def _validated_profiles(doc: object) -> tuple[dict[str, str], dict[str, object]]:
    """Require exactly the profiles for the summary's declared schema version."""
    if (not isinstance(doc, dict) or type(doc.get("version")) is not int or doc["version"] not in (1, 2)
            or not isinstance(doc.get("profiles"), dict)):
        raise ValueError("Invalid mutation summary")
    labels = LEGACY if doc["version"] == 1 else LABELS
    if doc["profiles"].keys() != labels.keys():
        raise ValueError("Invalid mutation profiles")
    return labels, doc["profiles"]


def _parse_counts(entry: object) -> Counts | None:
    """Validate one bounded count pair, or preserve a missing profile observation."""
    if entry is None:
        return None
    if (not isinstance(entry, dict) or set(entry) != {"killed", "survived"}
            or any(type(n) is not int or n < 0 for n in entry.values())
            or not 1 <= sum(entry.values()) <= 64):
        raise ValueError("Invalid mutation counts")
    return Counts(entry["killed"], entry["survived"])


def parse_summary(data: bytes) -> MutationSummary:
    if len(data) > 4096:
        raise ValueError("Oversized mutation summary")
    doc = json.loads(data.decode("utf-8"))
    labels, profiles = _validated_profiles(doc)
    return MutationSummary(tuple(_parse_counts(profiles[name]) for name in labels))


def render_mutations(summary: MutationSummary) -> str:
    parts = ['<section><h2>CodeAudit mutation testing</h2>',
             f'<p>{len(summary.rows)} fixed CodeAudit suites · separate from the audit verdict</p>']
    total = summary.overall
    if total is not None:
        parts.append(f'<meter aria-label="Mutations detected" max="{total.total}" '
                     f'value="{total.killed}">{total.score}</meter>')
    parts.append('<div class="solid-scroll"><table class="solid-table"><thead><tr>'
                 '<th>Profile</th><th>Detected</th><th>Survived</th><th>Score</th></tr></thead><tbody>')
    for label, row in summary.table():
        cells = ('<td colspan="3">Incomplete · N/A</td>' if row is None else
                 f'<td>{row.killed}/{row.total}</td><td>{row.survived}</td><td>{row.score}</td>')
        parts.append(f'<tr><th scope="row">{label}</th>{cells}</tr>')
    return "".join(parts) + "</tbody></table></div></section>"
