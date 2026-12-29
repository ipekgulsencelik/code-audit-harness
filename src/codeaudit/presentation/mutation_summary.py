"""Render aggregate counts from an explicitly supplied CodeAudit pilot run."""
from dataclasses import dataclass
import json

LABELS = {"evidence": "Review evidence", "budget": "Review budget", "verdict": "Report verdict"}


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
        if len(complete) != len(LABELS):
            return None
        return Counts(sum(row.killed for row in complete), sum(row.survived for row in complete))

    def table(self):
        yield from zip(LABELS.values(), self.rows, strict=True)
        yield "Combined", self.overall


def parse_summary(data: bytes) -> MutationSummary:
    if len(data) > 4096:
        raise ValueError("Oversized mutation summary")
    doc = json.loads(data.decode("utf-8"))
    if (not isinstance(doc, dict) or type(doc.get("version")) is not int or doc["version"] != 1
            or not isinstance(doc.get("profiles"), dict) or doc["profiles"].keys() != LABELS.keys()):
        raise ValueError("Invalid mutation profiles")
    rows: list[Counts | None] = []
    for name in LABELS:
        entry = doc["profiles"][name]
        if entry is None:
            rows.append(None)
            continue
        if (not isinstance(entry, dict) or set(entry) != {"killed", "survived"}
                or any(type(n) is not int or n < 0 for n in entry.values())
                or not 1 <= sum(entry.values()) <= 64):
            raise ValueError("Invalid mutation counts")
        rows.append(Counts(entry["killed"], entry["survived"]))
    return MutationSummary(tuple(rows))


def render_mutations(summary: MutationSummary) -> str:
    parts = ['<section><h2>CodeAudit mutation testing</h2>',
             '<p>Three fixed CodeAudit suites · separate from the audit verdict</p>']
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
