"""Comparable audit observations. A disappearing location is not proof of a fix."""
from dataclasses import dataclass

from .models import Report

Location = tuple[str, str, str, int]


@dataclass(frozen=True)
class Run:
    number: int
    utc: str
    verdict: str
    files: int
    total: int
    complete: bool


@dataclass(frozen=True)
class History:
    recent: tuple[Run, ...]
    reason: str
    added: tuple[Location, ...] = ()
    absent: tuple[Location, ...] = ()
    retained: int = 0


def locations(report: Report) -> tuple[Location, ...]:
    return tuple((f.rule, f.severity.name, f.path, f.line) for f in report.findings)


def compare(recent: tuple[Run, ...], previous: tuple[Location, ...], report: Report) -> History:
    """Compare consecutive complete directory runs, preserving duplicate counts."""
    if report.errors:
        return History(recent, "Current evidence is incomplete. Comparison unavailable.")
    if report.scope != "directory":
        return History(recent, "Changed-file scopes vary. Comparison unavailable.")
    if len(recent) < 2:
        return History(recent, "First run for this project and configuration.")
    if not recent[1].complete:
        return History(recent, "Previous evidence was incomplete. Comparison unavailable.")
    remaining: dict[Location, int] = {}
    for key in previous:
        remaining[key] = remaining.get(key, 0) + 1
    added: list[Location] = []
    for key in locations(report):
        if remaining.get(key, 0):
            remaining[key] -= 1
        else:
            added.append(key)
    absent = tuple(key for key in sorted(remaining) for _ in range(remaining[key]))
    return History(recent, "", tuple(sorted(added)), absent, len(previous) - len(absent))
