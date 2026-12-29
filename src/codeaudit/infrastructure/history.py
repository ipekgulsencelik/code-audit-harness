"""Append audit observations in a trusted local history directory."""
from contextlib import closing
from dataclasses import asdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3

from ..application.audit import AuditRequest
from ..domain.history import History, Location, Run, compare, locations
from ..domain.models import Report


def _series(request: AuditRequest, report: Report) -> str:
    options = asdict(request)
    options["root"] = str(request.root.resolve())
    options["scope"] = report.scope
    if request.graph_policy_sha256 is None:
        options.pop("graph_policy_sha256")
    if request.graph_policy is not None:
        options["graph_policy"] = str(request.graph_policy.resolve())
        options["loaded_graph_policy_sha256"] = report.graph_policy_sha256
        options["graph_policy_pin_verified"] = report.graph_policy_pin_verified
    raw = json.dumps(options, sort_keys=True).encode()
    return hashlib.sha256(raw).hexdigest()


def _decode(raw: str) -> tuple[Location, ...]:
    items = json.loads(raw)
    if not isinstance(items, list):
        raise ValueError("Invalid history")
    result: list[Location] = []
    for item in items:
        if (not isinstance(item, list) or len(item) != 4 or type(item[3]) is not int
                or not all(isinstance(v, str) for v in item[:3])):
            raise ValueError("Invalid history location")
        result.append((item[0], item[1], item[2], item[3]))
    return tuple(result)


def record(directory: Path, request: AuditRequest, report: Report) -> History:
    """Serialize writers and read the matching timeline in the same transaction."""
    directory = directory.resolve()
    if directory.is_relative_to(request.root.resolve()):
        raise ValueError("Keep history outside the audit target")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    database = directory / "codeaudit-history.sqlite3"
    if database.is_symlink():
        raise ValueError("Unexpected history database link")
    series = _series(request, report)
    verdict = ("PASS", "FAIL", "INCOMPLETE")[report.exit_code]
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("""CREATE TABLE IF NOT EXISTS runs_v1 (
            id INTEGER PRIMARY KEY, series TEXT, utc TEXT, verdict TEXT, files INTEGER,
            total INTEGER, complete INTEGER, locations TEXT)""")
        db.execute("CREATE INDEX IF NOT EXISTS series_v1 ON runs_v1(series, id)")
        db.execute("INSERT INTO runs_v1 VALUES(NULL, ?, ?, ?, ?, ?, ?, ?)", (
            series, datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"), verdict,
            report.files_scanned, len(report.findings), int(not report.errors),
            json.dumps(locations(report)),
        ))
        rows = db.execute("""SELECT id, utc, verdict, files, total, complete FROM runs_v1
            WHERE series = ? ORDER BY id DESC LIMIT 20""", (series,))
        recent = tuple(Run(*row) for row in rows)
        previous: tuple[Location, ...] = ()
        if len(recent) > 1:
            raw = db.execute("SELECT locations FROM runs_v1 WHERE id = ?",
                             (recent[1].number,)).fetchone()[0]
            previous = _decode(raw)
            if len(previous) != recent[1].total:
                raise ValueError("Inconsistent history count")
        return compare(recent, previous, report)
