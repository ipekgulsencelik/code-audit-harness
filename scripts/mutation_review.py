"""Developer-only mutation check for a fixed, trusted CodeAudit unit suite."""
import ast
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[1]
TARGET = "src/codeaudit/domain/review_evidence.py"
FILES = ("src/codeaudit/__init__.py", "src/codeaudit/domain/__init__.py",
         "src/codeaudit/domain/models.py", "src/codeaudit/domain/rule_catalog.py",
         TARGET, "tests/__init__.py", "tests/test_review_evidence.py")
OPERATORS: dict[type[ast.cmpop], tuple[str, str]] = {ast.Lt: ("<", "<="), ast.LtE: ("<=", "<"),
             ast.Gt: (">", ">="), ast.GtE: (">=", ">"),
             ast.Eq: ("==", "!="), ast.NotEq: ("!=", "==")}
LIMIT = 64


@dataclass(frozen=True)
class Mutation:
    line: int
    column: int
    original: str
    replacement: str

    def apply(self, source: bytes) -> bytes:
        lines = source.splitlines(keepends=True)
        line = lines[self.line - 1]
        end = self.column + len(self.original)
        if line[self.column:end] != self.original.encode():
            raise ValueError("Mutation site changed")
        lines[self.line - 1] = line[:self.column] + self.replacement.encode() + line[end:]
        return b"".join(lines)


def plan(source: bytes) -> list[Mutation]:
    """Change one unambiguous, same-line operator per variant. AST offsets are bytes."""
    lines = source.splitlines(keepends=True)
    sites: list[Mutation] = []
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.Compare):
            continue
        for left, op, right in zip([node.left, *node.comparators], node.ops, node.comparators):
            pair = OPERATORS.get(type(op))
            if pair is None or left.end_lineno != right.lineno or left.end_col_offset is None:
                continue
            gap = lines[right.lineno - 1][left.end_col_offset:right.col_offset]
            old, new = pair
            if gap.strip() == old.encode():
                column = left.end_col_offset + gap.index(old.encode())
                sites.append(Mutation(right.lineno, column, old, new))
    if not 1 <= len(sites) <= LIMIT:
        raise ValueError("Expected 1 to 64 comparison sites")
    return sorted(sites, key=lambda site: (site.line, site.column))


def _worker() -> None:
    # Only the private copy is run in worker mode. No test discovery or target input.
    sys.path[:0] = [str(ROOT / "src"), str(ROOT)]
    suite = unittest.defaultTestLoader.loadTestsFromName("tests.test_review_evidence")
    ids: list[str] = []
    target_errors: list[str] = []

    class Result(unittest.TestResult):
        def startTest(self, test):
            ids.append(test.id())
            super().startTest(test)

        def addSubTest(self, test, subtest, err):
            if err is None:
                return
            if issubclass(err[0], test.failureException):
                self.addFailure(test, err)
            else:
                self.addError(test, err)

        def addError(self, test, err):
            # An unexpected rejection raised by the target breaks a previously
            # passing test. Loader, fixture and other errors remain inconclusive.
            kind, _, tb = err
            while tb.tb_next is not None:
                tb = tb.tb_next
            if (kind in (ValueError, KeyError) and test.id() in ids
                    and Path(tb.tb_frame.f_code.co_filename) == ROOT / TARGET):
                target_errors.append(test.id())
            else:
                super().addError(test, err)

    result = Result()
    suite.run(result)
    if result.skipped or result.expectedFailures or result.unexpectedSuccesses or not ids:
        raise SystemExit(2)
    print(json.dumps({"ids": ids, "target_errors": target_errors, "failures": [test.id() for test, _ in result.failures],
                      "errors": [test.id() for test, _ in result.errors]}))


def run_suite(files: dict[str, bytes]) -> dict:
    with TemporaryDirectory() as directory:
        root = Path(directory)
        for path in FILES:
            target = root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(files[path])
        worker = root / "scripts" / "mutation_review.py"
        worker.parent.mkdir()
        worker.write_bytes(Path(__file__).read_bytes())
        result = subprocess.run([sys.executable, "-I", "-B", "-S", str(worker), "--worker"],
                                cwd=root, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=10, check=True)
        return json.loads(result.stdout)


def evaluate(files: dict[str, bytes]) -> dict:
    source = files[TARGET]
    sites = plan(source)
    baseline = run_suite(files)
    if not baseline["ids"] or baseline["errors"] or baseline["failures"] or baseline["target_errors"]:
        raise ValueError("A passing baseline is required")
    rows: list[dict[str, object]] = []
    for site in sites:
        variant = site.apply(source)
        result = run_suite({**files, TARGET: variant})
        if result["ids"] != baseline["ids"]:
            raise ValueError("Test selection changed")
        detected = result["failures"] or result["target_errors"]
        outcome = "error" if result["errors"] else "killed" if detected else "survived"
        rows.append({"line": site.line, "byte_column": site.column + 1,
                     "before": site.original, "after": site.replacement,
                     "outcome": outcome, "target_errors": result["target_errors"],
                     "failures": result["failures"], "errors": result["errors"]})
    counts = {key: sum(row["outcome"] == key for row in rows)
              for key in ("killed", "survived", "error")}
    return {"schema_version": 1, "target": TARGET, "tests": len(baseline["ids"]),
            "input_sha256": {path: sha256(files[path]).hexdigest() for path in FILES},
            "total": len(rows), **counts,
            "score": None if counts["error"] else counts["killed"] / len(rows),
            "mutations": rows}


def main() -> int:
    try:
        report = evaluate({path: (ROOT / path).read_bytes() for path in FILES})
    except (OSError, ValueError, SyntaxError, KeyError, TypeError, subprocess.SubprocessError):
        print(json.dumps({"status": "incomplete", "score": None}))
        return 2
    print(json.dumps(report, sort_keys=True, indent=2))
    return 2 if report["error"] else int(bool(report["survived"]))


if __name__ == "__main__":
    if sys.argv[1:] == ["--worker"]:
        _worker()
    elif sys.argv[1:]:
        raise SystemExit("No arguments expected")
    else:
        raise SystemExit(main())
