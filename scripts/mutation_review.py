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
    family: str = "comparison"

    def apply(self, source: bytes) -> bytes:
        lines = source.splitlines(keepends=True)
        start = sum(map(len, lines[:self.line - 1])) + self.column
        end = start + len(self.original.encode())
        if source[start:end] != self.original.encode():
            raise ValueError("Mutation site changed")
        return source[:start] + self.replacement.encode() + source[end:]


def _comparisons(tree: ast.AST, lines: list[bytes]) -> list[Mutation]:
    sites: list[Mutation] = []
    for node in ast.walk(tree):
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
    return sites


_ARITHMETIC: dict[type[ast.operator], tuple[str, str]] = {
    ast.Add: ("+", "-"), ast.Sub: ("-", "+"), ast.Mult: ("*", "/"), ast.Div: ("/", "*"),
}


def _skip_arithmetic_operand(operand: ast.expr) -> bool:
    """Skip obvious concatenation and repetition without inferring runtime types."""
    if isinstance(operand, (ast.List, ast.Tuple, ast.JoinedStr)):
        return True
    return isinstance(operand, ast.Constant) and type(operand.value) not in (int, float, complex)


def _arithmetic(node: ast.BinOp | ast.AugAssign, lines: list[bytes]) -> Mutation | None:
    left, right = (node.left, node.right) if isinstance(node, ast.BinOp) else (node.target, node.value)
    pair = _ARITHMETIC.get(type(node.op))
    if pair is None or left.end_lineno != right.lineno or left.end_col_offset is None:
        return None
    if _skip_arithmetic_operand(left) or _skip_arithmetic_operand(right):
        return None
    suffix = "=" if isinstance(node, ast.AugAssign) else ""
    old, new = pair[0] + suffix, pair[1] + suffix
    gap = lines[right.lineno - 1][left.end_col_offset:right.col_offset]
    if gap.strip() != old.encode():
        return None
    return Mutation(right.lineno, left.end_col_offset + gap.index(old.encode()), old, new, "arithmetic")


def _logical(node: ast.BoolOp, lines: list[bytes]) -> list[Mutation]:
    old, new = ("and", "or") if isinstance(node.op, ast.And) else ("or", "and")
    sites = []
    for left, right in zip(node.values, node.values[1:]):
        if left.end_lineno is None or left.end_col_offset is None:
            continue
        gap = lines[left.end_lineno - 1:right.lineno]
        gap[-1] = gap[-1][:right.col_offset]
        gap[0] = gap[0][left.end_col_offset:]
        if b"".join(gap).strip(b"() \t\r\n") != old.encode():
            continue
        for index, part in enumerate(gap):
            if old.encode() in part:
                column = part.index(old.encode()) + (left.end_col_offset if index == 0 else 0)
                sites.append(Mutation(left.end_lineno + index, column, old, new, "logical"))
                break
    return sites


def _condition(test: ast.expr, source: bytes) -> Mutation:
    segment = ast.get_source_segment(source.decode("utf-8"), test)
    if not segment:
        raise ValueError("Missing guard location")
    return Mutation(test.lineno, test.col_offset, segment, "not (" + segment + ")", "conditional")


def _extended_sites(tree: ast.AST, lines: list[bytes], source: bytes) -> list[Mutation]:
    sites: list[Mutation] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.BinOp, ast.AugAssign)):
            edit = _arithmetic(node, lines)
            if edit is not None:
                sites.append(edit)
        elif isinstance(node, ast.BoolOp):
            sites.extend(_logical(node, lines))
        elif isinstance(node, (ast.If, ast.IfExp)):
            sites.append(_condition(node.test, source))
    return sites


def plan(source: bytes, *, extended: bool = False, function: str | None = None) -> list[Mutation]:
    """Generate independent variants with byte offsets in the original UTF-8 source."""
    module = ast.parse(source)
    tree: ast.AST = module
    if function is not None:
        matches = [n for n in module.body if isinstance(n, ast.FunctionDef) and n.name == function]
        if len(matches) != 1:
            raise ValueError("Expected a unique top-level mutation target")
        tree = matches[0]
    lines = source.splitlines(keepends=True)
    sites = _comparisons(tree, lines)
    if extended:
        sites.extend(_extended_sites(tree, lines, source))
    if not 1 <= len(sites) <= LIMIT:
        raise ValueError("Expected 1 to 64 mutation sites")
    return sorted(sites, key=lambda site: (site.line, site.column, site.family))


@dataclass(frozen=True)
class Profile:
    target: str
    files: tuple[str, ...]
    suite: str
    function: str | None = None


_CORE = ("src/codeaudit/__init__.py", "src/codeaudit/domain/__init__.py",
         "src/codeaudit/domain/models.py", "src/codeaudit/domain/review_budget.py",
         "tests/__init__.py", "tests/test_core_mutation_contracts.py")
_ENGINES = ("src/codeaudit/__init__.py", "tests/__init__.py", "tests/test_engine_mutations.py",
            *(f"src/codeaudit/domain/{module}.py" for module in (
                "__init__", "alias_scopes", "control_flow", "data_flow", "design_rules",
                "dip_rules", "ocp_rules", "override_rules", "override_types", "semantic_rules")))
PROFILES = {
    "solid": Profile("src/codeaudit/domain/dip_rules.py", _ENGINES,
                     "tests.test_engine_mutations.DependencyTest"),
    "ast": Profile("src/codeaudit/domain/semantic_rules.py", _ENGINES,
                   "tests.test_engine_mutations.MutableDefaultTest"),
    "quality": Profile("src/codeaudit/domain/design_rules.py", _ENGINES,
                       "tests.test_engine_mutations.MaintainabilityTest", "maintainability_violations"),
    "evidence": Profile(TARGET, FILES, "tests.test_review_evidence"),
    "budget": Profile("src/codeaudit/domain/review_budget.py", _CORE,
                      "tests.test_core_mutation_contracts.BudgetTest"),
    "verdict": Profile("src/codeaudit/domain/models.py", _CORE,
                       "tests.test_core_mutation_contracts.VerdictTest"),
}


def _worker(profile: Profile) -> None:
    # Only the private copy is run in worker mode. No test discovery or target input.
    sys.path[:0] = [str(ROOT / "src"), str(ROOT)]
    suite = unittest.defaultTestLoader.loadTestsFromName(profile.suite)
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
                    and Path(tb.tb_frame.f_code.co_filename) == ROOT / profile.target):
                target_errors.append(test.id())
            else:
                super().addError(test, err)

    result = Result()
    suite.run(result)
    if result.skipped or result.expectedFailures or result.unexpectedSuccesses or not ids:
        raise SystemExit(2)
    print(json.dumps({"ids": ids, "target_errors": target_errors, "failures": [test.id() for test, _ in result.failures],
                      "errors": [test.id() for test, _ in result.errors]}))


def run_suite(files: dict[str, bytes], name: str = "evidence") -> dict:
    with TemporaryDirectory() as directory:
        root = Path(directory)
        for path in PROFILES[name].files:
            target = root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(files[path])
        worker = root / "scripts" / "mutation_review.py"
        worker.parent.mkdir()
        worker.write_bytes(Path(__file__).read_bytes())
        result = subprocess.run([sys.executable, "-I", "-B", "-S", str(worker), "--worker", name],
                                cwd=root, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=10, check=True)
        return json.loads(result.stdout)


def _summary(rows: list[dict[str, object]]) -> dict:
    counts = {key: sum(row["outcome"] == key for row in rows)
              for key in ("killed", "survived", "error")}
    return {"total": len(rows), **counts,
            "score": None if counts["error"] else counts["killed"] / len(rows)}


def _require_baseline(baseline: dict) -> None:
    if not baseline["ids"] or baseline["errors"] or baseline["failures"] or baseline["target_errors"]:
        raise ValueError("A passing baseline is required")


def _mutation_row(site: Mutation, result: dict) -> dict[str, object]:
    detected = result["failures"] or result["target_errors"]
    outcome = "error" if result["errors"] else "killed" if detected else "survived"
    guard = site.family == "conditional"
    return {"family": site.family, "line": site.line, "byte_column": site.column + 1,
            "before": "condition" if guard else site.original,
            "after": "not (condition)" if guard else site.replacement,
            "outcome": outcome, "target_errors": result["target_errors"],
            "failures": result["failures"], "errors": result["errors"]}


def _family_summaries(rows: list[dict[str, object]], sites: list[Mutation]) -> dict:
    return {family: _summary([row for row in rows if row["family"] == family])
            for family in sorted({site.family for site in sites})}


def evaluate(files: dict[str, bytes], *, extended: bool = False, name: str = "evidence") -> dict:
    profile = PROFILES[name]
    source = files[profile.target]
    sites = plan(source, extended=extended, function=profile.function)
    baseline = run_suite(files, name)
    _require_baseline(baseline)
    rows: list[dict[str, object]] = []
    for site in sites:
        variant = site.apply(source)
        result = run_suite({**files, profile.target: variant}, name)
        if result["ids"] != baseline["ids"]:
            raise ValueError("Test selection changed")
        rows.append(_mutation_row(site, result))
    report = {"schema_version": 2 if extended else 1, "target": profile.target, "tests": len(baseline["ids"]),
              "input_sha256": {path: sha256(files[path]).hexdigest() for path in profile.files},
              **_summary(rows), "mutations": rows}
    if extended:
        report["by_family"] = _family_summaries(rows, sites)
    else:
        for row in rows:
            del row["family"]
    return report


def main(*, extended: bool = False, name: str = "evidence") -> int:
    try:
        profile = PROFILES[name]
        report = evaluate({path: (ROOT / path).read_bytes() for path in profile.files},
                          extended=extended, name=name)
    except (OSError, ValueError, SyntaxError, KeyError, TypeError, subprocess.SubprocessError):
        print(json.dumps({"status": "incomplete", "score": None}))
        return 2
    print(json.dumps(report, sort_keys=True, indent=2))
    return 2 if report["error"] else int(bool(report["survived"]))


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--worker" and sys.argv[2] in PROFILES:
        _worker(PROFILES[sys.argv[2]])
    elif len(sys.argv) == 3 and sys.argv[1] == "--extended" and sys.argv[2] in PROFILES:
        raise SystemExit(main(extended=True, name=sys.argv[2]))
    elif sys.argv[1:] == ["--extended"]:
        raise SystemExit(main(extended=True))
    elif sys.argv[1:]:
        raise SystemExit("Usage: mutation_review.py [--extended [evidence|budget|verdict|solid|ast|quality]]")
    else:
        raise SystemExit(main())
