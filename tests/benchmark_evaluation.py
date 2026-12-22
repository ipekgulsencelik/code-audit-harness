"""Offline evaluation of the built-in AST strategies on paired fixtures."""
import argparse
import hashlib
import json
import math
from pathlib import Path
import platform
from statistics import median
import sys
from time import perf_counter_ns
import tracemalloc

from codeaudit.domain.ast_rules import analyze_ast, default_strategies

from typing import TYPE_CHECKING

if TYPE_CHECKING or __package__:
    from .test_ast_benchmark import BASELINE, CODEX, paired_cases, score
else:
    from test_ast_benchmark import BASELINE, CODEX, paired_cases, score

DESIGN = paired_cases((
    ("INT001", "def f():\n    return 1\n    work()", "def f():\n    work()\n    return 1"),
    ("INT002", "def f():\n    x = 1\n    x = 2\n    return x",
     "def f():\n    x = 1\n    save(x)\n    x = 2\n    return x"),
    ("INT003", "def f(items=[]): return items", "def f(items=None): return items"),
    ("DEBT001", "def f(a,b,c,d,e,f,g,h): pass", "def f(a,b,c,d,e,f,g): pass"),
    ("DES003", "def f():\n" + "".join("    "*i + "if ready:\n" for i in range(1, 6)) + "    "*6 + "work()",
     "def f():\n" + "".join("    "*i + "if ready:\n" for i in range(1, 5)) + "    "*5 + "work()"),
    ("SOL003", "class A:\n    def f(self): pass\nclass B(A):\n    def f(self, *, key): pass",
     "class A:\n    def f(self): pass\nclass B(A):\n    def f(self, *, key=None): pass"),
    ("SOL006", "class A:\n    def f(self, x=1): pass\nclass B(A):\n    def f(self, x): pass",
     "class A:\n    def f(self, x=1): pass\nclass B(A):\n    def f(self, x=2): pass"),
    ("SOL007", "class A:\n    def f(self, x: object): pass\nclass B(A):\n    def f(self, x: int): pass",
     "class A:\n    def f(self, x: int): pass\nclass B(A):\n    def f(self, x: object): pass"),
    ("SOL008", "class A:\n    def f(self) -> int: pass\nclass B(A):\n    def f(self) -> str: pass",
     "class A:\n    def f(self) -> int: pass\nclass B(A):\n    def f(self) -> int: pass"),
    ("SOL005", "class A:\n    def f(self, x): pass\nclass B(A):\n    def f(self, y): pass",
     "class A:\n    def f(self, x): pass\nclass B(A):\n    def f(self, x): pass"),
))

CASES = BASELINE + CODEX + DESIGN
EXPECTED = [sorted(labels) for _, _, labels in CASES]
RULES = sorted(set().union(*EXPECTED))
FIXTURES = [(path, source, sorted(labels)) for path, source, labels in CASES]
DIGEST = hashlib.sha256(json.dumps(FIXTURES, separators=(",", ":")).encode()).hexdigest()
STRATEGIES = default_strategies(True)


def scan():
    return [sorted({f.rule for f in analyze_ast(source, path, STRATEGIES)})
            for path, source, _ in CASES]


def metrics(expected, detected, size):
    result = score(expected, detected, size)
    tp, fp, fn = (result[key] for key in ("tp", "fp", "fn"))
    if not (isinstance(tp, int) and isinstance(fp, int) and isinstance(fn, int)):
        raise ValueError("Invalid classification counts")
    denominator = 2 * tp + fp + fn
    result["f1"] = 2 * tp / denominator if denominator else None
    result["false_negative_rate"] = fn / (fn + tp) if fn + tp else None
    return result


def evaluate(rows):
    if type(rows) is not list or len(rows) != len(CASES):
        raise ValueError("Expected a prediction row for every case")
    for row in rows:
        if (type(row) is not list or any(type(rule) is not str or not rule for rule in row)
                or row != sorted(set(row))):
            raise ValueError("Expected sorted unique rule identifiers")
    predicted = {(i, rule) for i, row in enumerate(rows) for rule in row}
    labels = {(i, rule) for i, row in enumerate(EXPECTED) for rule in row}
    rules = sorted(set(RULES).union(*rows))
    per_rule = {rule: metrics({i for i, r in labels if r == rule},
                              {i for i, r in predicted if r == rule}, len(rows))
                for rule in rules}
    return {
        "micro": metrics(labels, predicted, len(rows) * len(rules)),
        "by_rule": per_rule,
        "mismatches": [{"case": i, "expected": expected, "actual": actual}
                       for i, (expected, actual) in enumerate(zip(EXPECTED, rows), 1)
                       if expected != actual],
    }


def measure(repeats):
    if type(repeats) is not int or not 1 <= repeats <= 100:
        raise ValueError("Choose 1 to 100 timed passes")
    if tracemalloc.is_tracing():
        raise ValueError("Run without an existing allocation tracer")
    reference = scan()
    times = []
    for _ in range(repeats):
        start = perf_counter_ns()
        rows = scan()
        times.append(perf_counter_ns() - start)
        if rows != reference:
            raise ValueError("Predictions changed across timed passes")
    tracemalloc.start()
    try:
        rows = scan()
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    if rows != reference:
        raise ValueError("Predictions changed in memory pass")
    return {
        "schema": "ast-design-v1", "corpus_sha256": DIGEST, "cases": len(CASES),
        "python": platform.python_version(), "platform": platform.platform(),
        "machine": platform.machine(), "repeats": repeats,
        "median_ms": median(times) / 1_000_000, "peak_python_bytes": peak,
        "predictions": reference, **evaluate(reference),
    }


def compare(current, previous):
    if not isinstance(previous, dict) or any(previous.get(k) != current[k]
                                             for k in ("schema", "corpus_sha256")):
        raise ValueError("Incompatible schema or corpus")
    old = evaluate(previous.get("predictions"))
    if old["by_rule"].keys() != current["by_rule"].keys():
        raise ValueError("Rule universe changed")
    delta = {}
    for key, value in current["micro"].items():
        before = old["micro"][key]
        delta[key] = value - before if value is not None and before is not None else None
    performance = None
    if all(previous.get(k) == current[k] for k in ("python", "platform", "machine", "repeats")):
        performance = {}
        for key in ("median_ms", "peak_python_bytes"):
            before = previous.get(key)
            if isinstance(before, bool) or not isinstance(before, (int, float)) or not 0 <= before < math.inf:
                raise ValueError("Invalid baseline measurement")
            performance[key] = current[key] - before
    return {"micro": delta, "performance": performance,
            "changed_cases": [i for i, (a, b) in enumerate(
                zip(previous["predictions"], current["predictions"]), 1) if a != b]}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument("--baseline", type=Path)
    args = parser.parse_args(argv)
    try:
        result = measure(args.repeats)
        if args.baseline:
            previous = json.loads(args.baseline.read_text(encoding="utf-8"))
            result["delta"] = compare(result, previous)
    except (OSError, ValueError, OverflowError, RecursionError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2, sort_keys=True, allow_nan=False))
    return int(bool(result["mismatches"]))


if __name__ == "__main__":
    sys.exit(main())
