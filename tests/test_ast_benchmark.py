"""Synthetic AST regression corpus, not an estimate of real-world accuracy.

Run with PYTHONPATH=src python tests/test_ast_benchmark.py for JSON metrics.
Each case labels the complete set of expected rule IDs at file granularity.
"""
import json
import unittest

from codeaudit.domain.ast_rules import analyze_ast, default_strategies

# Each pair changes one behavior while retaining similar surrounding code.
PAIRS = (
    ("SEC001", "eval(text)", "ast.literal_eval(text)"),
    ("SEC001", "exec(source)", "print(source)"),
    ("SEC002", "os.system(command)", "os.getenv(name)"),
    ("SEC002", "subprocess.run(args, shell=True)", "subprocess.run(args, shell=False)"),
    ("SEC003", "pickle.loads(data)", "json.loads(data)"),
    ("SEC003", "import pickle as p\np.load(stream)", "import json as p\np.load(stream)"),
    ("SEC004", "session.get(url, verify=False)", "session.get(url, verify=True)"),
    ("SEC004", "ctx.check_hostname = False", "ctx.check_hostname = True"),
    ("SEC005", "password = 'synthetic-only-123'", "password = os.getenv('PASSWORD')"),
    ("SEC005", "api_key = 'synthetic-only-456'", "api_key = 'placeholder'"),
    ("SEC006", "db.execute(f'SELECT {n}')", "db.execute('SELECT ?', (n,))"),
    ("SEC006", "q = f'SELECT {n}'\ndb.execute(q)", "q = 'SELECT ?'\ndb.execute(q, (n,))"),
    ("REL001", "try:\n    f()\nexcept Exception:\n    pass",
     "try:\n    f()\nexcept Exception:\n    raise"),
    ("REL002", "assert ready", "if not ready:\n    raise ValueError"),
    ("PY001", "def f(: pass", "def f(): pass"),
)


def evaluate() -> tuple[dict[str, int | float | None], list[str]]:
    cases: list[tuple[str, str, set[str]]] = []
    for rule, flagged, clean in PAIRS:
        cases.append(("app.py", flagged, {rule}))
        cases.append(("app.py", clean, set()))
    cases.extend([
        ("test_app.py", "assert ready", set()),
        ("app.py", "assert ready\neval(text)", {"REL002", "SEC001"}),
    ])
    strategies = default_strategies()
    tp = fp = fn = 0
    errors: list[str] = []
    for index, (path, source, labels) in enumerate(cases, 1):
        actual = {item.rule for item in analyze_ast(source, path, strategies)}
        tp += len(actual & labels)
        fp += len(actual - labels)
        fn += len(labels - actual)
        if actual != labels:
            errors.append(f"case {index} ({path}): expected {sorted(labels)}, got {sorted(actual)}")
    return {
        "cases": len(cases), "tp": tp, "fp": fp, "fn": fn,
        "micro_precision": tp / (tp + fp) if tp + fp else None,
        "micro_recall": tp / (tp + fn) if tp + fn else None,
    }, errors


class AstBenchmarkTest(unittest.TestCase):
    def test_expected_rule_sets(self) -> None:
        metrics, errors = evaluate()
        self.assertEqual(errors, [], str(metrics) + "\n" + "\n".join(errors))


if __name__ == "__main__":
    summary, mismatches = evaluate()
    print(json.dumps({"metrics": summary, "mismatches": mismatches}, sort_keys=True))
    raise SystemExit(int(bool(mismatches)))
