"""Synthetic AST regression corpus, not an estimate of real-world accuracy.

Run with PYTHONPATH=src python tests/test_ast_benchmark.py for JSON metrics.
Each case labels the complete set of expected rule IDs at file granularity.
"""
from collections.abc import Hashable, Set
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


# Codex-authored paired fixtures for this PR. Labels follow the rule catalog.
# These are synthetic, separate from the Claude-assisted PR #26 snapshot.
CODEX_PAIRS = (
    ("SEC001", "def parse(s):\n    return eval(s)",
     "def parse(s):\n    return json.loads(s)"),
    ("SEC002", "from subprocess import run\nrun(argv, shell=True)",
     "from subprocess import run\nrun(argv, check=True)"),
    ("SEC003", "import pickle as codec\ndef read(fp):\n    return codec.load(fp)",
     "import json as codec\ndef read(fp):\n    return codec.load(fp)"),
    ("SEC004", "def fetch(client, url):\n    return client.get(url, verify=False)",
     "def fetch(client, url):\n    return client.get(url, timeout=5)"),
    ("SEC005", "def config():\n    access_token = 'synthetic-fixture-only'\n    return access_token",
     "def config():\n    access_token = os.environ['TOKEN']\n    return access_token"),
    ("SEC006", "def lookup(cur, uid):\n    cur.execute(f'SELECT name FROM users WHERE id={uid}')",
     "def lookup(cur, uid):\n    cur.execute('SELECT name FROM users WHERE id=?', (uid,))"),
    ("REL001", "def save(item):\n    try:\n        write(item)\n    except Exception:\n        pass",
     "def save(item):\n    try:\n        write(item)\n    except OSError:\n        raise"),
    ("REL002", "def validate(n):\n    assert n > 0",
     "def validate(n):\n    if n <= 0:\n        raise ValueError('positive only')"),
    ("PY001", "def total(items)\n    return sum(items)",
     "def total(items):\n    return sum(items)"),
)

Case = tuple[str, str, set[str]]


def paired_cases(pairs: tuple[tuple[str, str, str], ...]) -> list[Case]:
    cases: list[Case] = []
    for rule, flagged, clean in pairs:
        cases.append(("app.py", flagged, {rule}))
        cases.append(("app.py", clean, set()))
    return cases


BASELINE: list[Case] = paired_cases(PAIRS) + [
    ("test_app.py", "assert ready", set()),
    ("app.py", "assert ready\neval(text)", {"REL002", "SEC001"}),
]
CODEX = paired_cases(CODEX_PAIRS)


def score(expected: Set[Hashable], detected: Set[Hashable], size: int) -> dict[str, int | float | None]:
    tp = len(expected & detected)
    fp = len(detected - expected)
    negatives = size - len(expected)
    return {
        "tp": tp, "fp": fp, "fn": len(expected - detected), "tn": negatives - fp,
        "precision": tp / len(detected) if detected else None,
        "recall": tp / len(expected) if expected else None,
        "false_positive_rate": fp / negatives if negatives else None,
    }


def evaluate(cases: list[Case] | None = None) -> tuple[dict[str, object], list[str]]:
    if cases is None:
        cases = BASELINE
    if not cases:
        raise ValueError("Empty benchmark")
    strategies = default_strategies()
    errors: list[str] = []
    expected: set[tuple[int, str]] = set()
    detected: set[tuple[int, str]] = set()
    for index, (path, source, labels) in enumerate(cases, 1):
        actual = {item.rule for item in analyze_ast(source, path, strategies)}
        expected.update((index, rule) for rule in labels)
        detected.update((index, rule) for rule in actual)
        if actual != labels:
            errors.append(f"case {index} ({path}): expected {sorted(labels)}, got {sorted(actual)}")
    tp = len(expected & detected)
    rules = sorted({rule for _, rule in expected | detected})
    return {
        "cases": len(cases), "tp": tp, "fp": len(detected - expected), "fn": len(expected - detected),
        "micro_precision": tp / len(detected) if detected else None,
        "micro_recall": tp / len(expected) if expected else None,
        "by_rule": {
            rule: score({i for i, r in expected if r == rule},
                        {i for i, r in detected if r == rule}, len(cases))
            for rule in rules
        },
    }, errors


class AstBenchmarkTest(unittest.TestCase):
    def test_expected_rule_sets(self) -> None:
        for name, cases in (("baseline", BASELINE), ("codex_synthetic", CODEX)):
            with self.subTest(corpus=name):
                metrics, errors = evaluate(cases)
                self.assertEqual(errors, [], str(metrics) + "\n" + "\n".join(errors))

    def test_wrong_rule_counts_as_miss_and_false_alarm(self) -> None:
        metrics, errors = evaluate([("app.py", "assert x", {"PY001"})])
        self.assertEqual(len(errors), 1)
        self.assertEqual((metrics["tp"], metrics["fp"], metrics["fn"]), (0, 1, 1))
        self.assertEqual(metrics["by_rule"], {
            "PY001": score({1}, set(), 1), "REL002": score(set(), {1}, 1),
        })

    def test_rates_and_empty_denominators(self) -> None:
        self.assertEqual(score({1, 2}, {1, 3}, 5), {
            "tp": 1, "fp": 1, "fn": 1, "tn": 2, "precision": 0.5, "recall": 0.5,
            "false_positive_rate": 1 / 3,
        })
        self.assertIsNone(score(set(), set(), 1)["precision"])
        self.assertIsNone(score(set(), set(), 1)["recall"])
        self.assertIsNone(score({1}, set(), 1)["false_positive_rate"])
        with self.assertRaises(ValueError):
            evaluate([])


if __name__ == "__main__":
    summary, mismatches = evaluate()
    extra, extra_errors = evaluate(CODEX)
    print(json.dumps({"metrics": summary, "mismatches": mismatches,
                      "codex_synthetic": {"metrics": extra, "mismatches": extra_errors}},
                     sort_keys=True))
    raise SystemExit(int(bool(mismatches or extra_errors)))
