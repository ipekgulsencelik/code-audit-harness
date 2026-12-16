"""Offline false alarms on nonempty new Python files from six Claude-assisted PRs.

Use a separate source tree at 386f7d66d0bf2a70d80f95adfc0fb659ba0a26f7:
    PYTHONPATH=src python tests/test_assisted_corpus.py /path/to/tree

For another snapshot add --pr NUMBER and use the commit in SNAPSHOTS.
PR #12 also reports historical inline test fixtures separately.
PR attribution does not establish sole model authorship. Manual negative
labels cover only the nine default AST rules. This sample cannot measure
recall. File and isolated function rates are separate, correlated measures.
No fixture is imported or run. Keep the tree outside the audit checkout.
"""
import argparse
import ast
import hashlib
import json
from pathlib import Path
import tempfile
import textwrap
import unittest

from codeaudit.domain.ast_rules import analyze_ast, default_strategies

FILES = {
    "src/codeaudit/infrastructure/docker_runtime.py":
        "c33751354b1f4b6964e02d374120df2c61f3df4ccf76a3953c509afbfede2fa9",
    "tests/test_docker_integration.py":
        "bf5dcfc0cf71649c72ba628d0605748ab22a6ffc84d8cfedbfea354b64e9267f",
    "tests/test_docker_runtime.py":
        "39a379cf99590d6aa8720c5913e0241643723e119ba503ab387b1ff3e703f35b",
}


SNAPSHOTS = {
    12: {  # 9f98573ea1e7263c2dbea05e54801525f936a025
        "tests/test_review_fixes.py":
            "6feca4949ce404500a63b4a05d2d79241c561e0ea5b9acc54e4e75826481c230",
    },
    13: {  # 8e7cb496dc7417cbe1ce488b1ecef663dbb2f313
        "src/codeaudit/application/graph_audit.py":
            "4dbac626a228328bce1a3868ec8417d9bb95a9bfef61f65cd81cebfe336f9a2b",
        "src/codeaudit/application/snapshot_audit.py":
            "b5525c646966b53774939cba376dd2111e052658bf29ee7920a484527cf66ef3",
        "src/codeaudit/domain/module_graph.py":
            "1105a48f7a086e7c756412c9ba7ef59375ad53c619d16b38ef929753cd32b6b8",
        "src/codeaudit/infrastructure/graph_policy.py":
            "c816a9f96be37ea7092b092fa6ab6ad0a5c13ec063cb8129a0ed937a7320c46b",
        "src/codeaudit/presentation/sarif.py":
            "ca0769dcb68318a2079d6b84f8dff84558c69144bf88d9451076622f24b835d0",
        "tests/test_solid_refactor.py":
            "48084eb6bb0b0ac86dabf7520b3841a6b56871be796c890bb320119bd8ba5d68",
    },
    19: {  # d311daee1f800025fef43ddffc26d6cc8252bf6b
        "tests/test_snapshot_partial.py":
            "1efb6a0a0fa537681649b7382ff4bef4de9146ea3eef1cc44638a192331d9af5",
    },
    20: {  # ccd627d59bec377325c9fc9fc3a7c020b7b947af
        "tests/test_solid_followups.py":
            "4fb2661f6c6a5018136e1d5bbe50f40ce7410ec09b50b97c355e8a5d4563102c",
    },
    23: {  # f729cb3756b25fa980ff07c8813147bbdc888cfc
        "tests/harness_helpers.py":
            "ef16aadd699889f0392ebf313db970b0cc41468ec713cadca4c3d0fbeceba25f",
    },
    26: FILES,  # 386f7d66d0bf2a70d80f95adfc0fb659ba0a26f7
}


def collect(root: Path, pr: int = 26) -> dict[str, str]:
    sources = {}
    for path, digest in SNAPSHOTS[pr].items():
        with (root / path).open("rb") as stream:
            data = stream.read(65537)
        if len(data) > 65536 or hashlib.sha256(data).hexdigest() != digest:
            raise ValueError(f"Unexpected PR #{pr} snapshot for {path}")
        sources[path] = data.decode("utf-8")
    return sources


def functions(sources: dict[str, str]) -> dict[str, str]:
    """Isolate module functions and direct methods, excluding protocol stubs."""
    result = {}
    for path, source in sources.items():
        tree = ast.parse(source, filename=path)
        lines = source.splitlines(keepends=True)
        parents: list[ast.Module | ast.ClassDef] = [tree]
        parents.extend(n for n in tree.body if isinstance(n, ast.ClassDef))
        for parent in parents:
            for node in parent.body:
                if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                first = node.body[0]
                if (len(node.body) == 1 and isinstance(first, ast.Expr)
                        and isinstance(first.value, ast.Constant) and first.value.value is ...):
                    continue
                start = min([node.lineno] + [d.lineno for d in node.decorator_list])
                result[f"{path}:{node.lineno}:{node.name}"] = textwrap.dedent(
                    "".join(lines[start - 1:node.end_lineno]))
    return result


def measure(samples: dict[str, str]) -> dict[str, object]:
    if not samples:
        raise ValueError("Empty negative corpus")
    strategies = default_strategies()
    alarms = {}
    for key, source in samples.items():
        rules = {f.rule for f in analyze_ast(source, key.split(":")[0], strategies)}
        if "PY001" in rules:
            raise ValueError(f"Invalid fixture extraction for {key}")
        if rules:
            alarms[key] = sorted(rules)
    return {"negative_cases": len(samples), "flagged_cases": len(alarms),
            "false_positive_rate": len(alarms) / len(samples), "alarms": alarms}


def historical(source: str) -> dict[str, object]:
    """Read only literal assertEqual(rules("..."), [...]) cases without executing tests."""
    cases = tp = fp = fn = 0
    mismatches = []
    strategies = default_strategies()
    for node in ast.walk(ast.parse(source)):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr == "assertEqual" and len(node.args) == 2):
            continue
        call, labels = node.args
        if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
                and call.func.id == "rules" and len(call.args) == 1 and not call.keywords
                and isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str)
                and isinstance(labels, ast.List)):
            continue
        expected: set[str] = set()
        for label in labels.elts:
            if not isinstance(label, ast.Constant) or not isinstance(label.value, str):
                raise ValueError("Expected literal rule IDs")
            expected.add(label.value)
        actual = {f.rule for f in analyze_ast(call.args[0].value, "app.py", strategies)}
        cases += 1
        tp += len(expected & actual)
        fp += len(actual - expected)
        fn += len(expected - actual)
        if expected != actual:
            mismatches.append(node.lineno)
    if not cases:
        raise ValueError("No labeled inline examples")
    return {"cases": cases, "tp": tp, "fp": fp, "fn": fn, "mismatch_lines": mismatches}


class AssistedCorpusTest(unittest.TestCase):
    def test_literal_labels_only(self) -> None:
        result = historical("""
self.assertEqual(rules("assert x"), ["REL002"])
self.assertEqual(rules("x = 1"), ["REL002"])
self.assertEqual(rules("assert y"), [])
self.assertEqual(rules(dynamic()), [])
""")
        self.assertEqual(result, {"cases": 3, "tp": 1, "fp": 1, "fn": 1, "mismatch_lines": [3, 4]})
        with self.assertRaises(ValueError):
            historical("pass")

    def test_modified_snapshot_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / next(iter(FILES))
            path.parent.mkdir(parents=True)
            path.write_bytes(b"changed")
            with self.assertRaises(ValueError):
                collect(Path(tmp))

    def test_multiple_rules_count_once(self) -> None:
        result = measure({"app.py": "assert x\neval(x)", "test_app.py": "assert x"})
        self.assertEqual(result["false_positive_rate"], 0.5)
        self.assertEqual(result["alarms"], {"app.py": ["REL002", "SEC001"]})

    def test_methods_preserve_test_path_and_skip_stubs(self) -> None:
        cases = functions({"test_app.py": "class C:\n    def f(self): ...\n    def g(self): assert x"})
        self.assertEqual(list(cases), ["test_app.py:3:g"])
        self.assertEqual(measure(cases)["flagged_cases"], 0)

    def test_invalid_samples_do_not_report_zero(self) -> None:
        for samples in ({}, {"app.py": "def ("}):
            with self.assertRaises(ValueError):
                measure(samples)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--pr", type=int, choices=sorted(SNAPSHOTS), default=26)
    args = parser.parse_args()
    files = collect(args.root, args.pr)
    report = {"files": measure(files), "functions": measure(functions(files))}
    if args.pr == 12:
        report["historical_inline"] = historical(files["tests/test_review_fixes.py"])
    print(json.dumps(report, sort_keys=True))
