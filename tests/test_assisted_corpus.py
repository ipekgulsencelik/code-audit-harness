"""Offline false alarms on the three new Python files of Claude-assisted PR #26.

Use a separate source tree at 386f7d66d0bf2a70d80f95adfc0fb659ba0a26f7:
    PYTHONPATH=src python tests/test_assisted_corpus.py /path/to/tree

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


def collect(root: Path) -> dict[str, str]:
    sources = {}
    for path, digest in FILES.items():
        with (root / path).open("rb") as stream:
            data = stream.read(65537)
        if len(data) > 65536 or hashlib.sha256(data).hexdigest() != digest:
            raise ValueError(f"Unexpected PR #26 snapshot for {path}")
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


class AssistedCorpusTest(unittest.TestCase):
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
    files = collect(parser.parse_args().root)
    print(json.dumps({"files": measure(files), "functions": measure(functions(files))},
                     sort_keys=True))
