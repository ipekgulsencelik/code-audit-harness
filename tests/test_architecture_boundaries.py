"""AST-based inward dependency guard for the migrated layers."""
import ast
from pathlib import Path
import unittest


def imported_modules(tree, module_parts, is_package):
    package = module_parts if is_package else module_parts[:-1]
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            yield from (alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                if node.level > len(package):
                    yield "<invalid-relative>"
                    continue
                prefix = package[:len(package) - node.level + 1]
                if node.module:
                    prefix += node.module.split(".")
                else:
                    for alias in node.names:
                        yield ".".join(prefix + [alias.name])
                    continue
                yield ".".join(prefix)
            else:
                yield node.module or ""


def allowed(module, layer):
    if module == "codeaudit" or module.startswith("codeaudit."):
        prefixes = ("codeaudit.domain",) if layer == "domain" else (
            "codeaudit.domain", "codeaudit.application")
        return any(module == prefix or module.startswith(prefix + ".") for prefix in prefixes)
    # Deliberately small allowlist: expanding core dependencies requires review.
    return module.split(".")[0] in {
        "ast", "dataclasses", "enum", "io", "pathlib", "re", "tokenize", "types", "typing",
    }


class ArchitectureBoundaryTest(unittest.TestCase):
    def test_inward_imports(self):
        root = Path(__file__).resolve().parents[1] / "src" / "codeaudit"
        for layer in ("domain", "application"):
            for path in sorted((root / layer).rglob("*.py")):
                relative = path.relative_to(root)
                parts = ["codeaudit", *relative.parts[:-1]]
                is_package = path.name == "__init__.py"
                if not is_package:
                    parts.append(path.stem)
                tree = ast.parse(path.read_text(encoding="utf-8"))
                for module in imported_modules(tree, parts, is_package):
                    self.assertTrue(allowed(module, layer), f"{relative}: {module}")

    def test_relative_import_cannot_bypass_guard(self):
        tree = ast.parse("from .. import infrastructure")
        modules = list(imported_modules(tree, ["codeaudit", "domain", "rules"], False))
        self.assertEqual(modules, ["codeaudit.infrastructure"])
        self.assertFalse(allowed(modules[0], "domain"))

    def test_domain_cannot_import_application(self):
        self.assertFalse(allowed("codeaudit.application.audit", "domain"))
        self.assertTrue(allowed("codeaudit.domain.models", "application"))

    def test_core_cannot_import_filesystem_or_network_modules(self):
        for name in ("os", "subprocess", "socket", "requests", "tempfile"):
            self.assertFalse(allowed(name, "domain"))
            self.assertFalse(allowed(name, "application"))


LEGACY_FACADES = {"engines", "scanner", "rules", "design", "git_scan", "dependencies",
                  "models", "sarif", "module_graph"}
SELF_POLICY = {
    "package": "codeaudit",
    "source_root": "src",
    "forbidden": [
        *({"from": f"codeaudit.{layer}", "to": f"codeaudit.{facade}"}
          for layer in ("domain", "application", "infrastructure", "presentation", "bootstrap")
          for facade in sorted(LEGACY_FACADES)),
        {"from": "codeaudit.infrastructure", "to": "codeaudit.presentation"},
        {"from": "codeaudit.infrastructure", "to": "codeaudit.cli"},
        {"from": "codeaudit.presentation", "to": "codeaudit.application"},
        {"from": "codeaudit.presentation", "to": "codeaudit.infrastructure"},
    ],
}


class SelfGraphTest(unittest.TestCase):
    """Dogfood the module-graph check on the harness's own source tree."""

    def test_no_cycles_or_facade_dependencies(self):
        from codeaudit.domain.module_graph import analyze_graph, parse_policy

        repo = Path(__file__).resolve().parents[1]
        sources = {path.relative_to(repo).as_posix(): path.read_bytes()
                   for path in sorted((repo / "src" / "codeaudit").rglob("*.py"))}
        findings = analyze_graph(sources, parse_policy(SELF_POLICY))
        self.assertEqual([(f.rule, f.path, f.line, f.message) for f in findings], [])

    def test_composition_root_has_no_deferred_imports(self):
        path = Path(__file__).resolve().parents[1] / "src" / "codeaudit" / "bootstrap.py"
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for function in (n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))):
            nested = [n for n in ast.walk(function) if isinstance(n, (ast.Import, ast.ImportFrom))]
            self.assertEqual(nested, [], f"{function.name} imports lazily")
