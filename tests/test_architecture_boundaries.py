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
