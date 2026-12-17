"""SOL003: bounded static LSP signature review, never execute the fixture."""
import unittest

from codeaudit.domain.models import Severity
from tests.harness_helpers import analyze


BASE = """class Base:
    def run(self, value, *, option=None):
        return value
"""


class OverrideRuleTest(unittest.TestCase):
    def findings(self, source: str, path: str = "app.py", enabled: bool = True):
        return [item for item in analyze(source, path, enabled) if item.rule == "SOL003"]

    def test_new_required_keyword(self):
        source = BASE + """class Child(Base):
    def run(self, value, *, option=None, mode):
        return value
"""
        results = self.findings(source)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].line, 5)
        self.assertEqual(results[0].severity, Severity.LOW)
        self.assertIn("1 additional", results[0].remediation)
        self.assertNotIn("mode", results[0].remediation)

    def test_optional_keyword_becomes_required(self):
        results = self.findings(BASE + """class Child(Base):
    def run(self, value, *, option):
        return value
""")
        self.assertEqual(len(results), 1)

    def test_multiple_new_required_keywords_one_finding(self):
        results = self.findings(BASE + """class Child(Base):
    def run(self, value, *, option=None, first, second):
        return value
""")
        self.assertEqual(len(results), 1)
        self.assertIn("2 additional", results[0].remediation)

    def test_compatible_optional_extension(self):
        self.assertEqual(self.findings(BASE + """class Child(Base):
    def run(self, value, *, option=None, mode=None):
        return value
"""), [])

    def test_existing_required_keyword_not_flagged(self):
        source = """class Base:
    def run(self, *, mode):
        return mode
class Child(Base):
    def run(self, *, mode):
        return mode
"""
        self.assertEqual(self.findings(source), [])

    def test_async_override(self):
        source = """class Base:
    async def run(self):
        return 1
class Child(Base):
    async def run(self, *, mode):
        return mode
"""
        self.assertEqual(len(self.findings(source)), 1)

    def test_unknown_base_and_multiple_inheritance(self):
        for base in ("External", "Base, Mixin", "module.Base", "Base[int]"):
            with self.subTest(base=base):
                source = BASE + f"class Child({base}):\n    def run(self, *, mode): return mode\n"
                self.assertEqual(self.findings(source), [])

    def test_decorated_methods_and_classes_skipped(self):
        for prefix, method_prefix in (("@decorate\n", ""), ("", "    @staticmethod\n")):
            with self.subTest(prefix=prefix, method_prefix=method_prefix):
                source = BASE + prefix + "class Child(Base):\n" + method_prefix + (
                    "    def run(self, *, mode): return mode\n"
                )
                self.assertEqual(self.findings(source), [])

    def test_duplicate_class_or_method_skipped(self):
        source = BASE + BASE + "class Child(Base):\n    def run(self, *, mode): return mode\n"
        self.assertEqual(self.findings(source), [])
        source = BASE + """class Child(Base):
    def run(self, *, mode): return mode
    def run(self, value): return value
"""
        self.assertEqual(self.findings(source), [])

    def test_non_override_and_indirect_base_skipped(self):
        source = BASE + """class Intermediate(Base):
    pass
class Child(Intermediate):
    def run(self, *, mode): return mode
    def other(self, *, mode): return mode
"""
        self.assertEqual(self.findings(source), [])

    def test_opt_in_and_test_exclusion(self):
        source = BASE + "class Child(Base):\n    def run(self, *, mode): return mode\n"
        self.assertEqual(self.findings(source, enabled=False), [])
        self.assertEqual(self.findings(source, path="tests/test_example.py"), [])

    def test_target_code_not_executed(self):
        source = "raise RuntimeError('never execute this')\n" + BASE + (
            "class Child(Base):\n    def run(self, *, mode): return mode\n"
        )
        self.assertEqual(len(self.findings(source)), 1)
