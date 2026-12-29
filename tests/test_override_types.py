"""SOL007/SOL008 bounded annotation review: source is never executed."""
import unittest

from codeaudit.domain.models import Severity
from tests.harness_helpers import analyze


class ParameterTypeTest(unittest.TestCase):
    def findings(self, base: str, child: str, *, path: str = "app.py",
                 enabled: bool = True):
        source = (f"class Base:\n    def run({base}): return None\n"
                  f"class Child(Base):\n    def run({child}): return None\n")
        return [item for item in analyze(source, path, enabled) if item.rule == "SOL007"]

    def test_object_to_str(self):
        results = self.findings("self, value: object", "self, value: str")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].line, 4)
        self.assertEqual(results[0].severity, Severity.LOW)
        self.assertIn("1 incompatible", results[0].remediation)
        self.assertNotIn("value", results[0].remediation)

    def test_incompatible_builtin_types(self):
        for old, new in (("str", "bytes"), ("int", "bool"), ("float", "int"),
                         ("complex", "float"), ("None", "int")):
            with self.subTest(old=old, new=new):
                self.assertEqual(len(self.findings(f"self, x: {old}", f"self, x: {new}")), 1)

    def test_wider_input_and_numeric_promotion(self):
        for old, new in (("str", "object"), ("bool", "int"), ("int", "float"),
                         ("float", "complex"), ("None", "object")):
            with self.subTest(old=old, new=new):
                self.assertEqual(self.findings(f"self, x: {old}", f"self, x: {new}"), [])

    def test_equal_types(self):
        self.assertEqual(self.findings("self, x: int", "self, x: int"), [])

    def test_unknown_or_missing_annotations(self):
        for annotation in ("Any", "User", "list[int]", "str | None", "'str'", "typing.Any"):
            with self.subTest(annotation=annotation):
                self.assertEqual(self.findings("self, x: object", f"self, x: {annotation}"), [])
                self.assertEqual(self.findings(f"self, x: {annotation}", "self, x: str"), [])
        self.assertEqual(self.findings("self, x", "self, x: str"), [])

    def test_positional_only(self):
        self.assertEqual(len(self.findings("self, x: object, /", "self, x: str, /")), 1)

    def test_keyword_only_reordering(self):
        self.assertEqual(len(self.findings("self, *, x: object, y: int",
                                           "self, *, y: int, x: str")), 1)

    def test_changed_positional_layout_skipped(self):
        self.assertEqual(self.findings("self, x: object, y: int",
                                       "self, y: int, x: str"), [])
        self.assertEqual(self.findings("self, x: object", "self, x: str, /"), [])

    def test_receiver_and_variadics_not_compared(self):
        self.assertEqual(self.findings("self: object, *args: object, **kwargs: object",
                                       "self: str, *args: str, **kwargs: str"), [])

    def test_multiple_narrowings_single_finding(self):
        results = self.findings("self, x: object, *, y: object",
                                "self, x: str, *, y: int")
        self.assertEqual(len(results), 1)
        self.assertIn("2 incompatible", results[0].remediation)

    def test_opt_in_and_test_exclusion(self):
        self.assertEqual(self.findings("self, x: object", "self, x: str", enabled=False), [])
        self.assertEqual(self.findings("self, x: object", "self, x: str",
                                       path="test_example.py"), [])

    def test_async_and_no_target_execution(self):
        source = ("raise RuntimeError('not executed')\n"
                  "class Base:\n    async def run(self, x: object): return x\n"
                  "class Child(Base):\n    async def run(self, x: str): return x\n")
        self.assertEqual([f.rule for f in analyze(source, "app.py", True)], ["INT001", "SOL007"])


class ReturnTypeTest(unittest.TestCase):
    def findings(self, base: str, child: str, *, path: str = "app.py",
                 enabled: bool = True):
        source = (f"class Base:\n    def run(self){base}: return None\n"
                  f"class Child(Base):\n    def run(self){child}: return None\n")
        return [item for item in analyze(source, path, enabled) if item.rule == "SOL008"]

    def test_wider_return_type(self):
        results = self.findings(" -> str", " -> object")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].line, 4)
        self.assertEqual(results[0].severity, Severity.LOW)
        self.assertIn("covariance", results[0].remediation)

    def test_incompatible_return_types(self):
        for old, new in (("str", "bytes"), ("int", "float"), ("float", "complex"),
                         ("bool", "int"), ("None", "str"), ("str", "None")):
            with self.subTest(old=old, new=new):
                self.assertEqual(len(self.findings(f" -> {old}", f" -> {new}")), 1)

    def test_covariant_returns(self):
        for old, new in (("object", "str"), ("int", "bool"), ("float", "int"),
                         ("complex", "float"), ("object", "None")):
            with self.subTest(old=old, new=new):
                self.assertEqual(self.findings(f" -> {old}", f" -> {new}"), [])

    def test_equal_annotations(self):
        for annotation in ("object", "str", "int", "None"):
            with self.subTest(annotation=annotation):
                self.assertEqual(self.findings(f" -> {annotation}", f" -> {annotation}"), [])

    def test_unknown_annotations(self):
        for unknown in ("Any", "User", "list[int]", "str | None", "'str'", "typing.Any"):
            with self.subTest(unknown=unknown):
                self.assertEqual(self.findings(" -> str", f" -> {unknown}"), [])
                self.assertEqual(self.findings(f" -> {unknown}", " -> str"), [])

    def test_missing_annotations(self):
        self.assertEqual(self.findings("", " -> str"), [])
        self.assertEqual(self.findings(" -> str", ""), [])

    def test_async_methods(self):
        source = ("class Base:\n    async def run(self) -> str: return 'a'\n"
                  "class Child(Base):\n    async def run(self) -> object: return 'a'\n")
        self.assertEqual([f.rule for f in analyze(source, "app.py", True)], ["SOL008"])

    def test_mixed_async_sync_skipped(self):
        source = ("class Base:\n    async def run(self) -> str: return 'a'\n"
                  "class Child(Base):\n    def run(self) -> object: return 'a'\n")
        self.assertNotIn("SOL008", [f.rule for f in analyze(source, "app.py", True)])

    def test_decorated_override_skipped(self):
        source = ("class Base:\n    def run(self) -> str: return 'a'\n"
                  "class Child(Base):\n    @property\n    def run(self) -> object: return 'a'\n")
        self.assertNotIn("SOL008", [f.rule for f in analyze(source, "app.py", True)])

    def test_input_and_output_rules_are_independent(self):
        source = ("class Base:\n    def run(self, value: object) -> str: return 'a'\n"
                  "class Child(Base):\n    def run(self, value: str) -> object: return value\n")
        self.assertEqual([f.rule for f in analyze(source, "app.py", True)], ["SOL007", "SOL008"])

    def test_opt_in_and_test_exclusion(self):
        self.assertEqual(self.findings(" -> str", " -> object", enabled=False), [])
        self.assertEqual(self.findings(" -> str", " -> object", path="test_example.py"), [])

    def test_target_code_never_executed(self):
        source = ("raise RuntimeError('not executed')\n"
                  "class Base:\n    def run(self) -> str: return 'a'\n"
                  "class Child(Base):\n    def run(self) -> object: return 'a'\n")
        self.assertEqual([f.rule for f in analyze(source, "app.py", True)], ["INT001", "SOL008"])
