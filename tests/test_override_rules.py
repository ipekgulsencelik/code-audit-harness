"""SOL003–SOL006: bounded static LSP review, never execute the fixture."""
import ast
import unittest

from codeaudit.domain.models import Severity
from codeaudit.domain.override_rules import override_violations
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


class PositionalCapacityTest(unittest.TestCase):
    def findings(self, base: str, child: str, *, path: str = "app.py",
                 enabled: bool = True):
        source = (f"class Base:\n    def run({base}): return None\n"
                  f"class Child(Base):\n    def run({child}): return None\n")
        return [item for item in analyze(source, path, enabled) if item.rule == "SOL004"]

    def test_removed_optional_positional_parameter(self):
        results = self.findings("self, value, option=None", "self, value")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].line, 4)
        self.assertEqual(results[0].severity, Severity.LOW)
        self.assertNotIn("option", results[0].remediation)

    def test_positional_converted_to_keyword_only(self):
        self.assertEqual(len(self.findings("self, value", "self, *, value")), 1)

    def test_positional_only_parameter_removed(self):
        self.assertEqual(len(self.findings("self, first, /, second", "self, /, second")), 1)

    def test_removed_varargs(self):
        self.assertEqual(len(self.findings("self, *args", "self, value=None")), 1)

    def test_varargs_preserve_capacity(self):
        for base in ("self, *args", "self, first, second"):
            with self.subTest(base=base):
                self.assertEqual(self.findings(base, "self, *args"), [])

    def test_equal_or_expanded_capacity(self):
        for child in ("self, renamed", "self, value, extra=None"):
            with self.subTest(child=child):
                self.assertEqual(self.findings("self, value", child), [])

    def test_kwargs_do_not_preserve_positional_capacity(self):
        self.assertEqual(len(self.findings("self, value", "self, **kwargs")), 1)

    def test_opt_in_and_test_exclusion(self):
        self.assertEqual(self.findings("self, value", "self", enabled=False), [])
        self.assertEqual(self.findings("self, value", "self", path="test_example.py"), [])

    def test_async_methods(self):
        source = ("class Base:\n    async def run(self, value): return value\n"
                  "class Child(Base):\n    async def run(self): return None\n")
        self.assertEqual([f.rule for f in analyze(source, "app.py", True)], ["SOL004", "SOL005"])

    def test_decorated_method_skipped(self):
        source = ("class Base:\n    def run(self, value): return value\n"
                  "class Child(Base):\n    @staticmethod\n    def run(): return None\n")
        self.assertNotIn("SOL004", [f.rule for f in analyze(source, "app.py", True)])


class KeywordCapacityTest(unittest.TestCase):
    def findings(self, base: str, child: str, *, path: str = "app.py",
                 enabled: bool = True):
        source = (f"class Base:\n    def run({base}): return None\n"
                  f"class Child(Base):\n    def run({child}): return None\n")
        return [item for item in analyze(source, path, enabled) if item.rule == "SOL005"]

    def test_renamed_positional_or_keyword_parameter(self):
        results = self.findings("self, value", "self, renamed")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].line, 4)
        self.assertEqual(results[0].severity, Severity.LOW)
        self.assertNotIn("renamed", results[0].remediation)

    def test_removed_optional_keyword_only_parameter(self):
        self.assertEqual(len(self.findings("self, *, option=None", "self")), 1)

    def test_positional_or_keyword_becomes_positional_only(self):
        self.assertEqual(len(self.findings("self, value", "self, value, /")), 1)

    def test_positional_only_names_not_counted(self):
        self.assertEqual(self.findings("self, value, /", "self, renamed, /"), [])

    def test_receiver_excluded_with_positional_only_receiver(self):
        self.assertEqual(self.findings("self, /, value", "self, *, value"), [])
        self.assertEqual(self.findings("self, value", "self, /, value"), [])
        self.assertEqual(len(self.findings("self, /, value", "self, /, renamed")), 1)

    def test_removed_variadic_keywords(self):
        self.assertEqual(len(self.findings("self, **kwargs", "self, option=None")), 1)

    def test_kwargs_preserve_keyword_name_capacity(self):
        for base in ("self, **kwargs", "self, value, *, option"):
            with self.subTest(base=base):
                self.assertEqual(self.findings(base, "self, **kwargs"), [])

    def test_varargs_do_not_preserve_keyword_capacity(self):
        self.assertEqual(len(self.findings("self, value", "self, *args")), 1)

    def test_equal_or_expanded_keyword_capacity(self):
        for child in ("self, value", "self, value, *, option=None", "self, *, value"):
            with self.subTest(child=child):
                self.assertEqual(self.findings("self, value", child), [])

    def test_multiple_missing_names_single_finding(self):
        self.assertEqual(len(self.findings("self, first, *, second", "self")), 1)

    def test_opt_in_and_test_exclusion(self):
        self.assertEqual(self.findings("self, value", "self", enabled=False), [])
        self.assertEqual(self.findings("self, value", "self", path="test_example.py"), [])

    def test_decorated_method_skipped(self):
        source = ("class Base:\n    def run(self, value): return value\n"
                  "class Child(Base):\n    @classmethod\n    def run(cls): return None\n")
        self.assertNotIn("SOL005", [f.rule for f in analyze(source, "app.py", True)])


class RequiredArityTest(unittest.TestCase):
    def findings(self, base: str, child: str, *, path: str = "app.py",
                 enabled: bool = True):
        source = (f"class Base:\n    def run({base}): return None\n"
                  f"class Child(Base):\n    def run({child}): return None\n")
        return [item for item in analyze(source, path, enabled) if item.rule == "SOL006"]

    def test_added_required_parameter(self):
        results = self.findings("self, value", "self, value, extra")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].line, 4)
        self.assertEqual(results[0].severity, Severity.LOW)
        self.assertNotIn("extra", results[0].remediation)

    def test_optional_becomes_required(self):
        self.assertEqual(len(self.findings("self, value=None", "self, value")), 1)

    def test_required_positional_only_increase(self):
        self.assertEqual(len(self.findings("self, value", "self, value, /")), 1)
        self.assertEqual(len(self.findings("self, value=None, /", "self, value, /")), 1)

    def test_receiver_not_counted(self):
        self.assertEqual(self.findings("self", "self, /"), [])
        self.assertEqual(self.findings("self, /, value", "self, value"), [])

    def test_compatible_keyword_only_to_positional_or_keyword(self):
        self.assertEqual(self.findings("self, *, value", "self, value"), [])

    def test_required_keyword_only_addition_not_double_counted(self):
        self.assertEqual(self.findings("self, value", "self, value, *, mode"), [])

    def test_required_arity_does_not_increase_for_optional_extension(self):
        self.assertEqual(self.findings("self, value", "self, value, extra=None"), [])

    def test_defaults_reduce_required_arity(self):
        self.assertEqual(self.findings("self, value", "self, value=None"), [])

    def test_variadics_do_not_satisfy_new_required_parameter(self):
        self.assertEqual(len(self.findings("self, *args, **kwargs",
                                           "self, value, *args, **kwargs")), 1)

    def test_mixed_positional_only_defaults(self):
        self.assertEqual(self.findings("self, value, /, extra=None",
                                       "self, value, /, extra=None, other=None"), [])
        self.assertEqual(len(self.findings("self, value=None, /, extra=None",
                                           "self, value, /, extra=None")), 1)

    def test_opt_in_and_test_exclusion(self):
        self.assertEqual(self.findings("self", "self, value", enabled=False), [])
        self.assertEqual(self.findings("self", "self, value", path="test_example.py"), [])

    def test_async_methods(self):
        source = ("class Base:\n    async def run(self): return None\n"
                  "class Child(Base):\n    async def run(self, value): return value\n")
        self.assertEqual([f.rule for f in analyze(source, "app.py", True)], ["SOL006"])


class OverrideSignalOrderTest(unittest.TestCase):
    def test_all_signals_preserve_method_and_class_order(self):
        source = """class Base:
    def run(self, value: object=None, *args, **kwargs) -> str: return ''
    async def other(self, value=None): return value
class Child(Base):
    def run(self, value: str, *, mode, flag) -> object: return value
    async def other(self, value): return value
class Grandchild(Child):
    def run(self, value: str, *, mode, flag, extra) -> object: return value
"""
        self.assertEqual(list(override_violations(ast.parse(source), "app.py", False)), [
            ("override_required_keywords", 5, 2),
            ("override_positional_capacity", 5),
            ("override_keyword_capacity", 5),
            ("override_required_arity", 5),
            ("override_parameter_types", 5, 1),
            ("override_return_type", 5),
            ("override_required_arity", 6),
            ("override_required_keywords", 8, 1),
        ])

    def test_only_preceding_eligible_direct_bases_are_considered(self):
        source = """class Early(Base):
    def run(self, *, mode): return mode
class Base:
    def run(self): return None
@decorate
class Decorated(Base):
    def run(self): return None
class FromDecorated(Decorated):
    def run(self, *, mode): return mode
class KeywordBase(Base, metaclass=Meta):
    def run(self): return None
class FromKeywordBase(KeywordBase):
    def run(self, *, mode): return mode
class Mixed(Base):
    async def run(self, *, mode): return mode
class Child(Base):
    def run(self, *, mode): return mode
"""
        tree = ast.parse(source)
        self.assertEqual(list(override_violations(tree, "app.py", False)), [
            ("override_required_keywords", 17, 1),
        ])
        self.assertEqual(list(override_violations(tree, "tests/test_app.py", True)), [])
        self.assertEqual(list(override_violations(ast.parse("1", mode="eval"), "app.py", False)), [])
