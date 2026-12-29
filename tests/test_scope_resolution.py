"""Lexical alias regressions; source snippets are never executed."""
import unittest

from tests.harness_helpers import analyze


class ScopeResolutionTest(unittest.TestCase):
    def findings(self, source):
        return [(f.rule, f.line) for f in analyze(source, "app.py")]

    def test_sibling_safe_import_does_not_hide_risky_import(self):
        source = ("def risky():\n    from os import system as call\n    call(cmd)\n"
                  "def safe():\n    from helpers import call\n    call(cmd)\n")
        self.assertEqual(self.findings(source), [("SEC002", 3)])

    def test_sibling_risky_import_does_not_taint_safe_import(self):
        source = ("def safe():\n    from helpers import call\n    call(cmd)\n"
                  "def risky():\n    from os import system as call\n    call(cmd)\n")
        self.assertEqual(self.findings(source), [("SEC002", 6)])

    def test_nested_function_inherits_parent_and_module_imports(self):
        source = ("import os as tool\ndef outer():\n    from subprocess import run as launch\n"
                  "    def inner():\n        launch(cmd, shell=True)\n        tool.system(cmd)\n")
        self.assertEqual(self.findings(source), [("SEC002", 5), ("SEC002", 6)])

    def test_parameter_shadows_builtin_only_locally(self):
        source = "def safe(eval):\n    eval(value)\neval(value)\n"
        self.assertEqual(self.findings(source), [("SEC001", 3)])

    def test_local_assignment_shadows_inherited_alias(self):
        source = ("import os as tool\ndef safe():\n    tool = helper\n"
                  "    tool.system(cmd)\ntool.system(cmd)\n")
        self.assertEqual(self.findings(source), [("SEC002", 5)])

    def test_relative_import_shadows_unqualified_builtin(self):
        self.assertEqual(self.findings("from .helpers import eval\neval(value)"), [])

    def test_method_does_not_inherit_class_namespace(self):
        source = ("import os as tool\nclass Example:\n    import helpers as tool\n"
                  "    tool.system(cmd)\n    def method(self):\n        tool.system(cmd)\n")
        self.assertEqual(self.findings(source), [("SEC002", 6)])

    def test_default_arguments_use_enclosing_scope(self):
        source = ("import os as tool\ndef f(tool=tool.system(cmd)):\n"
                  "    tool.system(cmd)\n")
        self.assertEqual(self.findings(source), [("SEC002", 2)])

    def test_lambda_parameter_does_not_leak(self):
        source = "import os as tool\nf = lambda tool: tool.system(cmd)\ntool.system(cmd)"
        self.assertEqual(self.findings(source), [("SEC002", 3)])

    def test_comprehension_target_and_first_iterable_scopes(self):
        source = ("import os as tool\n[tool.system(cmd) for tool in items]\n"
                  "[x for x in tool.system(cmd)]\ntool.system(cmd)")
        self.assertEqual(self.findings(source), [("SEC002", 3), ("SEC002", 4)])

    def test_dynamic_import_alias(self):
        source = "import importlib as il\nil.import_module('os').system(cmd)"
        self.assertEqual(self.findings(source), [("SEC002", 2)])

    def test_shadowed_getattr_does_not_resolve_as_builtin(self):
        source = ("import os\ndef safe(getattr):\n    getattr(os, 'system')(cmd)\n"
                  "getattr(os, 'system')(cmd)")
        self.assertEqual(self.findings(source), [("SEC002", 4)])
