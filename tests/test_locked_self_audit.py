"""Installed dependency types belong only to the explicit CI self-audit."""
import unittest

from codeaudit.bootstrap import default_registry
from codeaudit.infrastructure.static_tools import StaticTool


class LockedSelfAuditTest(unittest.TestCase):
    def test_default_stays_isolated_and_all_other_options_match(self):
        default = default_registry().get("mypy")
        locked = default_registry(locked_self_audit=True).get("mypy")
        assert isinstance(default, StaticTool) and isinstance(locked, StaticTool)
        self.assertIn("--no-site-packages", default.args)
        self.assertEqual(locked.args, tuple(x for x in default.args if x != "--no-site-packages"))
        self.assertIn("--check-untyped-defs", locked.args)
        self.assertNotIn("--ignore-missing-imports", locked.args)
        self.assertIs(default.setup, locked.setup)
        self.assertIs(default.parser, locked.parser)
