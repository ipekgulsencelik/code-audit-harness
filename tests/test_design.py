import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from codeaudit.cli import main
from tests.harness_helpers import analyze


class DesignTest(unittest.TestCase):
    def codes(self, source, path="src/app/domain/model.py"):
        return {f.rule for f in analyze(source, path, design_checks=True)}

    def test_opt_in(self):
        self.assertEqual(analyze("import fastapi", "domain/model.py"), [])

    def test_domain_framework(self):
        self.assertIn("ARC001", self.codes("import fastapi as api"))

    def test_application_outer_layer(self):
        self.assertIn("ARC001", self.codes("from ..infrastructure import db", "app/application/service.py"))

    def test_allowed_dependency(self):
        self.assertNotIn("ARC001", self.codes("from app.domain import model", "app/infrastructure/db.py"))

    def test_complexity(self):
        source = "def f(x):\n" + "\n".join("    if x: pass" for _ in range(11))
        self.assertIn("DES001", self.codes(source))

    def test_nested_scope(self):
        source = "def outer(x):\n    def inner():\n" + "\n".join("        if x: pass" for _ in range(11))
        findings = analyze(source, "app.py", True)
        self.assertEqual([f.line for f in findings if f.rule == "DES001"], [2])

    def test_long_function(self):
        source = "def f():\n" + "\n".join("    pass" for _ in range(81))
        self.assertIn("DES002", self.codes(source))

    def test_trivial_assertion(self):
        self.assertIn("TST001", self.codes("def test_x():\n    assert 1 == 1", "tests/test_x.py"))

    def test_empty_test(self):
        self.assertIn("TST002", self.codes("def test_x():\n    pass", "tests/test_x.py"))

    def test_behavioral_test(self):
        self.assertEqual(self.codes("def test_x():\n    assert result() == 1", "tests/test_x.py"), set())

    def test_helper_or_raises_not_empty(self):
        self.assertEqual(self.codes("def test_x():\n    with pytest.raises(ValueError):\n        f()", "tests/test_x.py"), set())

    def test_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "test_x.py"
            path.write_text("def test_x():\n    pass\n", encoding="utf-8")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = main([tmp, "--design-checks", "--format", "json"])
            self.assertEqual(code, 1)
            self.assertIn("TST002", {f["rule"] for f in json.loads(out.getvalue())["findings"]})


class UncalledAssertionTest(unittest.TestCase):
    def lines(self, source, path="tests/test_orders.py", enabled=True):
        return [f.line for f in analyze(source, path, enabled) if f.rule == "TST003"]

    def test_mock_method_without_call(self):
        source = "def test_order(sender):\n    submit(sender)\n    sender.assert_called_once\n"
        self.assertEqual(self.lines(source), [3])
        self.assertEqual(self.lines(source, enabled=False), [])
        self.assertEqual(self.lines(source, path="orders.py"), [])

    def test_assert_on_bound_method(self):
        source = "def test_write(client):\n    assert client.write.assert_called_with, 'missing write'\n"
        self.assertEqual(self.lines(source, path="orders_test.py"), [2])

    def test_async_mock(self):
        source = ("async def test_order(client):\n    await submit(client)\n"
                  "    client.send.assert_awaited_once_with\n    client.close.assert_not_awaited\n")
        self.assertEqual(self.lines(source), [3, 4])

    def test_unittest_method(self):
        source = ("class OrderTest(unittest.TestCase):\n    def test_total(self):\n"
                  "        if self.ready:\n            self.assertEqual\n")
        self.assertEqual(self.lines(source), [4])

    def test_calls_and_callbacks(self):
        source = ("def test_total(self, sender):\n    sender.assert_called_once()\n"
                  "    self.assertEqual(total(), 3)\n    callback = sender.assert_not_called\n"
                  "    register(self.assertTrue)\n    assert sender.called\n"
                  "    assert callable(sender.assert_called)\n")
        self.assertFalse(self.lines(source))

    def test_skip_helpers_and_nested_scopes(self):
        source = ("def helper(sender):\n    sender.assert_called\n"
                  "def test_order(sender):\n    def verify():\n        sender.assert_called_once\n"
                  "    class Inner:\n        sender.assert_called\n    verify()\n")
        self.assertFalse(self.lines(source))

    def test_custom_names_and_computed_receivers(self):
        source = ("def test_flags(obj):\n    obj.assert_valid\n    obj.assertEqual\n"
                  "    factory().assert_called\n    assert obj.ready\n")
        self.assertFalse(self.lines(source))

    def test_cli_threshold(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "test_send.py"
            path.write_text("def test_send(client):\n    client.assert_called_once\n", encoding="utf-8")
            for level, expected in (("high", 0), ("medium", 1)):
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    code = main([tmp, "--design-checks", "--format", "json", "--fail-on", level])
                self.assertEqual(code, expected)
                self.assertEqual([item["rule"] for item in json.loads(output.getvalue())["findings"]], ["TST003"])


class MissingExceptionTest(unittest.TestCase):
    def lines(self, source, path="tests/test_parser.py", enabled=True):
        return [f.line for f in analyze(source, path, enabled) if f.rule == "TST004"]

    def test_terminal_handler_only_check(self):
        source = ("def test_bad_input():\n    data = 'bad'\n    try:\n        parse(data)\n"
                  "    except ValueError as error:\n        assert 'bad' in str(error)\n")
        self.assertEqual(self.lines(source), [3])
        self.assertFalse(self.lines(source, enabled=False))
        self.assertFalse(self.lines(source, path="parser.py"))

    def test_pass_and_return_handlers(self):
        for action in ("pass", "return", "return None", "self.assertEqual(error.code, 2)"):
            with self.subTest(action=action):
                source = ("def test_parse(self):\n    try:\n        parse('bad')\n"
                          f"    except (TypeError, ValueError) as error:\n        {action}\n")
                self.assertEqual(self.lines(source), [2])

    def test_async_exception(self):
        source = ("async def test_missing():\n    try:\n        await client.fetch()\n"
                  "    except api.NotFound:\n        return\n")
        self.assertEqual(self.lines(source, "client_test.py"), [2])

    def test_discarded_context_managers(self):
        for call in ("pytest.raises(ValueError)", "pytest.raises(KeyError, match='id')",
                     "self.assertRaises(TypeError)", "self.assertRaisesRegex(ValueError, 'bad', msg='id')"):
            with self.subTest(call=call):
                self.assertEqual(self.lines(f"def test_bad(self):\n    {call}\n    parse()"), [2])

    def test_callable_forms_and_real_contexts(self):
        for call in ("pytest.raises(ValueError, parse, data)", "self.assertRaises(KeyError, read)",
                     "self.assertRaisesRegex(ValueError, 'bad', parse)", "pytest.raises(*args)",
                     "self.assertRaises(ValueError, **kwargs)", "helper.raises(ValueError)",
                     "pytest.raises(ValueError, **kwargs)"):
            self.assertFalse(self.lines(f"def test_input(self):\n    {call}"))
        for ctx in ("pytest.raises(ValueError)", "self.assertRaises(ValueError)"):
            self.assertFalse(self.lines(f"def test_bad(self):\n    with {ctx}:\n        parse()"))

    def test_explicit_guards_and_reraise(self):
        for body in ("try:\n        parse()\n    except ValueError:\n        return\n    assert False",
                     "try:\n        parse()\n    except ValueError:\n        pass\n    else:\n        self.fail()",
                     "try:\n        parse()\n        pytest.fail()\n    except ValueError:\n        pass",
                     "try:\n        parse()\n    except ValueError:\n        raise",
                     "try:\n        parse()\n    except ValueError:\n        self.fail()",
                     "try:\n        parse()\n    except ValueError:\n        pass\n    finally:\n        check()"):
            self.assertFalse(self.lines("def test_guard(self):\n    " + body))

    def test_handler_literal_failures_are_explicit_guards(self):
        for check in ("assert False, 'unexpected exception'", "assert 0", "assert None",
                      "assert ''", "assert []", "assert ()", "assert {}", "assert not True",
                      "self.assertTrue(False)", "self.assertFalse(True)",
                      "self.assertTrue([], msg='unexpected exception')",
                      "self.assertTrue(expr=False)", "self.assertFalse(expr=True)",
                      "self.assertTrue(msg='unexpected exception', expr=0)"):
            with self.subTest(check=check):
                source = ("def test_valid(self):\n    try:\n        parse('valid')\n"
                          f"    except ValueError:\n        {check}\n")
                self.assertFalse(self.lines(source))

    def test_handler_nonfailure_assertions_are_still_detected(self):
        for check in ("assert True", "assert error.code", "assert [value]",
                      "self.assertTrue(error.ready)", "self.assertTrue(True)",
                      "self.assertFalse(False)", "self.assertTrue(expr=True)",
                      "self.assertFalse(expr=False)", "self.assertTrue(expr=error.ready)"):
            with self.subTest(check=check):
                source = ("def test_input(self):\n    try:\n        parse(data)\n"
                          f"    except ValueError as error:\n        {check}\n")
                self.assertEqual(self.lines(source), [2])

    def test_helpers_and_scope_boundaries(self):
        self.assertFalse(self.lines("def helper():\n    pytest.raises(ValueError)"))
        self.assertFalse(self.lines("def test_x():\n    def helper():\n        pytest.raises(ValueError)\n    helper()"))
        self.assertFalse(self.lines("def test_x():\n    ctx = pytest.raises(ValueError)\n    with ctx:\n        parse()"))

    def test_failure_calls_are_not_an_operation_under_test(self):
        for action in ("self.fail()", "pytest.fail()", "self.assertEqual(x, y)", "mock.assert_called_once()"):
            source = f"def test_x(self):\n    try:\n        {action}\n    except ValueError:\n        pass"
            self.assertFalse(self.lines(source))

    def test_cli_threshold(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "test_bad.py"
            path.write_text("def test_bad():\n    pytest.raises(ValueError)\n    parse()\n", encoding="utf-8")
            for level, expected in (("high", 0), ("medium", 1)):
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    code = main([tmp, "--design-checks", "--format", "json", "--fail-on", level])
                self.assertEqual(code, expected)
                self.assertEqual([f["rule"] for f in json.loads(output.getvalue())["findings"]], ["TST004"])
