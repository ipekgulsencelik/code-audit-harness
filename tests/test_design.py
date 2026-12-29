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


class SelfComparisonTest(unittest.TestCase):
    def lines(self, source, path="tests/test_totals.py", enabled=True):
        return [f.line for f in analyze(source, path, enabled) if f.rule == "TST005"]

    def test_same_name_comparison_and_opt_in(self):
        source = "def test_total():\n    result = total()\n    assert result == result, 'total'\n"
        self.assertEqual(self.lines(source), [3])
        self.assertFalse(self.lines(source, enabled=False))
        self.assertFalse(self.lines(source, path="totals.py"))

    def test_direct_comparisons_of_dotted_references(self):
        for operator in ("==", "is", "<=", ">="):
            with self.subTest(operator=operator):
                source = f"def test_result():\n    assert state.current.value {operator} state.current.value"
                self.assertEqual(self.lines(source), [2])

    def test_unittest_comparison_methods(self):
        for method in ("assertEqual", "assertIs", "assertGreaterEqual", "assertLessEqual"):
            for message in ("", ", 'value'", ", msg='value'"):
                with self.subTest(method=method, message=message):
                    call = f"self.{method}(self.data, self.data{message})"
                    self.assertEqual(self.lines(f"def test_x(self):\n    {call}"), [2])

    def test_unittest_assert_true(self):
        for message in ("", ", 'value'", ", msg='value'"):
            source = f"def test_x(self):\n    self.assertTrue(result == result{message})"
            self.assertEqual(self.lines(source), [2])

    def test_collection_and_text_comparisons(self):
        for method in ("assertListEqual", "assertTupleEqual", "assertDictEqual", "assertSetEqual",
                       "assertSequenceEqual", "assertCountEqual", "assertMultiLineEqual"):
            for message in ("", ", 'value'", ", msg='value'"):
                with self.subTest(method=method, message=message):
                    source = f"def test_x(self):\n    self.{method}(obj.data, obj.data{message})"
                    self.assertEqual(self.lines(source), [2])
                    self.assertFalse(self.lines(source.replace("obj.data,", "expected,", 1)))

    def test_named_assert_true_comparison(self):
        for arguments in ("expr=value == value", "expr=row.id is row.id, msg='id'",
                          "msg='size', expr=size >= size"):
            with self.subTest(arguments=arguments):
                self.assertEqual(self.lines(f"def test_x(self):\n    self.assertTrue({arguments})"), [2])

    def test_collection_and_named_operand_exclusions(self):
        for check in ("self.assertTrue(expr=left == right)", "self.assertTrue(expr=x == x, **options)",
                      "self.assertTrue(expr=read() == read())", "self.assertFalse(expr=x == x)",
                      "self.assertListEqual(*args)", "self.assertDictEqual(x, x, **kwargs)",
                      "self.assertSequenceEqual(x, x, seq_type=list)", "other.assertSetEqual(x, x)",
                      "self.assertCountEqual(items[0], items[0])", "self.assertListEqual(a.x, b.x)"):
            with self.subTest(check=check):
                self.assertFalse(self.lines(f"def test_x(self):\n    {check}"))

    def test_extended_comparisons_require_opt_in_and_test_scope(self):
        source = ("def test_x(self):\n    self.assertDictEqual(row, row)\n"
                  "    self.assertTrue(expr=row.id == row.id)\n")
        self.assertEqual(self.lines(source), [2, 3])
        self.assertFalse(self.lines(source, enabled=False))
        self.assertFalse(self.lines(source, path="service.py"))
        self.assertFalse(self.lines(source.replace("test_x", "helper")))

    def test_independent_expected_values(self):
        for assertion in ("assert result == expected", "assert item.left == item.right",
                          "assert left.value is right.value", "self.assertEqual(actual, expected)",
                          "self.assertTrue(result >= minimum)", "assert value == 1"):
            self.assertFalse(self.lines(f"def test_x(self):\n    {assertion}"))

    def test_computed_operands_and_compound_comparisons(self):
        for assertion in ("assert read() == read()", "assert values[i] == values[i]",
                          "assert make().value is make().value", "assert x + 1 == x + 1",
                          "assert x == x == expected", "assert x == x and y > 0",
                          "self.assertEqual(fetch(), fetch())"):
            self.assertFalse(self.lines(f"def test_x(self):\n    {assertion}"))

    def test_inequality_strict_comparisons_and_custom_assertions(self):
        for assertion in ("assert nan != nan", "assert value is not value", "assert x > x",
                          "assert x < x", "self.assertNotEqual(nan, nan)",
                          "self.assertFalse(x == x)", "checker.assertEqual(x, x)",
                          "self.assertAlmostEqual(x, x, places=3)"):
            self.assertFalse(self.lines(f"def test_x(self):\n    {assertion}"))

    def test_other_argument_shapes_are_not_guessed(self):
        for assertion in ("self.assertEqual(*args)", "self.assertEqual(x, x, **kwargs)",
                          "self.assertEqual(first=x, second=x)", "self.assertEqual(x, x, *args)",
                          "self.assertTrue(*(x == x,))", "self.assertEqual(x, x, other=True)"):
            self.assertFalse(self.lines(f"def test_x(self):\n    {assertion}"))

    def test_literal_checks_stay_under_tst001(self):
        result = analyze("def test_x(self):\n    assert 1 == 1\n    self.assertEqual(2, 2)",
                         "test_x.py", True)
        self.assertEqual([f.rule for f in result], ["TST001", "TST001"])

    def test_async_and_scope_boundaries(self):
        source = ("async def test_result():\n    result = await fetch()\n    assert result == result\n"
                  "    def helper():\n        assert other == other\n"
                  "def helper():\n    assert result == result\n")
        self.assertEqual(self.lines(source, "client_test.py"), [3])

    def test_cli_threshold(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "test_total.py"
            path.write_text("def test_total():\n    assert total == total\n", encoding="utf-8")
            for level, expected in (("high", 0), ("medium", 1)):
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    code = main([tmp, "--design-checks", "--format", "json", "--fail-on", level])
                self.assertEqual(code, expected)
                self.assertEqual([f["rule"] for f in json.loads(output.getvalue())["findings"]], ["TST005"])


class ConditionalTest(unittest.TestCase):
    def lines(self, source, path="tests/test_totals.py", enabled=True):
        return [f.line for f in analyze(source, path, enabled) if f.rule == "TST006"]

    def test_terminal_conditional_and_opt_in(self):
        source = ("def test_total():\n    result = calculate()\n    if result:\n"
                  "        assert result.amount == 42\n")
        self.assertEqual(self.lines(source), [3])
        self.assertFalse(self.lines(source, enabled=False))
        self.assertFalse(self.lines(source, path="totals.py"))

    def test_guards_and_async(self):
        for guard in ("result", "result.ready", "not result.error", "result is not None",
                      "result.status == 200", "result.status == expected", "False", "None"):
            with self.subTest(guard=guard):
                source = ("async def test_x():\n    'case'\n    result: Item = await fetch()\n"
                          f"    if {guard}:\n        assert result.amount == 42")
                self.assertEqual(self.lines(source, "client_test.py"), [4])

    def test_unittest_and_mock_checks(self):
        for check in ("self.assertEqual(result, expected)", "self.assertIsNotNone(result)",
                      "self.assertTrue(result.ready, msg='ready')", "sender.assert_called_once()",
                      "client.send.assert_awaited_once_with(data)"):
            source = f"def test_x(self):\n    if result:\n        {check}"
            self.assertEqual(self.lines(source), [2])

    def test_multiple_assertions(self):
        source = ("def test_x():\n    if result:\n        assert result.ready\n"
                  "        assert result.amount == 42")
        self.assertEqual(self.lines(source), [2])

    def test_else_and_elif_excluded(self):
        for branch in ("else:\n        assert result is None", "elif expected:\n        assert expected",
                       "else:\n        pytest.fail('required')"):
            source = f"def test_x():\n    if result:\n        assert result.ready\n    {branch}"
            self.assertFalse(self.lines(source))

    def test_prior_and_following_checks(self):
        for prefix in ("    assert result\n", "    self.assertTrue(result)\n",
                       "    verify(result)\n", "    checked = self.assertTrue(result)\n",
                       "    checked = sender.assert_called_once()\n", "    if ready:\n        verify()\n"):
            source = f"def test_x(self):\n{prefix}    if result:\n        assert result.ready"
            self.assertFalse(self.lines(source))
        self.assertFalse(self.lines("def test_x():\n    if result:\n        assert result.ready\n    verify()"))

    def test_explicit_failure_guards(self):
        for check in ("assert False", "assert not True", "self.assertTrue(False)",
                      "self.fail('required')", "pytest.fail('required')", "assert not result"):
            self.assertFalse(self.lines(f"def test_x(self):\n    if result:\n        {check}"))
        self.assertFalse(self.lines("def test_x():\n    if not result:\n        assert result"))

    def test_complementary_failure_guards(self):
        for guard, check in (("not result", "self.assertTrue(result)"),
                             ("result", "self.assertFalse(result)"),
                             ("result is None", "assert result is not None"),
                             ("result != expected", "self.assertTrue(result == expected)"),
                             ("result is None", "self.assertFalse(result is None)")):
            with self.subTest(guard=guard, check=check):
                self.assertFalse(self.lines(f"def test_x(self):\n    if {guard}:\n        {check}"))

    def test_opposing_ordered_failure_guards(self):
        for guard, check in (("result < 0", "assert result >= 0"),
                             ("result >= 0", "assert result < 0"),
                             ("result > limit", "self.assertTrue(result <= limit)"),
                             ("result <= limit", "self.assertTrue(result > limit)")):
            with self.subTest(guard=guard, check=check):
                self.assertFalse(self.lines(f"def test_x(self):\n    if {guard}:\n        {check}"))

    def test_ordered_guards_with_distinct_expectations_still_reported(self):
        for guard, check in (("result < 0", "assert result >= minimum"),
                             ("result <= limit", "assert result < limit"),
                             ("result > 0", "self.assertTrue(result >= minimum)")):
            with self.subTest(guard=guard, check=check):
                self.assertEqual(self.lines(f"def test_x(self):\n    if {guard}:\n        {check}"), [2])

    def test_excluded_guards(self):
        for guard in ("True", "1", "check()", "values[i]", "x and y", "x == x", "x < y < z"):
            self.assertFalse(self.lines(f"def test_x():\n    if {guard}:\n        assert result.ready"))

    def test_nonassertion_and_context_body(self):
        for operation in ("pass", "helper(result)", "self.assertRaises(ValueError)",
                          "other.assertEqual(x, y)", "self.assertEqual(*args)",
                          "with pytest.raises(ValueError):\n            f()",
                          "assert result.ready\n        helper()"):
            self.assertFalse(self.lines(f"def test_x(self):\n    if result:\n        {operation}"))

    def test_helper_and_nested_scope_excluded(self):
        self.assertFalse(self.lines("def helper():\n    if result:\n        assert result.ready"))
        self.assertFalse(self.lines("def test_x():\n    def helper():\n        if result:\n            assert result.ready\n    helper()"))

    def test_prior_complex_assignments_excluded(self):
        for prefix in ("a, b = result", "obj.status = result", "value: str", "config[key] = result"):
            self.assertFalse(self.lines(f"def test_x():\n    {prefix}\n    if result:\n        assert result.ready"))

    def test_cli_threshold(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "test_total.py"
            path.write_text("def test_total():\n    if result:\n        assert result.ready\n", encoding="utf-8")
            for level, expected in (("high", 0), ("medium", 1)):
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    code = main([tmp, "--design-checks", "--format", "json", "--fail-on", level])
                self.assertEqual(code, expected)
                self.assertEqual([f["rule"] for f in json.loads(output.getvalue())["findings"]], ["TST006"])


class EarlyReturnTest(unittest.TestCase):
    def lines(self, source, path="tests/test_totals.py", enabled=True):
        return [f.line for f in analyze(source, path, enabled) if f.rule == "TST007"]

    def test_early_return_and_opt_in(self):
        source = ("def test_total():\n    result = calculate()\n    if result is None:\n"
                  "        return\n    assert result.amount == 42\n")
        self.assertEqual(self.lines(source), [3])
        self.assertFalse(self.lines(source, enabled=False))
        self.assertFalse(self.lines(source, path="totals.py"))

    def test_simple_guards_and_async(self):
        for guard in ("missing", "state.unavailable", "not result", "result is None",
                      "result.status != 200", "True", "not False"):
            with self.subTest(guard=guard):
                source = ("async def test_x():\n    'case'\n    result: Item = await fetch()\n"
                          f"    if {guard}:\n        return None\n    assert result.ready")
                self.assertEqual(self.lines(source, "client_test.py"), [4])

    def test_unittest_mock_and_named_truth_checks(self):
        for check in ("self.assertEqual(result, expected)", "self.assertTrue(result.ready)",
                      "self.assertTrue(expr=result.ready, msg='ready')", "self.assertFalse(expr=result.error)",
                      "sender.assert_called_once()", "client.send.assert_awaited_once_with(data)"):
            source = f"def test_x(self):\n    if missing:\n        return\n    {check}"
            self.assertEqual(self.lines(source), [2])

    def test_setup_and_multiple_checks_after_guard(self):
        source = ("def test_x():\n    if missing:\n        return\n    result = fetch()\n"
                  "    assert result.ready\n    assert result.amount == 42")
        self.assertEqual(self.lines(source), [2])

    def test_prior_check_and_explicit_skip_excluded(self):
        for prefix in ("    assert ready\n", "    self.assertTrue(ready)\n", "    verify(ready)\n",
                       "    observed = self.assertTrue(ready)\n", "    pytest.skip('not available')\n"):
            source = f"def test_x(self):\n{prefix}    if missing:\n        return\n    assert result.ready"
            self.assertFalse(self.lines(source))
        for action in ("pytest.skip('unavailable')", "self.skipTest('unavailable')",
                       "pytest.skip('unavailable')\n        return", "raise ValueError()"):
            self.assertFalse(self.lines(f"def test_x(self):\n    if missing:\n        {action}\n    assert result.ready"))

    def test_same_guard_success_failure_contract_excluded(self):
        for guard, check in (("ready", "assert ready"), ("result is None", "assert result is None"),
                             ("ready", "self.assertTrue(ready)"), ("not ready", "self.assertFalse(expr=ready)"),
                             ("result is None", "self.assertIsNone(result)"),
                             ("result is not None", "self.assertIsNotNone(result)"),
                             ("result == expected", "self.assertEqual(result, expected)"),
                             ("result < limit", "self.assertLess(result, limit)"),
                             ("result not in allowed", "self.assertNotIn(result, allowed)")):
            with self.subTest(guard=guard, check=check):
                self.assertFalse(self.lines(f"def test_x(self):\n    if {guard}:\n        return\n    {check}"))

    def test_guard_complement_and_additional_checks_are_flagged(self):
        for guard, check in (("not ready", "assert ready"), ("ready", "assert not ready"),
                             ("result is None", "self.assertIsNotNone(result)"),
                             ("result < limit", "self.assertGreaterEqual(result, limit)"),
                             ("ready", "self.assertFalse(ready)")):
            with self.subTest(guard=guard, check=check):
                self.assertEqual(self.lines(f"def test_x(self):\n    if {guard}:\n        return\n    {check}"), [2])
        self.assertEqual(self.lines("def test_x():\n    if ready:\n        return\n    assert ready\n    assert result.amount == 42"), [2])
        self.assertEqual(self.lines("def test_x():\n    if ready:\n        return\n    ready = check()\n    assert ready"), [2])

    def test_excluded_guard_shapes(self):
        for guard in ("False", "None", "0", "[]", "not True", "check()", "results[index]", "x and y", "x < y < z"):
            self.assertFalse(self.lines(f"def test_x():\n    if {guard}:\n        return\n    assert result.ready"))

    def test_alternative_branches_and_return_values_excluded(self):
        for body in ("return 1", "return value", "pass\n        return"):
            self.assertFalse(self.lines(f"def test_x():\n    if missing:\n        {body}\n    assert result.ready"))
        for branch in ("else:\n        check()", "elif ready:\n        check()"):
            self.assertFalse(self.lines(f"def test_x():\n    if missing:\n        return\n    {branch}\n    assert result.ready"))

    def test_no_direct_checks_or_complex_suffix_excluded(self):
        for suffix in ("result = fetch()", "assert False", "verify(result)", "if ready:\n        assert result.ready",
                       "self.assertRaises(ValueError)", "self.assertTrue(expr=False)",
                       "other.assertTrue(expr=ready)", "self.assertTrue(expr=ready, **kwargs)"):
            self.assertFalse(self.lines(f"def test_x(self):\n    if missing:\n        return\n    {suffix}"))

    def test_no_duplicate_for_unconditional_return_or_final_conditional(self):
        result = analyze("def test_x():\n    return\n    assert result.ready", "test_x.py", True)
        self.assertNotIn("TST007", [f.rule for f in result])
        result = analyze("def test_x():\n    if ready:\n        assert result.ready", "test_x.py", True)
        self.assertEqual([f.rule for f in result], ["TST006"])

    def test_scope_exclusions(self):
        source = "def helper():\n    if missing:\n        return\n    assert result.ready"
        self.assertFalse(self.lines(source))
        nested = ("def test_x():\n    def helper():\n        if missing:\n            return\n"
                  "        assert result.ready\n    helper()")
        self.assertFalse(self.lines(nested))

    def test_cli_threshold(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "test_total.py"
            path.write_text("def test_total():\n    if missing:\n        return\n    assert result.ready\n", encoding="utf-8")
            for level, expected in (("high", 0), ("medium", 1)):
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    code = main([tmp, "--design-checks", "--format", "json", "--fail-on", level])
                self.assertEqual(code, expected)
                self.assertEqual([f["rule"] for f in json.loads(output.getvalue())["findings"]], ["TST007"])


class SwallowedAssertionTest(unittest.TestCase):
    def lines(self, source, path="tests/test_totals.py", enabled=True):
        return [f.line for f in analyze(source, path, enabled) if f.rule == "TST008"]

    def test_assertion_failure_and_opt_in(self):
        source = ("def test_total():\n    result = calculate()\n    try:\n"
                  "        assert result.amount == 42\n    except AssertionError:\n        pass\n")
        self.assertEqual(self.lines(source), [5])
        self.assertFalse(self.lines(source, enabled=False))
        self.assertFalse(self.lines(source, path="totals.py"))

    def test_explicit_silent_handler_forms(self):
        for action in ("pass", "...", "return", "return None"):
            for exception in ("AssertionError", "builtins.AssertionError", "AssertionError as err"):
                with self.subTest(action=action, exception=exception):
                    source = (f"async def test_x():\n    try:\n        assert result.ready\n"
                              f"    except {exception}:\n        {action}")
                    self.assertEqual(self.lines(source, "client_test.py"), [4])

    def test_unittest_mock_and_named_truth_checks(self):
        for check in ("self.assertEqual(actual, expected)", "self.assertTrue(actual)",
                      "self.assertTrue(expr=actual, msg='ready')", "self.assertFalse(expr=error)",
                      "sender.assert_called_once()", "client.send.assert_awaited_once_with(data)"):
            with self.subTest(check=check):
                self.assertEqual(self.lines(f"def test_x(self):\n    try:\n        {check}\n"
                                            "    except AssertionError:\n        pass"), [4])

    def test_literal_failures(self):
        for check in ("assert False", "assert 0", "assert []", "assert not True",
                      "self.assertTrue(False)", "self.assertFalse(True)",
                      "self.assertTrue(expr=False)", "self.assertFalse(expr=True, msg='failure')"):
            with self.subTest(check=check):
                self.assertEqual(self.lines(f"def test_x(self):\n    try:\n        {check}\n"
                                            "    except AssertionError:\n        pass"), [4])

    def test_one_finding_for_multiple_checks(self):
        source = ("def test_x():\n    try:\n        value = fetch()\n        assert value.ready\n"
                  "        assert value.amount == 42\n    except AssertionError:\n        pass")
        self.assertEqual(self.lines(source), [6])

    def test_nonterminal_and_multiple_direct_tries(self):
        source = ("def test_x():\n    try:\n        assert x.ready\n"
                  "    except AssertionError:\n        pass\n    assert y.ready\n"
                  "    try:\n        assert z.ready\n    except AssertionError:\n        return None")
        self.assertEqual(self.lines(source), [4, 9])

    def test_expected_exception_calls_excluded(self):
        for operation in ("parse(data)", "await parse(data)", "operation.assertRaises(ValueError)",
                          "value = parse(data)", "verify(result)\n        assert result.ready"):
            source = (f"async def test_x():\n    try:\n        {operation}\n"
                      "    except AssertionError:\n        pass")
            self.assertFalse(self.lines(source))
        self.assertFalse(self.lines("def test_x():\n    with pytest.raises(AssertionError):\n        parse(data)"))

    def test_broad_and_unrelated_handlers_excluded(self):
        for exception in ("", " Exception", " BaseException", " ValueError", " errors.AssertionError",
                          " (AssertionError, ValueError)", " alias"):
            with self.subTest(exception=exception):
                source = (f"def test_x():\n    try:\n        assert value.ready\n"
                          f"    except{exception}:\n        pass")
                self.assertFalse(self.lines(source))
        result = analyze("def test_x():\n    try:\n        assert value.ready\n"
                         "    except Exception:\n        pass", "test_x.py", True)
        self.assertEqual([f.rule for f in result], ["REL001"])

    def test_non_silent_handlers_excluded(self):
        for action in ("raise", "raise ValueError()", "pytest.skip('unavailable')", "self.fail('bad')",
                       "log.error('bad')", "assert error", "return value", "pass\n        pass"):
            with self.subTest(action=action):
                source = (f"def test_x(self):\n    try:\n        assert result.ready\n"
                          f"    except AssertionError:\n        {action}")
                self.assertFalse(self.lines(source))

    def test_alternate_clauses_and_exception_groups_excluded(self):
        prefix = ("def test_x():\n    try:\n        assert result.ready\n"
                  "    except AssertionError:\n        pass\n")
        for suffix in ("    else:\n        assert other\n", "    finally:\n        cleanup()\n",
                       "    except ValueError:\n        pass\n"):
            self.assertFalse(self.lines(prefix + suffix))
        self.assertFalse(self.lines(prefix.replace("except ", "except* ")))

    def test_trivial_assertions_and_unsupported_calls_excluded(self):
        for check in ("assert True", "assert 1 == 1", "self.assertTrue(True)", "self.assertFalse(False)",
                      "self.assertRaises(ValueError)", "self.assertTrue(expr=False, **kwargs)",
                      "self.assertTrue(*args)", "other.assertTrue(False)", "self.assertTrue"):
            with self.subTest(check=check):
                source = (f"def test_x(self):\n    try:\n        {check}\n"
                          "    except AssertionError:\n        pass")
                self.assertFalse(self.lines(source))

    def test_nested_and_non_test_scopes_excluded(self):
        body = "    try:\n        assert value.ready\n    except AssertionError:\n        pass"
        self.assertFalse(self.lines("def helper():\n" + body))
        nested = "\n".join("    " + line for line in body.splitlines())
        self.assertFalse(self.lines("def test_x():\n    def helper():\n" + nested + "\n    helper()"))
        self.assertFalse(self.lines("def test_x():\n    if ready:\n" + nested))

    def test_cli_threshold(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "test_total.py"
            path.write_text("def test_x():\n    try:\n        assert result.ready\n"
                            "    except AssertionError:\n        pass\n", encoding="utf-8")
            for level, expected in (("high", 0), ("medium", 1)):
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    code = main([tmp, "--design-checks", "--format", "json", "--fail-on", level])
                self.assertEqual(code, expected)
                self.assertEqual([f["rule"] for f in json.loads(output.getvalue())["findings"]], ["TST008"])


class TruthyContainerAssertionTest(unittest.TestCase):
    def lines(self, source, path="tests/test_totals.py", enabled=True):
        return [f.line for f in analyze(source, path, enabled) if f.rule == "TST009"]

    def test_mistaken_tuple_and_opt_in(self):
        source = 'def test_total():\n    result = calculate()\n    assert (result.amount == 42, "amount")'
        self.assertEqual(self.lines(source), [3])
        self.assertFalse(self.lines(source, enabled=False))
        self.assertFalse(self.lines(source, path="totals.py"))

    def test_literal_container_shapes(self):
        for expression in ("(False,)", "(value, other)", "[False]", "[value, other]",
                           "{False}", "{value, other}", "{'ready': False}", "{key: value}"):
            with self.subTest(expression=expression):
                self.assertEqual(self.lines(f"def test_x():\n    assert {expression}"), [2])

    def test_mixed_unpacking_has_explicit_element(self):
        for expression in ("(*items, False)", "[*items, False]", "{*items, False}",
                           "{**mapping, 'ready': False}", "{'ready': False, **mapping}"):
            with self.subTest(expression=expression):
                self.assertEqual(self.lines(f"def test_x():\n    assert {expression}"), [2])

    def test_empty_or_unpack_only_containers_excluded(self):
        for expression in ("()", "[]", "{}", "(*items,)", "[*items]", "{*items}", "{**mapping}",
                           "[*first, *second]", "{**first, **second}"):
            with self.subTest(expression=expression):
                self.assertFalse(self.lines(f"def test_x():\n    assert {expression}"))

    def test_computed_and_comparison_conditions_excluded(self):
        for expression in ("value", "tuple(items)", "list(items)", "set(items)", "dict(items)",
                           "[item for item in items]", "{item for item in items}",
                           "{item: item for item in items}", "(item for item in items)",
                           "[value] == expected", "value in [expected]", "[value][0]",
                           "not [value]", "[value] and ready"):
            with self.subTest(expression=expression):
                self.assertFalse(self.lines(f"def test_x():\n    assert {expression}"))

    def test_real_assert_message_excluded(self):
        source = 'def test_x():\n    assert result.ready, "not ready"\n    assert (result.ready)'
        self.assertFalse(self.lines(source))

    def test_direct_unittest_assert_true_shapes(self):
        for check in ("self.assertTrue((condition, message))",
                      "self.assertTrue([condition], 'ready')",
                      "self.assertTrue({condition}, msg='ready')",
                      "self.assertTrue(expr={'ready': condition})",
                      "self.assertTrue(msg='ready', expr=(False,))"):
            with self.subTest(check=check):
                self.assertEqual(self.lines(f"def test_x(self):\n    {check}"), [2])

    def test_unittest_unsupported_shapes_and_receivers_excluded(self):
        for check in ("self.assertFalse([condition])", "self.assertEqual([value], expected)",
                      "self.assertTrue([])", "self.assertTrue([*items])", "self.assertTrue(condition)",
                      "self.assertTrue(condition, [message])", "self.assertTrue(*[condition])",
                      "self.assertTrue([condition], **kwargs)", "self.assertTrue(expr=[condition], **kwargs)",
                      "self.assertTrue([condition], expr=[other])", "self.assertTrue([condition], unexpected=message)",
                      "other.assertTrue([condition])", "self.helper.assertTrue([condition])",
                      "assertTrue([condition])", "self.assertTrue(expr=condition, msg=[message])"):
            with self.subTest(check=check):
                self.assertFalse(self.lines(f"def test_x(self):\n    {check}"))

    def test_existing_constant_rule_not_duplicated(self):
        source = ("def test_x(self):\n    assert True\n    self.assertTrue(True)\n"
                  "    assert (False,)\n    self.assertTrue([False])")
        self.assertEqual([f.rule for f in analyze(source, "tests/test_x.py", True)],
                         ["TST001", "TST001", "TST009", "TST009"])

    def test_async_and_nested_local_blocks(self):
        source = ("async def test_x():\n    if ready:\n        assert [False]\n"
                  "    for value in items:\n        assert (value, 'message')")
        self.assertEqual(self.lines(source, "client_test.py"), [3, 5])

    def test_helper_and_nested_definition_excluded(self):
        self.assertFalse(self.lines("def helper():\n    assert (value, 'message')"))
        source = ("def test_x():\n    def helper():\n        assert (value, 'message')\n"
                  "    helper()")
        self.assertFalse(self.lines(source))

    def test_multiple_occurrences_reported_at_assertions(self):
        source = ("def test_x(self):\n    assert [ready]\n"
                  "    self.assertTrue(\n        (ready, message),\n    )\n    assert {'ready': ready}")
        self.assertEqual(self.lines(source), [2, 3, 6])

    def test_cli_threshold(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "test_total.py"
            path.write_text("def test_x():\n    assert (result.ready, 'ready')\n", encoding="utf-8")
            for level, expected in (("high", 0), ("medium", 1)):
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    code = main([tmp, "--design-checks", "--format", "json", "--fail-on", level])
                self.assertEqual(code, expected)
                self.assertEqual([f["rule"] for f in json.loads(output.getvalue())["findings"]], ["TST009"])


class MaskedBooleanAssertionTest(unittest.TestCase):
    def lines(self, source, path="tests/test_totals.py", enabled=True):
        return [f.line for f in analyze(source, path, enabled) if f.rule == "TST010"]

    def test_assertion_message_fallback_and_opt_in(self):
        source = ('def test_total():\n    result = calculate()\n'
                  '    assert result.amount == 42 or "unexpected amount"')
        self.assertEqual(self.lines(source), [3])
        self.assertFalse(self.lines(source, enabled=False))
        self.assertFalse(self.lines(source, path="totals.py"))

    def test_truthy_scalar_operands_any_position(self):
        for expression in ("value or True", "True or value", "value or 'message'",
                           "value or 1", "value or 1.5", "value or b'x'", "value or ...",
                           "value or not False", "value or True or other", "True or False"):
            with self.subTest(expression=expression):
                self.assertEqual(self.lines(f"def test_x():\n    assert {expression}"), [2])

    def test_truthy_container_operands(self):
        for expression in ("value or (False,)", "value or [False]", "value or {False}",
                           "value or {'a': False}", "value or [*items, False]",
                           "{**mapping, 'a': False} or value"):
            with self.subTest(expression=expression):
                self.assertEqual(self.lines(f"def test_x():\n    assert {expression}"), [2])

    def test_negative_truth_with_falsey_operands(self):
        for expression in ("value and False", "False and value", "value and None", "value and 0",
                           "value and ''", "value and b''", "value and ()", "value and []",
                           "value and {}", "value and not True", "value and False and other"):
            with self.subTest(expression=expression):
                self.assertEqual(self.lines(f"def test_x(self):\n    self.assertFalse({expression})"), [2])

    def test_single_outer_negation_reverses_expected_truth(self):
        for check in ("assert not (value and False)", "assert not (value and [])",
                      "self.assertTrue(not (value and False))",
                      "self.assertFalse(not (value or True))",
                      "self.assertTrue(expr=not (value and None), msg='bad')"):
            with self.subTest(check=check):
                self.assertEqual(self.lines(f"def test_x(self):\n    {check}"), [2])

    def test_other_boolean_polarity_excluded(self):
        for expression in ("value or False", "value or None", "value or 0", "value or ''",
                           "value or []", "value or {}", "value or ()", "value and True",
                           "value and False", "not (value or True)", "value and [False]"):
            self.assertFalse(self.lines(f"def test_x():\n    assert {expression}"))
        for expression in ("value or False", "value or True", "value and True",
                           "value and [False]", "not (value and False)"):
            self.assertFalse(self.lines(f"def test_x(self):\n    self.assertFalse({expression})"))

    def test_dynamic_and_nested_operands_excluded(self):
        for expression in ("value or other", "value or bool(other)", "value or tuple(items)",
                           "value or [*items]", "value or (*items,)", "value or {**mapping}",
                           "value or [item for item in items]", "value or (1 == 1)",
                           "value or (other or True)", "(value or True) and other",
                           "(value or True) == expected", "not not (value or True)"):
            with self.subTest(expression=expression):
                self.assertFalse(self.lines(f"def test_x():\n    assert {expression}"))

    def test_unittest_argument_forms(self):
        for check in ("self.assertTrue(value or True)", "self.assertTrue(value or True, 'bad')",
                      "self.assertTrue(value or True, msg='bad')",
                      "self.assertTrue(expr=value or True)", "self.assertFalse(expr=value and False, msg='bad')",
                      "self.assertFalse(msg='bad', expr=value and False)"):
            with self.subTest(check=check):
                self.assertEqual(self.lines(f"def test_x(self):\n    {check}"), [2])

    def test_unsupported_receivers_arguments_and_messages(self):
        for check in ("self.assertTrue(value, 'bad' or True)", "self.assertTrue(expr=value, msg='bad' or True)",
                      "self.assertTrue(*(value or True,))", "self.assertTrue(value or True, **kwargs)",
                      "self.assertTrue(expr=value or True, **kwargs)",
                      "self.assertTrue(value or True, expr=other)", "self.assertTrue(value or True, unexpected=msg)",
                      "self.assertFalse(value and False, other, extra)", "other.assertTrue(value or True)",
                      "self.helper.assertFalse(value and False)", "assertTrue(value or True)",
                      "self.assertEqual(value or True, expected)"):
            with self.subTest(check=check):
                self.assertFalse(self.lines(f"def test_x(self):\n    {check}"))

    def test_distinct_from_existing_literal_rules(self):
        source = ("def test_x(self):\n    assert True\n    assert [False]\n"
                  "    assert value or True\n    self.assertFalse(value and False)")
        self.assertEqual([f.rule for f in analyze(source, "tests/test_x.py", True)],
                         ["TST001", "TST009", "TST010", "TST010"])

    def test_async_local_scopes_and_finding_locations(self):
        source = ("async def test_x(self):\n    if ready:\n        assert value or True\n"
                  "    for other in items:\n        self.assertFalse(\n            other and False,\n        )")
        self.assertEqual(self.lines(source, "client_test.py"), [3, 5])
        self.assertFalse(self.lines("def helper():\n    assert value or True"))
        self.assertFalse(self.lines("def test_x():\n    def helper():\n        assert value or True\n    helper()"))

    def test_actual_assert_message_not_flagged(self):
        self.assertFalse(self.lines('def test_x():\n    assert result.ready, "not ready"'))
        self.assertFalse(self.lines('def test_x():\n    assert result.ready, ("error" or True)'))

    def test_cli_threshold(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "test_total.py"
            path.write_text("def test_x():\n    assert result.ready or 'not ready'\n", encoding="utf-8")
            for level, expected in (("high", 0), ("medium", 1)):
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    code = main([tmp, "--design-checks", "--format", "json", "--fail-on", level])
                self.assertEqual(code, expected)
                self.assertEqual([f["rule"] for f in json.loads(output.getvalue())["findings"]], ["TST010"])
