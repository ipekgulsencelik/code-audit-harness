"""Opt-in, syntactic design and test-quality heuristics; not a SOLID proof."""
import ast
from pathlib import PurePosixPath

from .control_flow import reachability_violations
from .data_flow import overwritten_assignment_violations
from .dip_rules import client_construction_signals
from .ocp_rules import type_dispatch_violations
from .override_rules import override_violations
from .semantic_rules import mutable_default_violations

# Conventional layer names, not an inferred architecture.
LAYER_RANK = {"domain": 0, "application": 1, "infrastructure": 2,
              "presentation": 2, "adapters": 2, "api": 2}
FRAMEWORKS = {"fastapi", "django", "flask", "sqlalchemy", "requests", "httpx",
              "redis", "psycopg", "boto3"}
FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
SCOPE_BOUNDARIES = (*FUNCTIONS, ast.ClassDef, ast.Lambda)
BRANCHES = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.IfExp,
            ast.ExceptHandler, ast.comprehension)


def local_nodes(function):
    """Visit function body without charging nested definitions to the outer scope."""
    pending = list(reversed(function.body))
    while pending:
        node = pending.pop()
        if isinstance(node, SCOPE_BOUNDARIES):
            continue
        yield node
        pending.extend(reversed(list(ast.iter_child_nodes(node))))


def complexity(function):
    """Estimated cyclomatic complexity of one function, excluding nested scopes."""
    score = 1
    for node in local_nodes(function):
        if isinstance(node, BRANCHES):
            score += 1
            if isinstance(node, ast.comprehension):
                score += len(node.ifs)
        elif isinstance(node, ast.BoolOp):
            score += len(node.values) - 1
        elif isinstance(node, ast.Match):
            score += max(0, len(node.cases) - 1)
            score += sum(case.guard is not None for case in node.cases)
    return score


def layer(parts):
    """The first conventional layer name in a path, or None."""
    return next((part for part in parts if part in LAYER_RANK), None)


def imports_in(node, path):
    """Import targets of one node as name parts, with relative imports made absolute."""
    if isinstance(node, ast.Import):
        return [alias.name.split(".") for alias in node.names]
    if isinstance(node, ast.ImportFrom):
        prefix = []
        if node.level:
            package = list(PurePosixPath(path).parts[:-1])
            ascend = node.level - 1
            if ascend > len(package):
                return []
            prefix = package[:len(package) - ascend]
        module = node.module.split(".") if node.module else []
        return [prefix + module + alias.name.split(".") for alias in node.names]
    return []


def _equal_constants(left: ast.expr, right: ast.expr) -> bool:
    return isinstance(left, ast.Constant) and isinstance(right, ast.Constant) and left.value == right.value


def _constant_test(test: ast.expr) -> bool:
    if isinstance(test, ast.Constant):
        return bool(test.value)
    return (isinstance(test, ast.Compare) and len(test.ops) == 1
            and isinstance(test.ops[0], ast.Eq)
            and _equal_constants(test.left, test.comparators[0]))


def constant_assertion(node):
    """Whether a node is an always-true assertion (``assert True``, ``assertEqual(1, 1)``)."""
    if isinstance(node, ast.Assert):
        return _constant_test(node.test)
    if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
        return False
    if node.func.attr == "assertTrue" and len(node.args) == 1:
        return isinstance(node.args[0], ast.Constant) and bool(node.args[0].value)
    if node.func.attr == "assertEqual" and len(node.args) == 2:
        return _equal_constants(node.args[0], node.args[1])
    return False


MAX_COMPLEXITY = 10
MAX_FUNCTION_LINES = 80
INNER_LAYERS = frozenset({"domain", "application"})


def outer_dependency(source_layer, target):
    """True if an inner-layer module depends on an outer layer or a domain framework."""
    target_layer = layer(target)
    return ((target_layer is not None and LAYER_RANK[target_layer] > LAYER_RANK[source_layer])
            or (source_layer == "domain" and bool(target) and target[0] in FRAMEWORKS))


def layer_violations(tree, path, is_test_file):
    """ARC001: conventional inner layers importing outward."""
    source_layer = layer(PurePosixPath(path).parts[:-1])
    if is_test_file or source_layer not in INNER_LAYERS:
        return
    for node in ast.walk(tree):
        if not isinstance(node, (ast.Import, ast.ImportFrom)):
            continue
        if any(outer_dependency(source_layer, target) for target in imports_in(node, path)):
            yield "layer", node.lineno


def size_violations(tree, path, is_test_file):
    """DES001/DES002: complex or long production functions."""
    if is_test_file:
        return
    for node in ast.walk(tree):
        if not isinstance(node, FUNCTIONS):
            continue
        score = complexity(node)
        if score > MAX_COMPLEXITY:
            yield "complexity", node.lineno, score
        lines = (node.end_lineno or node.lineno) - node.lineno + 1
        if lines > MAX_FUNCTION_LINES:
            yield "length", node.lineno, lines


def placeholder_body(function):
    # Only empty/literal-only bodies are definite placeholders. Tests without
    # an assert can still be valid (raises, helpers, smoke tests).
    """Whether a function body holds only ``pass``, literals or literal returns."""
    return all(isinstance(item, ast.Pass) or
               isinstance(item, ast.Expr) and isinstance(item.value, ast.Constant)
               or isinstance(item, ast.Return) and
               (item.value is None or isinstance(item.value, ast.Constant))
               for item in function.body)


_MOCK_ASSERTIONS = frozenset({
    "assert_called", "assert_called_once", "assert_called_with", "assert_called_once_with",
    "assert_any_call", "assert_has_calls", "assert_not_called",
    "assert_awaited", "assert_awaited_once", "assert_awaited_with", "assert_awaited_once_with",
    "assert_any_await", "assert_has_awaits", "assert_not_awaited",
})
_CASE_ASSERTIONS = frozenset({
    "assertEqual", "assertNotEqual", "assertTrue", "assertFalse", "assertIs", "assertIsNot",
    "assertIsNone", "assertIsNotNone", "assertIn", "assertNotIn", "assertIsInstance",
    "assertNotIsInstance", "assertRaises", "assertRaisesRegex", "assertWarns", "assertWarnsRegex",
    "assertAlmostEqual", "assertNotAlmostEqual", "assertGreater", "assertGreaterEqual",
    "assertLess", "assertLessEqual", "assertRegex", "assertNotRegex", "assertCountEqual",
    "assertSequenceEqual", "assertListEqual", "assertTupleEqual", "assertSetEqual",
    "assertDictEqual", "assertMultiLineEqual", "assertLogs", "assertNoLogs",
})


def _uncalled_assertion(node: ast.AST) -> bool:
    """Match a discarded assertion method or a direct truth test of that method."""
    if isinstance(node, ast.Assert):
        value = node.test
    elif isinstance(node, ast.Expr):
        value = node.value
    else:
        return False
    if not isinstance(value, ast.Attribute):
        return False
    receiver = value.value
    if value.attr in _CASE_ASSERTIONS:
        return isinstance(receiver, ast.Name) and receiver.id == "self"
    if value.attr not in _MOCK_ASSERTIONS:
        return False
    while isinstance(receiver, ast.Attribute):
        receiver = receiver.value
    return isinstance(receiver, ast.Name)


_EXCEPTION_CONTEXTS = {
    ("pytest", "raises"): (1, frozenset({"match", "check"})),
    ("self", "assertRaises"): (1, frozenset({"msg"})),
    ("self", "assertRaisesRegex"): (2, frozenset({"msg"})),
}


def _discarded_exception_context(node: ast.AST) -> bool:
    """Recognize only direct calls with the context-manager argument shape."""
    if not isinstance(node, ast.Expr) or not isinstance(node.value, ast.Call):
        return False
    call = node.value
    func = call.func
    if not isinstance(func, ast.Attribute) or not isinstance(func.value, ast.Name):
        return False
    shape = _EXCEPTION_CONTEXTS.get((func.value.id, func.attr))
    if shape is None:
        return False
    return _matches_context_arguments(call, *shape)


def _matches_context_arguments(call: ast.Call, arity: int, keywords: frozenset[str]) -> bool:
    return (len(call.args) == arity and not any(isinstance(arg, ast.Starred) for arg in call.args)
            and all(kw.arg is not None and kw.arg in keywords for kw in call.keywords))


def _literal_truth(node: ast.AST) -> bool | None:
    """Recognize only constant truth values and empty collection literals."""
    if isinstance(node, ast.Constant):
        return bool(node.value)
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)) and not node.elts:
        return False
    if isinstance(node, ast.Dict) and not node.keys:
        return False
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        if isinstance(node.operand, ast.Constant):
            return not bool(node.operand.value)
    return None


def _handler_assertion_call(call: ast.Call) -> bool:
    func = call.func
    if not isinstance(func, ast.Attribute) or not isinstance(func.value, ast.Name):
        return False
    if func.value.id != "self" or func.attr not in _CASE_ASSERTIONS:
        return False
    if func.attr in {"assertTrue", "assertFalse"}:
        operand = _truth_operand(call)
        truth = _literal_truth(operand) if operand is not None else None
        if truth is not None and truth != (func.attr == "assertTrue"):
            return False
    return True


def _truth_operand(call: ast.Call) -> ast.AST | None:
    """Read the checked expression from unittest's positional or named form."""
    if call.args:
        return call.args[0]
    return next((kw.value for kw in call.keywords if kw.arg == "expr"), None)


def _handler_check(statement: ast.stmt) -> bool:
    if isinstance(statement, ast.Pass):
        return True
    if isinstance(statement, ast.Assert):
        return _literal_truth(statement.test) is not False
    if isinstance(statement, ast.Return):
        return statement.value is None or (isinstance(statement.value, ast.Constant)
                                           and statement.value.value is None)
    if isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call):
        return _handler_assertion_call(statement.value)
    return False


def _is_test_operation(value: ast.expr) -> bool:
    """Exclude assertion and failure calls from operations expected to raise."""
    operation = value.value if isinstance(value, ast.Await) else value
    if not isinstance(operation, ast.Call):
        return False
    func = operation.func
    if not isinstance(func, (ast.Name, ast.Attribute)):
        return True
    name = func.id if isinstance(func, ast.Name) else func.attr
    return name not in {"fail", "raises"} and name not in _CASE_ASSERTIONS and name not in _MOCK_ASSERTIONS


def _unguarded_exception_test(node: ast.stmt) -> bool:
    """A single operation may return normally without reaching the handler."""
    if not isinstance(node, ast.Try) or node.orelse or node.finalbody:
        return False
    if len(node.handlers) != 1 or len(node.body) != 1 or not isinstance(node.body[0], ast.Expr):
        return False
    if not _is_test_operation(node.body[0].value):
        return False
    handler = node.handlers[0]
    return handler.type is not None and all(_handler_check(stmt) for stmt in handler.body)


_SELF_COMPARISON_METHODS = frozenset({
    "assertListEqual", "assertTupleEqual", "assertDictEqual", "assertSetEqual",
    "assertSequenceEqual", "assertCountEqual", "assertMultiLineEqual",
    "assertEqual", "assertIs", "assertGreaterEqual", "assertLessEqual",
})


def _reference_path(node: ast.AST) -> tuple[str, ...] | None:
    """A name or dotted attribute chain; never evaluate computed operands."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    return (node.id, *reversed(parts))


def _same_reference(left: ast.AST, right: ast.AST) -> bool:
    path = _reference_path(left)
    return path is not None and path == _reference_path(right)


def _self_comparison(expression: ast.AST) -> bool:
    return (isinstance(expression, ast.Compare) and len(expression.ops) == 1
            and isinstance(expression.ops[0], (ast.Eq, ast.Is, ast.LtE, ast.GtE))
            and _same_reference(expression.left, expression.comparators[0]))


def _assertion_arguments(call: ast.Call, arity: int) -> bool:
    """Require the positional operands, with at most one optional message."""
    if any(isinstance(arg, ast.Starred) for arg in call.args):
        return False
    if len(call.args) == arity + 1:
        return not call.keywords
    return (len(call.args) == arity and len(call.keywords) <= 1
            and all(kw.arg == "msg" for kw in call.keywords))


def _self_comparison_assertion(node: ast.AST) -> bool:
    """TST005: review direct non-strict comparisons of the same reference."""
    if isinstance(node, ast.Assert):
        return _self_comparison(node.test)
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    if not isinstance(func, ast.Attribute) or not isinstance(func.value, ast.Name):
        return False
    if func.value.id != "self":
        return False
    if func.attr == "assertTrue":
        operand = _unittest_truth_check_operand(node, "assertTrue")
        return operand is not None and _self_comparison(operand)
    return (func.attr in _SELF_COMPARISON_METHODS and _assertion_arguments(node, 2)
            and _same_reference(node.args[0], node.args[1]))


_CONDITIONAL_UNARY_ASSERTIONS = frozenset({
    "assertTrue", "assertFalse", "assertIsNone", "assertIsNotNone",
})
_CONDITIONAL_BINARY_ASSERTIONS = frozenset({
    "assertEqual", "assertNotEqual", "assertIs", "assertIsNot", "assertGreater",
    "assertGreaterEqual", "assertLess", "assertLessEqual", "assertIn", "assertNotIn",
    "assertIsInstance", "assertNotIsInstance", "assertListEqual", "assertTupleEqual",
    "assertDictEqual", "assertSetEqual", "assertSequenceEqual", "assertCountEqual",
})
_CONDITIONAL_ASSERTION_ARITIES = {
    **dict.fromkeys(_CONDITIONAL_UNARY_ASSERTIONS, 1),
    **dict.fromkeys(_CONDITIONAL_BINARY_ASSERTIONS, 2),
}


def _conditional_guard(node: ast.AST) -> bool:
    """Only simple reference guards, comparisons, or a disabled literal branch."""
    if _reference_path(node) is not None:
        return True
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return _reference_path(node.operand) is not None
    if isinstance(node, ast.Constant):
        return not bool(node.value)
    return isinstance(node, ast.Compare) and _reference_comparison(node)


def _reference_comparison(node: ast.Compare) -> bool:
    if len(node.ops) != 1:
        return False
    left, right = node.left, node.comparators[0]
    paths = (_reference_path(left), _reference_path(right))
    return (any(paths) and paths[0] != paths[1]
            and all(path is not None or isinstance(operand, ast.Constant)
                    for path, operand in zip(paths, (left, right))))


def _opposite_truth_check(left: ast.AST, right: ast.AST) -> bool:
    return (isinstance(left, ast.UnaryOp) and isinstance(left.op, ast.Not)
            and _same_reference(left.operand, right))


_OPPOSITE_COMPARISONS = {
    ast.Eq: ast.NotEq, ast.NotEq: ast.Eq, ast.Is: ast.IsNot, ast.IsNot: ast.Is,
    ast.In: ast.NotIn, ast.NotIn: ast.In,
    ast.Lt: ast.GtE, ast.GtE: ast.Lt, ast.Gt: ast.LtE, ast.LtE: ast.Gt,
}


def _opposite_comparison(left: ast.AST, right: ast.AST) -> bool:
    if not isinstance(left, ast.Compare) or not isinstance(right, ast.Compare):
        return False
    if len(left.ops) != 1 or len(right.ops) != 1:
        return False
    return (_OPPOSITE_COMPARISONS.get(type(left.ops[0])) is type(right.ops[0])
            and ast.dump(left.left) == ast.dump(right.left)
            and ast.dump(left.comparators[0]) == ast.dump(right.comparators[0]))


def _opposite_condition(guard: ast.AST, test: ast.AST) -> bool:
    """Exclude direct failure guards rather than inferring arbitrary logic."""
    return (_opposite_truth_check(guard, test) or _opposite_truth_check(test, guard)
            or _opposite_comparison(guard, test))


def _contains_reference(node: ast.AST) -> bool:
    return any(isinstance(part, ast.Name) for part in ast.walk(node))


def _direct_assertion_call(call: ast.Call) -> bool:
    """Recognize direct conventional assertions, not failure or context factories."""
    func = call.func
    if not isinstance(func, ast.Attribute) or _reference_path(func.value) is None:
        return False
    if func.attr in _MOCK_ASSERTIONS:
        return True
    if not isinstance(func.value, ast.Name) or func.value.id != "self":
        return False
    arity = _CONDITIONAL_ASSERTION_ARITIES.get(func.attr)
    if arity is None or not _assertion_arguments(call, arity):
        return False
    return any(_contains_reference(arg) for arg in call.args[:arity])


def _conditional_method_call(call: ast.Call, guard: ast.AST) -> bool:
    if not _direct_assertion_call(call):
        return False
    func = call.func
    return not (isinstance(func, ast.Attribute) and func.attr in {"assertTrue", "assertFalse"}
                and call.args and _truth_failure_guard(func.attr, call.args[0], guard))


def _truth_failure_guard(method: str, operand: ast.AST, guard: ast.AST) -> bool:
    if method == "assertTrue":
        return _opposite_condition(guard, operand)
    return method == "assertFalse" and ast.dump(guard) == ast.dump(operand)


def _conditional_check(statement: ast.stmt, guard: ast.AST) -> bool:
    if isinstance(statement, ast.Assert):
        test = statement.test
        return _contains_reference(test) and not _opposite_condition(guard, test)
    return (isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call)
            and _conditional_method_call(statement.value, guard))


def _setup_has_check(node: ast.AST) -> bool:
    """Avoid guessing when a setup expression already invokes a known check."""
    for part in ast.walk(node):
        if not isinstance(part, ast.Call):
            continue
        func = part.func
        if isinstance(func, (ast.Name, ast.Attribute)):
            name = func.id if isinstance(func, ast.Name) else func.attr
            if name in _CASE_ASSERTIONS or name in _MOCK_ASSERTIONS or name in {
                "fail", "raises", "skip", "skipTest", "xfail",
            }:
                return True
    return False


def _conditional_setup(statement: ast.stmt) -> bool:
    if isinstance(statement, ast.Assign):
        return (all(isinstance(target, ast.Name) for target in statement.targets)
                and not _setup_has_check(statement.value))
    if isinstance(statement, ast.AnnAssign):
        return (isinstance(statement.target, ast.Name) and statement.value is not None
                and not _setup_has_check(statement.value))
    return (isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Constant)
            and isinstance(statement.value.value, str))


def _conditional_only_test(function) -> bool:
    """TST006: a terminal if can bypass all recognized checks after simple setup."""
    last = function.body[-1]
    if not isinstance(last, ast.If) or last.orelse or not _conditional_guard(last.test):
        return False
    return (all(_conditional_setup(stmt) for stmt in function.body[:-1])
            and all(_conditional_check(stmt, last.test) for stmt in last.body))


_EARLY_RETURN_COMPARISONS: dict[str, type[ast.cmpop]] = {
    "assertEqual": ast.Eq, "assertNotEqual": ast.NotEq,
    "assertIs": ast.Is, "assertIsNot": ast.IsNot,
    "assertLess": ast.Lt, "assertLessEqual": ast.LtE,
    "assertGreater": ast.Gt, "assertGreaterEqual": ast.GtE,
    "assertIn": ast.In, "assertNotIn": ast.NotIn,
}


def _empty_return(statement: ast.stmt) -> bool:
    return (isinstance(statement, ast.Return)
            and (statement.value is None or isinstance(statement.value, ast.Constant)
                 and statement.value.value is None))


def _early_return_guard(node: ast.If) -> bool:
    if node.orelse or len(node.body) != 1 or not _empty_return(node.body[0]):
        return False
    truth = _literal_truth(node.test)
    return truth if truth is not None else _conditional_guard(node.test)


def _named_truth_arguments(call: ast.Call) -> bool:
    keywords = [kw.arg for kw in call.keywords]
    return (not call.args and len(keywords) == len(set(keywords))
            and set(keywords) in ({"expr"}, {"expr", "msg"}))


def _named_truth_assertion(call: ast.Call) -> bool:
    """Also recognize unittest truth checks with an unambiguous named expr."""
    func = call.func
    if not isinstance(func, ast.Attribute) or not isinstance(func.value, ast.Name):
        return False
    if func.value.id != "self" or func.attr not in {"assertTrue", "assertFalse"}:
        return False
    operand = _truth_operand(call)
    return (_named_truth_arguments(call) and operand is not None
            and _contains_reference(operand))


def _early_test_check(statement: ast.stmt) -> bool:
    if isinstance(statement, ast.Assert):
        return _contains_reference(statement.test)
    return (isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call)
            and (_direct_assertion_call(statement.value) or _named_truth_assertion(statement.value)))


def _unittest_comparison(method: str, args: list[ast.expr]) -> ast.Compare | None:
    """Represent only the conventional direct comparable-operand method shapes."""
    if method in {"assertIsNone", "assertIsNotNone"} and args:
        operator: ast.cmpop = ast.Is() if method == "assertIsNone" else ast.IsNot()
        return ast.Compare(left=args[0], ops=[operator], comparators=[ast.Constant(value=None)])
    operator_type = _EARLY_RETURN_COMPARISONS.get(method)
    if operator_type is not None and len(args) >= 2:
        return ast.Compare(left=args[0], ops=[operator_type()], comparators=[args[1]])
    return None


def _same_unittest_guard(guard: ast.expr, call: ast.Call) -> bool:
    func = call.func
    if not isinstance(func, ast.Attribute) or not isinstance(func.value, ast.Name):
        return False
    if func.value.id != "self":
        return False
    if func.attr in {"assertTrue", "assertFalse"}:
        operand = _truth_operand(call)
        return operand is not None and _same_truth_guard(guard, func.attr, operand)
    comparison = _unittest_comparison(func.attr, call.args)
    return comparison is not None and ast.dump(guard) == ast.dump(comparison)


def _same_truth_guard(guard: ast.expr, method: str, operand: ast.AST) -> bool:
    if method == "assertTrue":
        return ast.dump(guard) == ast.dump(operand)
    return _opposite_condition(guard, operand)


def _check_repeats_guard(guard: ast.expr, statement: ast.stmt) -> bool:
    """Avoid flagging an early-success branch followed by the same requirement."""
    if isinstance(statement, ast.Assert):
        return ast.dump(guard) == ast.dump(statement.test)
    return (isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call)
            and _same_unittest_guard(guard, statement.value))


def _early_return_suffix(guard: ast.expr, statements: list[ast.stmt]) -> bool:
    checks = []
    for stmt in statements:
        if _early_test_check(stmt):
            checks.append(stmt)
        elif not _conditional_setup(stmt):
            return False
    return bool(checks) and not (len(statements) == 1 and _check_repeats_guard(guard, checks[0]))


def _conditional_early_return(function) -> int | None:
    """TST007: first non-setup statement can silently exit before direct checks."""
    for index, statement in enumerate(function.body):
        if _conditional_setup(statement):
            continue
        if isinstance(statement, ast.If) and _early_return_guard(statement):
            if _early_return_suffix(statement.test, function.body[index + 1:]):
                return statement.lineno
        break
    return None


def _literal_truth_failure(call: ast.Call) -> bool:
    """Recognize explicit false unary unittest checks, without invoking them."""
    func = call.func
    if not isinstance(func, ast.Attribute) or _reference_path(func.value) != ("self",):
        return False
    if func.attr not in {"assertTrue", "assertFalse"}:
        return False
    if not (_assertion_arguments(call, 1) or _named_truth_arguments(call)):
        return False
    operand = _truth_operand(call)
    truth = _literal_truth(operand) if operand is not None else None
    return truth is not None and truth != (func.attr == "assertTrue")


def _swallowed_check(statement: ast.stmt) -> bool:
    if isinstance(statement, ast.Assert):
        return not constant_assertion(statement) and _literal_truth(statement.test) is not True
    if not isinstance(statement, ast.Expr) or not isinstance(statement.value, ast.Call):
        return False
    return _early_test_check(statement) or _literal_truth_failure(statement.value)


def _silent_assertion_handler(handler: ast.ExceptHandler) -> bool:
    """Only an explicit AssertionError catch with one silent terminator/no-op."""
    if handler.type is None or _reference_path(handler.type) not in {
        ("AssertionError",), ("builtins", "AssertionError"),
    }:
        return False
    if len(handler.body) != 1:
        return False
    statement = handler.body[0]
    return (isinstance(statement, ast.Pass) or _empty_return(statement)
            or isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Constant)
            and statement.value.value is Ellipsis)


def _assertion_only_suite(statements: list[ast.stmt]) -> bool:
    found_check = False
    for statement in statements:
        if _swallowed_check(statement):
            found_check = True
        elif not _conditional_setup(statement):
            return False
    return found_check


def _swallowed_assertion_handler(statement: ast.stmt) -> ast.ExceptHandler | None:
    """A simple try suite protects direct checks but silently absorbs failures."""
    if not isinstance(statement, ast.Try) or statement.orelse or statement.finalbody:
        return None
    if len(statement.handlers) != 1 or not _silent_assertion_handler(statement.handlers[0]):
        return None
    if not _assertion_only_suite(statement.body):
        return None
    return statement.handlers[0]


def _swallowed_assertion_violations(function):
    """TST008: report one finding per direct try with a silent assertion handler."""
    for statement in function.body:
        handler = _swallowed_assertion_handler(statement)
        if handler is not None:
            yield "swallowed_assertion", handler.lineno


def _nonempty_literal_container(node: ast.AST) -> bool:
    """A literal guaranteed nonempty if evaluation succeeds, even with unpacking."""
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return any(not isinstance(element, ast.Starred) for element in node.elts)
    if isinstance(node, ast.Dict):
        return any(key is not None for key in node.keys)
    return False


def _unittest_truth_check_operand(node: ast.AST, method: str) -> ast.AST | None:
    """A conventional self truth check with an unambiguous checked operand."""
    if not isinstance(node, ast.Call) or _reference_path(node.func) != ("self", method):
        return None
    if not (_assertion_arguments(node, 1) or _named_truth_arguments(node)):
        return None
    return _truth_operand(node)


def _truthy_container_assertion(node: ast.AST) -> bool:
    """TST009: a positive truth check of a guaranteed nonempty literal."""
    if isinstance(node, ast.Assert):
        return _nonempty_literal_container(node.test)
    operand = _unittest_truth_check_operand(node, "assertTrue")
    return operand is not None and _nonempty_literal_container(operand)


def _literal_has_truth(node: ast.AST, expected: bool) -> bool:
    return (_literal_truth(node) is expected
            or expected and _nonempty_literal_container(node))


def _literal_masked_condition(node: ast.AST, expected: bool) -> bool:
    """A direct OR/AND can satisfy the expected truth value via a literal."""
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        node = node.operand
        expected = not expected
    if not isinstance(node, ast.BoolOp):
        return False
    operator = ast.Or if expected else ast.And
    return (isinstance(node.op, operator)
            and any(_literal_has_truth(value, expected) for value in node.values))


def _masked_boolean_assertion(node: ast.AST) -> bool:
    """TST010: review checks masked by a direct truthy OR or falsey AND."""
    if isinstance(node, ast.Assert):
        return _literal_masked_condition(node.test, True)
    for method, expected in (("assertTrue", True), ("assertFalse", False)):
        operand = _unittest_truth_check_operand(node, method)
        if operand is not None:
            return _literal_masked_condition(operand, expected)
    return False


_TEST_NODE_CHECKS = (
    ("trivial_test", constant_assertion),
    ("uncalled_assertion", _uncalled_assertion),
    ("missing_exception", _discarded_exception_context),
    ("self_comparison", _self_comparison_assertion),
    ("truthy_container_test", _truthy_container_assertion),
    ("masked_boolean_test", _masked_boolean_assertion),
)


def test_function_violations(function):
    """TST001–TST010 findings for one test function."""
    body = list(local_nodes(function))
    for item in body:
        for key, check in _TEST_NODE_CHECKS:
            if check(item):
                yield key, item.lineno
                break
    yield from _test_suite_violations(function, body)
    yield from _swallowed_assertion_violations(function)


def _test_suite_violations(function, body):
    last = function.body[-1]
    if _unguarded_exception_test(last):
        yield "missing_exception", last.lineno
    if _conditional_only_test(function):
        yield "conditional_test", last.lineno
    early_return_line = _conditional_early_return(function)
    if early_return_line is not None:
        yield "early_return_test", early_return_line
    meaningful = any(isinstance(item, ast.Assert) and not constant_assertion(item) for item in body)
    if placeholder_body(function) and not meaningful:
        yield "empty_test", function.lineno


def test_quality_violations(tree, path, is_test_file):
    """Review placeholder tests, assertion usage and independent expectations."""
    if not is_test_file:
        return
    for node in ast.walk(tree):
        if isinstance(node, FUNCTIONS) and node.name.startswith("test_"):
            yield from test_function_violations(node)


BLOCKS = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith,
          ast.Try, ast.TryStar, ast.Match)


def nesting_depth(function):
    """Count nested blocks in one scope. Sibling elif arms share a depth."""
    pending = [(node, 0) for node in function.body]
    maximum = 0
    while pending:
        node, depth = pending.pop()
        if isinstance(node, SCOPE_BOUNDARIES):
            continue
        depth += int(isinstance(node, BLOCKS))
        maximum = max(maximum, depth)
        for child in ast.iter_child_nodes(node):
            sibling = (isinstance(node, ast.If) and isinstance(child, ast.If)
                       and node.orelse == [child] and child.col_offset == node.col_offset)
            pending.append((child, depth - int(sibling)))
    return maximum


def parameter_count(function, method):
    """Count named parameters, excluding only conventional bound receivers."""
    args = function.args
    positional = args.posonlyargs + args.args
    static = any(isinstance(d, ast.Name) and d.id == "staticmethod"
                 for d in function.decorator_list)
    receiver = method and not static and positional and positional[0].arg in {"self", "cls"}
    return len(positional) + len(args.kwonlyargs) - int(bool(receiver))


def interface_base(base):
    """Recognize conventional Protocol base spellings, including generic forms."""
    if isinstance(base, ast.Subscript):
        base = base.value
    return (isinstance(base, ast.Name) and base.id == "Protocol"
            or isinstance(base, ast.Attribute) and base.attr == "Protocol"
            and isinstance(base.value, ast.Name)
            and base.value.id in {"typing", "typing_extensions"})


def _self_members(method):
    """Direct self attributes used by an undecorated instance method."""
    positional = method.args.posonlyargs + method.args.args
    if method.decorator_list or not positional or positional[0].arg != "self":
        return set()
    return {node.attr for node in local_nodes(method)
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
            and node.value.id == "self"}


def member_groups(methods):
    """Connected components of undecorated methods sharing self members."""
    owners: dict[str, ast.AST] = {}
    links: dict[ast.AST, set[ast.AST]] = {}
    for method in methods:
        members = _self_members(method)
        if not members:
            continue
        links[method] = set()
        for name in members | {method.name}:
            other = owners.setdefault(name, method)
            links[method].add(other)
            links[other].add(method)
    unseen = set(links)
    while unseen:
        pending = [unseen.pop()]
        size = 0
        while pending:
            adjacent = links[pending.pop()] & unseen
            unseen.difference_update(adjacent)
            pending.extend(adjacent)
            size += 1
        yield size


def _direct_methods(cls):
    """Include async and private methods, but exclude nested functions."""
    return (node for node in cls.body if isinstance(node, FUNCTIONS))


def class_violations(cls):
    methods = [node for node in _direct_methods(cls) if not node.name.startswith("_")]
    if any(interface_base(base) for base in cls.bases):
        width = len({m.name for m in methods})
        if width > 7:
            yield "wide_protocol", cls.lineno, width
    elif len(methods) >= 4:
        groups = sum(size >= 2 for size in member_groups(methods))
        if groups >= 2:
            yield "cohesion", cls.lineno, groups


def maintainability_violations(tree, path, is_test_file):
    """Production-only design review signals, independent of the default gate."""
    if is_test_file:
        return
    methods = {item for cls in ast.walk(tree) if isinstance(cls, ast.ClassDef)
               for item in _direct_methods(cls)}
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            yield from class_violations(node)
        elif isinstance(node, FUNCTIONS):
            depth = nesting_depth(node)
            if depth > 4:
                yield "nesting", node.lineno, depth
            count = parameter_count(node, node in methods)
            if count > 7:
                yield "parameters", node.lineno, count


def dependency_construction_violations(tree, path, is_test_file):
    """SOL010: direct construction of selected clients inside conventional inner layers."""
    if not is_test_file and layer(PurePosixPath(path).parts[:-1]) in INNER_LAYERS:
        yield from client_construction_signals(tree)


# Independent checks; each yields (rule key, line) with an optional measurement. Add new checks here.
DESIGN_CHECKS = (layer_violations, size_violations, maintainability_violations,
                 override_violations, type_dispatch_violations, dependency_construction_violations,
                 reachability_violations, overwritten_assignment_violations, mutable_default_violations,
                 test_quality_violations)


def design_findings(tree, path, is_test_file):
    """All design-check (rule key, line) pairs for one file."""
    for check in DESIGN_CHECKS:
        for result in check(tree, path, is_test_file):
            yield result[0], result[1]
