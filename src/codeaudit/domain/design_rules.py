"""Opt-in, syntactic design and test-quality heuristics; not a SOLID proof."""
import ast
from pathlib import PurePosixPath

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
    return next((part for part in parts if part in LAYER_RANK), None)


def imports_in(node, path):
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


def constant_assertion(node):
    if isinstance(node, ast.Assert):
        test = node.test
        if isinstance(test, ast.Constant):
            return bool(test.value)
        if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.Eq):
            right = test.comparators[0]
            return (isinstance(test.left, ast.Constant) and isinstance(right, ast.Constant)
                    and test.left.value == right.value)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        if node.func.attr == "assertTrue" and len(node.args) == 1:
            return isinstance(node.args[0], ast.Constant) and bool(node.args[0].value)
        if node.func.attr == "assertEqual" and len(node.args) == 2:
            left, right = node.args
            return (isinstance(left, ast.Constant) and isinstance(right, ast.Constant)
                    and left.value == right.value)
    return False


def design_findings(tree, path, is_test_file):
    source_layer = layer(PurePosixPath(path).parts[:-1])
    for node in ast.walk(tree):
        if source_layer in {"domain", "application"} and not is_test_file:
            for target in imports_in(node, path):
                target_layer = layer(target)
                if ((target_layer is not None and LAYER_RANK[target_layer] > LAYER_RANK[source_layer])
                        or (source_layer == "domain" and target and target[0] in FRAMEWORKS)):
                    yield "layer", node.lineno
                    break
        if not isinstance(node, FUNCTIONS):
            continue
        if not is_test_file:
            if complexity(node) > 10:
                yield "complexity", node.lineno
            if node.end_lineno is not None and node.end_lineno - node.lineno + 1 > 80:
                yield "length", node.lineno
            continue
        if not node.name.startswith("test_"):
            continue
        body = list(local_nodes(node))
        for item in body:
            if constant_assertion(item):
                yield "trivial_test", item.lineno
        meaningful = any(isinstance(item, ast.Assert) and not constant_assertion(item)
                         for item in body)
        # Detect only empty/literal-only bodies as definite placeholders. Do not
        # assume every test without an assert is invalid (raises, helpers, smoke tests).
        empty = all(isinstance(item, ast.Pass) or
                    isinstance(item, ast.Expr) and isinstance(item.value, ast.Constant)
                    or isinstance(item, ast.Return) and
                    (item.value is None or isinstance(item.value, ast.Constant))
                    for item in node.body)
        if empty and not meaningful:
            yield "empty_test", node.lineno
