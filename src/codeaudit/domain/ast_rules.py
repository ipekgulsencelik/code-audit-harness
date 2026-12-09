"""Independent AST rule strategies. No filesystem or process access."""
import ast
import re
from dataclasses import dataclass
from types import MappingProxyType
from typing import Callable, Mapping, Protocol

from .models import Finding, Severity
from .rule_catalog import finding
from .design_rules import design_findings


SECRET_NAME = re.compile(r"(?:^|_)(?:password|passwd|api_?key|access_?token|auth_?token|secret(?:_?key)?|client_?secret|private_?key)(?:$|_)", re.I)
PLACEHOLDER = re.compile(r"^(?:changeme|change_me|example.*|dummy.*|fake.*|test.*|your[_ -].*|placeholder.*|replace[_ -].*|<.*>|\$\{.*\}|\*+)$", re.I)


def is_test(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    return name.startswith("test_") or name.endswith("_test.py")


def dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = dotted(node.value)
        return f"{prefix}.{node.attr}" if prefix else ""
    return ""


def imports(tree: ast.AST) -> dict[str, str]:
    result = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                result[local] = alias.name if alias.asname else local
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for alias in node.names:
                if alias.name != "*":
                    result[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    return result


def resolve(node: ast.AST, aliases: Mapping[str, str]) -> str:
    name = dotted(node)
    head, sep, tail = name.partition(".")
    return aliases.get(head, head) + (sep + tail if sep else "")


def literal_bool(node: ast.Call, key: str, value: bool) -> bool:
    return any(k.arg == key and isinstance(k.value, ast.Constant) and k.value.value is value for k in node.keywords)


def unsafe_sql(node: ast.AST) -> bool:
    return (isinstance(node, ast.JoinedStr) or
            isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)) or
            isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format")


def credential(target: ast.AST, value: ast.AST | None) -> bool:
    name = dotted(target).rsplit(".", 1)[-1]
    return bool(SECRET_NAME.search(name) and isinstance(value, ast.Constant) and
                isinstance(value.value, str) and len(value.value.strip()) >= 6 and
                not PLACEHOLDER.fullmatch(value.value.strip()))



@dataclass(frozen=True)
class RuleContext:
    tree: ast.AST
    path: str
    aliases: Mapping[str, str]
    is_test_file: bool


class RuleStrategy(Protocol):
    def evaluate(self, context: RuleContext) -> tuple[Finding, ...]:
        ...


@dataclass(frozen=True)
class NodeRule:
    key: str
    predicate: Callable[[ast.AST, RuleContext], bool]

    def evaluate(self, context: RuleContext) -> tuple[Finding, ...]:
        return tuple(finding(self.key, context.path, getattr(node, "lineno", 1))
                     for node in ast.walk(context.tree) if self.predicate(node, context))


def dynamic(node, context):
    return isinstance(node, ast.Call) and resolve(node.func, context.aliases) in {
        "eval", "exec", "builtins.eval", "builtins.exec"}


def shell(node, context):
    if not isinstance(node, ast.Call):
        return False
    name = resolve(node.func, context.aliases)
    return name == "os.system" or (name in {
        "subprocess.run", "subprocess.Popen", "subprocess.call",
        "subprocess.check_call", "subprocess.check_output"} and literal_bool(node, "shell", True))


def pickle_call(node, context):
    return isinstance(node, ast.Call) and resolve(node.func, context.aliases) in {
        "pickle.load", "pickle.loads", "_pickle.load", "_pickle.loads", "dill.load",
        "dill.loads", "yaml.unsafe_load", "yaml.unsafe_load_all"}


def tls(node, context):
    if not isinstance(node, ast.Call):
        return False
    name = resolve(node.func, context.aliases)
    return name == "ssl._create_unverified_context" or (
        name.startswith(("requests.", "httpx.")) and literal_bool(node, "verify", False))


def sql(node, context):
    return (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr in {"execute", "executemany", "executescript"}
            and bool(node.args) and unsafe_sql(node.args[0]))


def secret(node, context):
    if isinstance(node, ast.Assign):
        return any(credential(target, node.value) for target in node.targets)
    return isinstance(node, ast.AnnAssign) and credential(node.target, node.value)


def swallowed_exception(node, context):
    if not isinstance(node, ast.ExceptHandler):
        return False
    broad = node.type is None or resolve(node.type, context.aliases) in {
        "Exception", "BaseException", "builtins.Exception", "builtins.BaseException"}
    return broad and all(isinstance(s, ast.Pass) or
                         isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant)
                         and s.value.value is Ellipsis for s in node.body)


def runtime_assert(node, context):
    return isinstance(node, ast.Assert) and not context.is_test_file


@dataclass(frozen=True)
class DesignStrategy:
    def evaluate(self, context: RuleContext) -> tuple[Finding, ...]:
        return tuple(finding(key, context.path, line)
                     for key, line in design_findings(context.tree, context.path, context.is_test_file))


DEFAULT_STRATEGIES: tuple[RuleStrategy, ...] = (
    NodeRule("dynamic", dynamic), NodeRule("shell", shell),
    NodeRule("pickle", pickle_call), NodeRule("tls", tls),
    NodeRule("sql", sql), NodeRule("secret", secret),
    NodeRule("except", swallowed_exception), NodeRule("assert", runtime_assert),
)


def analyze_ast(source: str, path: str, strategies: tuple[RuleStrategy, ...]) -> list[Finding]:
    try:
        tree = ast.parse(source, filename=path)
        compile(tree, path, "exec", dont_inherit=True)
    except SyntaxError as exc:
        return [finding("syntax", path, exc.lineno or 1)]
    context = RuleContext(tree, path, MappingProxyType(imports(tree)), is_test(path))
    output: list[Finding] = []
    for strategy in strategies:
        output.extend(strategy.evaluate(context))
    return sorted(set(output), key=lambda f: (f.line, f.rule))
