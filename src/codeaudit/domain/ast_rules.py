"""Independent AST rule strategies. No filesystem or process access."""
import ast
import re
from dataclasses import dataclass
from types import MappingProxyType
from typing import Callable, Iterable, Mapping, Protocol

from .models import Finding
from .rule_catalog import RULES, finding
from .design_rules import DESIGN_CHECKS


SECRET_NAME = re.compile(r"(?:^|_)(?:password|passwd|api_?key|access_?token|auth_?token|token|secret(?:_?key)?|client_?secret|private_?key)(?:$|_)", re.I)
# Whole-value placeholders, or placeholder words followed by a separator. A bare
# prefix (e.g. "test...") is not enough: "testing-live-key" is still reported.
PLACEHOLDER = re.compile(r"^(?:changeme|change_me|example|dummy|fake|test|testing|placeholder|"
                         r"(?:example|dummy|fake|test|placeholder)[_ .:-].*|your[_ -].*|"
                         r"replace[_ -].*|<.*>|\$\{.*\}|\*+|x{3,})$", re.I)
CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


def is_test(path: str) -> bool:
    """Whether a path is a conventionally named test file (``test_*.py`` or ``*_test.py``)."""
    name = path.rsplit("/", 1)[-1]
    return name.startswith("test_") or name.endswith("_test.py")


def dotted(node: ast.AST) -> str:
    """Dotted name of a ``Name``/``Attribute`` chain, or ``""`` for anything else."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = dotted(node.value)
        return f"{prefix}.{node.attr}" if prefix else ""
    return ""


def imports(tree: ast.AST) -> dict[str, str]:
    """Map local import names to the fully qualified names they bind.

    Relative and star imports are not resolved.
    """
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
    """Dotted name of ``node`` with its first segment resolved through import aliases."""
    name = dotted(node)
    head, sep, tail = name.partition(".")
    return aliases.get(head, head) + (sep + tail if sep else "")


def literal_bool(node: ast.Call, key: str, value: bool) -> bool:
    """Whether keyword ``key`` is set to the literal ``True`` or ``False`` given by ``value``."""
    return any(k.arg == key and isinstance(k.value, ast.Constant) and k.value.value is value for k in node.keywords)


def literal_truthy(node: ast.Call, key: str) -> bool:
    """Keyword set to a truthy literal, e.g. shell=True or shell=1."""
    return any(k.arg == key and isinstance(k.value, ast.Constant) and bool(k.value.value)
               for k in node.keywords)


def literal_falsy(node: ast.Call, key: str) -> bool:
    """Keyword set to a falsy literal other than None, e.g. verify=False or verify=0."""
    return any(k.arg == key and isinstance(k.value, ast.Constant) and k.value.value is not None
               and not k.value.value for k in node.keywords)


def unsafe_sql(node: ast.AST) -> bool:
    """Whether an SQL argument is built inline by f-string, ``+``, ``%`` or ``.format()``."""
    return (isinstance(node, ast.JoinedStr) or
            isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)) or
            isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format")


def secret_name(name: str) -> bool:
    """Whether an identifier (snake_case or camelCase) names a credential."""
    return bool(SECRET_NAME.search(CAMEL_BOUNDARY.sub("_", name)))


def secret_value(value: ast.AST | None) -> bool:
    """Whether a node is a string literal of 6+ characters that is not a placeholder."""
    return (isinstance(value, ast.Constant) and isinstance(value.value, str)
            and len(value.value.strip()) >= 6 and not PLACEHOLDER.fullmatch(value.value.strip()))


def credential(target: ast.AST, value: ast.AST | None) -> bool:
    """Whether an assignment target and value form a hard-coded credential.

    Tuple and list assignments are matched element by element.
    """
    if isinstance(target, (ast.Tuple, ast.List)) and isinstance(value, (ast.Tuple, ast.List)):
        return (len(target.elts) == len(value.elts)
                and any(credential(t, v) for t, v in zip(target.elts, value.elts)))
    name = dotted(target).rsplit(".", 1)[-1]
    return bool(name and secret_name(name) and secret_value(value))



@dataclass(frozen=True)
class RuleContext:
    """Per-file input shared by every rule: the parsed tree, path, aliases and test flag."""
    tree: ast.AST
    path: str
    aliases: Mapping[str, str]
    is_test_file: bool


class RuleStrategy(Protocol):
    """A rule set member: turns one file's context into findings, with no I/O."""
    def evaluate(self, context: RuleContext) -> tuple[Finding, ...]:
        """Return the findings for one file."""
        ...


@dataclass(frozen=True)
class NodeRule:
    """A rule that reports every AST node for which ``predicate`` is true."""
    key: str
    predicate: Callable[[ast.AST, RuleContext], bool]

    def evaluate(self, context: RuleContext) -> tuple[Finding, ...]:
        """Walk the tree and report each matching node at its line."""
        return tuple(finding(self.key, context.path, getattr(node, "lineno", 1))
                     for node in ast.walk(context.tree) if self.predicate(node, context))


NodePredicate = Callable[[ast.AST, RuleContext], bool]
_NODE_RULES: list[NodeRule] = []


def node_rule(key: str) -> Callable[[NodePredicate], NodePredicate]:
    """Register a node predicate as a built-in rule under its catalog key.

    Adding a rule needs only its ``RULES`` entry and a decorated predicate;
    ``DEFAULT_STRATEGIES`` is derived from the registrations.
    """
    if key not in RULES:
        raise ValueError(f"Rule key {key!r} has no catalog entry.")
    if any(rule.key == key for rule in _NODE_RULES):
        raise ValueError(f"Rule key {key!r} is already registered.")

    def register(predicate: NodePredicate) -> NodePredicate:
        """Append the predicate to the built-in registry and return it unchanged."""
        _NODE_RULES.append(NodeRule(key, predicate))
        return predicate
    return register


@node_rule("dynamic")
def dynamic(node, context):
    """SEC001: ``eval``/``exec`` calls, including through ``builtins`` or an alias."""
    return isinstance(node, ast.Call) and resolve(node.func, context.aliases) in {
        "eval", "exec", "builtins.eval", "builtins.exec"}


# Functions that always run their command through a shell.
ALWAYS_SHELL = frozenset({
    "os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput",
    "asyncio.create_subprocess_shell", "commands.getoutput", "commands.getstatusoutput",
})
SHELL_OPTIONAL = frozenset({
    "subprocess.run", "subprocess.Popen", "subprocess.call",
    "subprocess.check_call", "subprocess.check_output",
})


@node_rule("shell")
def shell(node, context):
    """SEC002: always-shell calls, or subprocess calls with a truthy literal ``shell``."""
    if not isinstance(node, ast.Call):
        return False
    name = resolve(node.func, context.aliases)
    return name in ALWAYS_SHELL or (name in SHELL_OPTIONAL and literal_truthy(node, "shell"))


UNSAFE_DESERIALIZERS = frozenset({
    "pickle.load", "pickle.loads", "pickle.Unpickler", "_pickle.load", "_pickle.loads",
    "_pickle.Unpickler", "cPickle.load", "cPickle.loads", "dill.load", "dill.loads",
    "dill.Unpickler", "cloudpickle.load", "cloudpickle.loads", "marshal.load", "marshal.loads",
    "shelve.open", "jsonpickle.decode", "pandas.read_pickle",
    "yaml.unsafe_load", "yaml.unsafe_load_all", "yaml.full_load", "yaml.full_load_all",
})
UNSAFE_YAML_LOADERS = frozenset({
    "yaml.Loader", "yaml.UnsafeLoader", "yaml.FullLoader",
    "yaml.CLoader", "yaml.CUnsafeLoader", "yaml.CFullLoader",
})


def yaml_loader(node: ast.Call) -> ast.AST | None:
    """The ``Loader`` argument of a ``yaml.load`` call, by keyword or position."""
    for keyword in node.keywords:
        if keyword.arg == "Loader":
            return keyword.value
    return node.args[1] if len(node.args) > 1 else None


@node_rule("pickle")
def pickle_call(node, context):
    """SEC003: unsafe deserializers, and ``yaml.load`` with an unsafe loader."""
    if not isinstance(node, ast.Call):
        return False
    name = resolve(node.func, context.aliases)
    if name in UNSAFE_DESERIALIZERS:
        return True
    if name in {"yaml.load", "yaml.load_all"}:
        loader = yaml_loader(node)
        return loader is not None and resolve(loader, context.aliases) in UNSAFE_YAML_LOADERS
    return False


# HTTP client calls that accept verify=...; matched on the attribute name so that
# session/client instances (``session.get(url, verify=False)``) are covered too.
HTTP_VERIFY_CALLS = frozenset({
    "get", "post", "put", "patch", "delete", "head", "options", "request", "send",
    "stream", "Session", "Client", "AsyncClient",
})


@node_rule("tls")
def tls(node, context):
    """SEC004: certificate or hostname verification disabled by call or assignment."""
    if isinstance(node, ast.Assign):
        return any(tls_assignment(target, node.value, context) for target in node.targets)
    if not isinstance(node, ast.Call):
        return False
    name = resolve(node.func, context.aliases)
    if name == "ssl._create_unverified_context":
        return True
    if not literal_falsy(node, "verify"):
        return False
    attr = node.func.attr if isinstance(node.func, ast.Attribute) else name.rsplit(".", 1)[-1]
    return name.startswith(("requests.", "httpx.")) or attr in HTTP_VERIFY_CALLS


def tls_assignment(target, value, context):
    """``ctx.verify_mode = ssl.CERT_NONE``, ``ctx.check_hostname = False``, ``session.verify = False``."""
    if not isinstance(target, ast.Attribute):
        return False
    if target.attr == "verify_mode":
        return resolve(value, context.aliases) == "ssl.CERT_NONE"
    return (target.attr in {"check_hostname", "verify"} and isinstance(value, ast.Constant)
            and value.value is False)


@node_rule("sql")
def sql(node, context):
    """SEC006: ``execute``-style calls whose first argument is built inline."""
    return (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr in {"execute", "executemany", "executescript"}
            and bool(node.args) and unsafe_sql(node.args[0]))


@node_rule("secret")
def secret(node, context):
    """SEC005: credential literals in assignments, keyword arguments and dict literals."""
    if isinstance(node, ast.Assign):
        return any(credential(target, node.value) for target in node.targets)
    if isinstance(node, ast.AnnAssign):
        return credential(node.target, node.value)
    if isinstance(node, ast.Call):
        # connect(password="...") and dict(api_key="...")
        return any(k.arg and secret_name(k.arg) and secret_value(k.value) for k in node.keywords)
    if isinstance(node, ast.Dict):
        # {"password": "..."}
        return any(isinstance(k, ast.Constant) and isinstance(k.value, str)
                   and secret_name(k.value) and secret_value(v)
                   for k, v in zip(node.keys, node.values))
    return False


@node_rule("except")
def swallowed_exception(node, context):
    """REL001: a bare or ``Exception``/``BaseException`` handler with only ``pass``/``...``."""
    if not isinstance(node, ast.ExceptHandler):
        return False
    broad = node.type is None or resolve(node.type, context.aliases) in {
        "Exception", "BaseException", "builtins.Exception", "builtins.BaseException"}
    return broad and all(isinstance(s, ast.Pass) or
                         isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant)
                         and s.value.value is Ellipsis for s in node.body)


@node_rule("assert")
def runtime_assert(node, context):
    """REL002: an ``assert`` statement outside a test file."""
    return isinstance(node, ast.Assert) and not context.is_test_file


DesignCheck = Callable[[ast.AST, str, bool], Iterable[tuple[str, int]]]


@dataclass(frozen=True)
class DesignCheckRule:
    """Adapts one design check (yielding rule keys and lines) to a RuleStrategy."""
    check: DesignCheck

    def evaluate(self, context: RuleContext) -> tuple[Finding, ...]:
        """Run the wrapped design check and convert its (key, line) pairs to findings."""
        return tuple(finding(key, context.path, line)
                     for key, line in self.check(context.tree, context.path, context.is_test_file))


DESIGN_STRATEGIES: tuple[RuleStrategy, ...] = tuple(DesignCheckRule(check) for check in DESIGN_CHECKS)


@dataclass(frozen=True)
class DesignStrategy:
    """All opt-in design checks as one strategy (kept for compatibility)."""
    def evaluate(self, context: RuleContext) -> tuple[Finding, ...]:
        """Run every opt-in design check."""
        return tuple(f for strategy in DESIGN_STRATEGIES for f in strategy.evaluate(context))


# Built-in rules in registration order, frozen once every predicate is defined.
DEFAULT_STRATEGIES: tuple[RuleStrategy, ...] = tuple(_NODE_RULES)


def default_strategies(design_checks: bool = False) -> tuple[RuleStrategy, ...]:
    """The built-in rule set, plus the opt-in design checks when requested."""
    return DEFAULT_STRATEGIES + (DESIGN_STRATEGIES if design_checks else ())


RuleSet = Callable[[bool], tuple[RuleStrategy, ...]]


def analyze_ast(source: str, path: str, strategies: tuple[RuleStrategy, ...]) -> list[Finding]:
    """Parse and compile ``source`` (never execute it) and run every strategy.

    A syntax error yields a single PY001 finding. Findings are de-duplicated
    and sorted by line and rule.
    """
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
