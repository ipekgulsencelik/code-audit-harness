"""Independent AST rule strategies. No filesystem or process access."""
import ast
import re
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import Callable, Iterable, Mapping, Protocol

from .alias_scopes import index_aliases
from .models import Finding
from .rule_catalog import RULES, finding
from .design_rules import DESIGN_CHECKS, local_nodes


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


def literal_str_arg(node: ast.Call, index: int) -> str | None:
    """Positional argument ``index`` of a call when it is a string literal."""
    if len(node.args) > index:
        arg = node.args[index]
        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
            return arg.value
    return None


def dynamic_name(node: ast.Call, aliases: Mapping[str, str] | None = None) -> str:
    """Dotted name produced by a literal dynamic lookup, or ``""``.

    ``getattr(os, "system")`` gives ``os.system``; ``__import__("os")`` gives
    ``os`` (the top-level package, as ``__import__`` returns it); and
    ``importlib.import_module("os.path")`` gives ``os.path``.
    """
    func = dotted(node.func) if aliases is None else resolve(node.func, aliases)
    if func in {"getattr", "builtins.getattr"} and len(node.args) in (2, 3):
        prefix = dotted(node.args[0]) if aliases is None else resolve(node.args[0], aliases)
        attr = literal_str_arg(node, 1)
        return f"{prefix}.{attr}" if prefix and attr and attr.isidentifier() else ""
    return _imported_module(func, literal_str_arg(node, 0))


def _imported_module(func: str, module: str | None) -> str:
    """Keep the distinct return conventions of the two import functions."""
    if not module or not all(part.isidentifier() for part in module.split(".")):
        return ""
    if func in {"__import__", "builtins.__import__"}:
        return module.split(".")[0]
    if func == "importlib.import_module":
        return module
    return ""


def dotted(node: ast.AST) -> str:
    """Dotted name of a ``Name``/``Attribute`` chain, or ``""`` for anything else.

    Literal dynamic lookups (``getattr``, ``__import__``,
    ``importlib.import_module``) inside the chain are resolved too.
    """
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = dotted(node.value)
        return f"{prefix}.{node.attr}" if prefix else ""
    if isinstance(node, ast.Call):
        return dynamic_name(node)
    return ""


def imports(tree: ast.AST) -> dict[str, str]:
    """Return the module-scope alias view (not a flattened file-wide map)."""
    root, _ = index_aliases(tree, STAR_RESOLVABLE)
    return dict(root)


def resolve(node: ast.AST, aliases: Mapping[str, str]) -> str:
    """Resolve a dotted name or a literal dynamic lookup in one scope."""
    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        prefix = resolve(node.value, aliases)
        return f"{prefix}.{node.attr}" if prefix else ""
    if isinstance(node, ast.Call):
        return dynamic_name(node, aliases)
    return ""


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
    if (isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant)
            and isinstance(target.slice.value, str)):
        # os.environ["API_KEY"] = "..." and settings["password"] = "..."
        name = target.slice.value
    else:
        name = dotted(target).rsplit(".", 1)[-1]
    return bool(name and secret_name(name) and secret_value(value))



@dataclass(frozen=True)
class RuleContext:
    """Per-file input shared by every rule: the parsed tree, path, aliases and test flag."""
    tree: ast.AST
    path: str
    aliases: Mapping[str, str]
    is_test_file: bool
    node_aliases: Mapping[ast.AST, Mapping[str, str]] | None = None

    def aliases_for(self, node: ast.AST) -> Mapping[str, str]:
        """Return the lexical alias view for an AST node."""
        return self.aliases if self.node_aliases is None else self.node_aliases.get(node, self.aliases)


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


_EXTRA_RULES: list[RuleStrategy] = []


def builtin_strategy(strategy: RuleStrategy) -> RuleStrategy:
    """Register a whole-file built-in strategy (for checks that need scope context)."""
    _EXTRA_RULES.append(strategy)
    return strategy


@node_rule("dynamic")
def dynamic(node, context):
    """SEC001: ``eval``/``exec`` calls, including through ``builtins`` or an alias."""
    return isinstance(node, ast.Call) and resolve(node.func, context.aliases_for(node.func)) in {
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
    name = resolve(node.func, context.aliases_for(node.func))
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
    name = resolve(node.func, context.aliases_for(node.func))
    if name in UNSAFE_DESERIALIZERS:
        return True
    if name in {"yaml.load", "yaml.load_all"}:
        loader = yaml_loader(node)
        return loader is not None and resolve(loader, context.aliases_for(loader)) in UNSAFE_YAML_LOADERS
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
    name = resolve(node.func, context.aliases_for(node.func))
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
        return resolve(value, context.aliases_for(value)) == "ssl.CERT_NONE"
    return (target.attr in {"check_hostname", "verify"} and isinstance(value, ast.Constant)
            and value.value is False)


SQL_CALLS = frozenset({"execute", "executemany", "executescript"})


def _query_argument(node: ast.AST) -> ast.expr | None:
    """The first positional query for either form of the SQL rule."""
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr in SQL_CALLS and node.args):
        return node.args[0]
    return None


@node_rule("sql")
def sql(node, context):
    """SEC006: execute-style calls whose first argument is built inline."""
    query = _query_argument(node)
    return query is not None and unsafe_sql(query)


def _format_with_arguments(node: ast.AST) -> bool:
    return (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr == "format" and bool(node.args or node.keywords))


def interpolated(node: ast.AST) -> bool:
    """Whether an expression builds a string from a non-literal value.

    Unlike ``unsafe_sql``, constant-only concatenation (``"a" + "b"``) does not
    count, so splitting a fixed query over several lines is not reported.
    """
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(part, ast.FormattedValue) for part in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        # Recurse only into compound string expressions. Other non-literals
        # (including an argument-free call) count when used as operands.
        for side in (node.left, node.right):
            if isinstance(side, (ast.JoinedStr, ast.BinOp)):
                if interpolated(side):
                    return True
            elif not isinstance(side, ast.Constant):
                return True
        return False
    return _format_with_arguments(node)


def _query_targets(node: ast.AST) -> Iterable[ast.expr]:
    """Select assignment targets while preserving augmented assignment semantics."""
    if isinstance(node, ast.Assign) and interpolated(node.value):
        return node.targets
    if isinstance(node, ast.AnnAssign) and node.value is not None and interpolated(node.value):
        return (node.target,)
    if (isinstance(node, ast.AugAssign) and isinstance(node.op, (ast.Add, ast.Mod))
            and not isinstance(node.value, ast.Constant)):
        return (node.target,)
    return ()


def tainted_names(scope: ast.AST) -> set[str]:
    """Local names that a scope assigns an interpolated string to."""
    return {target.id for node in local_nodes(scope) for target in _query_targets(node)
            if isinstance(target, ast.Name)}


@dataclass(frozen=True)
class SqlVariableRule:
    """SEC006 for queries built in a local variable first.

    ``query = f"... {x}"`` followed by ``cursor.execute(query)`` in the same
    function (or at module level) is reported at the call. Names passed in
    from elsewhere, and queries assembled only from literals, are not.
    """
    key: str = "sql"

    def evaluate(self, context: RuleContext) -> tuple[Finding, ...]:
        """Report execute-style calls whose first argument is a tainted local name."""
        output = []
        scopes = [context.tree, *(n for n in ast.walk(context.tree)
                                  if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)))]
        for scope in scopes:
            tainted = tainted_names(scope)
            if not tainted:
                continue
            for node in local_nodes(scope):
                query = _query_argument(node)
                if isinstance(query, ast.Name) and query.id in tainted:
                    output.append(finding(self.key, context.path, node.lineno))
        return tuple(output)


builtin_strategy(SqlVariableRule())


ENV_SETTERS = frozenset({"os.putenv", "os.environ.setdefault"})


def _secret_argument(call: ast.Call, context: RuleContext) -> bool:
    if resolve(call.func, context.aliases_for(call.func)) in ENV_SETTERS and len(call.args) == 2:
        name = literal_str_arg(call, 0)
        if name and secret_name(name) and secret_value(call.args[1]):
            return True
    return any(k.arg and secret_name(k.arg) and secret_value(k.value) for k in call.keywords)


def _secret_entry(key: ast.expr | None, value: ast.expr) -> bool:
    return (isinstance(key, ast.Constant) and isinstance(key.value, str)
            and secret_name(key.value) and secret_value(value))


@node_rule("secret")
def secret(node, context):
    """SEC005: credential literals in assignments, keyword arguments and dict literals."""
    if isinstance(node, ast.Assign):
        return any(credential(target, node.value) for target in node.targets)
    if isinstance(node, ast.AnnAssign):
        return credential(node.target, node.value)
    if isinstance(node, ast.Call):
        return _secret_argument(node, context)
    if isinstance(node, ast.Dict):
        return any(_secret_entry(k, v) for k, v in zip(node.keys, node.values))
    return False


BROAD_EXCEPTIONS = frozenset({"Exception", "BaseException", "builtins.Exception", "builtins.BaseException"})


@node_rule("except")
def swallowed_exception(node, context):
    """REL001: a bare or ``Exception``/``BaseException`` handler with only ``pass``/``...``."""
    if not isinstance(node, ast.ExceptHandler):
        return False
    if node.type is None:
        broad = True
    else:
        handled = node.type.elts if isinstance(node.type, ast.Tuple) else [node.type]
        broad = any(resolve(t, context.aliases_for(t)) in BROAD_EXCEPTIONS for t in handled)
    return broad and all(isinstance(s, ast.Pass) or
                         isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant)
                         and s.value.value is Ellipsis for s in node.body)


@node_rule("assert")
def runtime_assert(node, context):
    """REL002: an ``assert`` statement outside a test file."""
    return isinstance(node, ast.Assert) and not context.is_test_file


DesignSignal = tuple[str, int] | tuple[str, int, int]
DesignCheck = Callable[[ast.AST, str, bool], Iterable[DesignSignal]]

# Only numeric measurements are interpolated. Never quote source or identifiers.
_GUIDANCE = {
    "complexity": "Estimated complexity {n}. Test both outcomes of the most branched decision, "
                  "then extract that decision into a small predicate and rerun the tests.",
    "length": "This function spans {n} lines. Find a contiguous step with one output, "
              "extract it and check that side effects still occur in the same order.",
    "nesting": "Depth {n}. Try a guard clause for the outermost rejection path. "
               "Check early returns still run required cleanup.",
    "parameters": "{n} named parameters. Compare two call sites for arguments passed together. "
                  "Consider a parameter object for those inputs and preserve existing defaults.",
    "cohesion": "{n} separate groups of at least two methods. Review change history for each group. "
                "If they change independently, delegate one group behind the existing API.",
    "override_required_keywords": "{n} additional required keyword-only parameters. "
                                  "Exercise a valid base-class call on the subtype; preserve "
                                  "the existing call contract or introduce a separate interface.",
    "override_parameter_types": "{n} incompatible input annotations. Review parameter contravariance "
                                "and exercise valid base-method inputs on the subtype; rerun type checks.",
    "type_dispatch": "{n} distinct type names in one dispatch chain. Review how another type would be added; "
                     "consider a registry or polymorphic interface if extension is frequent.",
    "mutable_default": "{n} mutable default arguments evaluated when the function is defined. "
                       "Exercise repeated calls; if shared state is unintended, initialize fresh values inside the function.",
    "wide_protocol": "{n} public methods. List methods used by each caller. "
                     "Try a smaller protocol for the narrowest caller and rerun type checks.",
}


def _design_finding(signal: DesignSignal, path: str) -> Finding:
    item = finding(signal[0], path, signal[1])
    if len(signal) == 3 and signal[0] in _GUIDANCE:
        return replace(item, remediation=_GUIDANCE[signal[0]].format(n=signal[2]))
    return item


@dataclass(frozen=True)
class DesignCheckRule:
    """Adapts one design check (yielding rule keys and lines) to a RuleStrategy."""
    check: DesignCheck

    def evaluate(self, context: RuleContext) -> tuple[Finding, ...]:
        """Run the wrapped design check and convert its signals to findings."""
        return tuple(_design_finding(signal, context.path)
                     for signal in self.check(context.tree, context.path, context.is_test_file))


DESIGN_STRATEGIES: tuple[RuleStrategy, ...] = tuple(DesignCheckRule(check) for check in DESIGN_CHECKS)


@dataclass(frozen=True)
class DesignStrategy:
    """All opt-in design checks as one strategy (kept for compatibility)."""
    def evaluate(self, context: RuleContext) -> tuple[Finding, ...]:
        """Run every opt-in design check."""
        return tuple(f for strategy in DESIGN_STRATEGIES for f in strategy.evaluate(context))


# Built-in rules in registration order, frozen once every predicate is defined.
DEFAULT_STRATEGIES: tuple[RuleStrategy, ...] = (*_NODE_RULES, *_EXTRA_RULES)

# Fully qualified names the built-in rules look for; ``from module import *``
# binds the public ones among them (see ``imports``).
STAR_RESOLVABLE = frozenset({
    *ALWAYS_SHELL, *SHELL_OPTIONAL, *UNSAFE_DESERIALIZERS, *UNSAFE_YAML_LOADERS,
    "yaml.load", "yaml.load_all", "ssl.CERT_NONE", "builtins.eval", "builtins.exec",
})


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
    root_aliases, node_aliases = index_aliases(tree, STAR_RESOLVABLE)
    context = RuleContext(tree, path, root_aliases, is_test(path), MappingProxyType(node_aliases))
    output: list[Finding] = []
    for strategy in strategies:
        output.extend(strategy.evaluate(context))
    return sorted(set(output), key=lambda f: (f.line, f.rule))
