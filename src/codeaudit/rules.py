"""Conservative AST heuristics; not a data-flow analyzer."""
import ast
import re
from dataclasses import dataclass
from .models import Finding, Severity
from .design import design_findings


@dataclass(frozen=True)
class Rule:
    code: str
    severity: Severity
    message: str
    remediation: str


RULES = {
    "dynamic": Rule("SEC001", Severity.HIGH, "Dynamic code execution (eval/exec).", "Remove dynamic execution; use explicit parsing or dispatch."),
    "shell": Rule("SEC002", Severity.HIGH, "Subprocess uses a shell or os.system.", "Pass a fixed argument vector with shell=False; validate inputs."),
    "pickle": Rule("SEC003", Severity.HIGH, "Potentially unsafe deserialization.", "Use a data-only format or strictly trusted inputs."),
    "tls": Rule("SEC004", Severity.HIGH, "TLS certificate verification explicitly disabled.", "Enable certificate verification and configure trusted CAs."),
    "secret": Rule("SEC005", Severity.HIGH, "Potential hard-coded credential.", "Use environment configuration or a secrets manager; rotate if exposed."),
    "sql": Rule("SEC006", Severity.HIGH, "SQL execution receives a dynamically constructed string.", "Use parameterized queries; allowlist dynamic identifiers."),
    "except": Rule("REL001", Severity.MEDIUM, "Broad exception handler silently suppresses errors.", "Catch expected exceptions and handle or log them safely."),
    "assert": Rule("REL002", Severity.MEDIUM, "Assertion used outside a recognized test file.", "Use explicit validation for runtime checks; assertions can be disabled."),
    "syntax": Rule("PY001", Severity.HIGH, "Python syntax error.", "Correct the syntax and rerun the audit."),
    "layer": Rule("ARC001", Severity.HIGH, "Conventional layer imports an outer layer or a domain framework.", "Check the intended architecture and invert the dependency if appropriate."),
    "complexity": Rule("DES001", Severity.MEDIUM, "Estimated cyclomatic complexity exceeds 10.", "Consider simplifying the function and adding focused tests."),
    "length": Rule("DES002", Severity.MEDIUM, "Function spans more than 80 source lines.", "Review cohesion and split responsibilities where useful."),
    "trivial_test": Rule("TST001", Severity.MEDIUM, "Constant assertion is always true.", "Assert an observable result or behavior instead."),
    "empty_test": Rule("TST002", Severity.HIGH, "Test body contains only placeholders or literal returns.", "Implement an independent behavioral check or explicitly mark the test skipped."),
    "tests": Rule("QA001", Severity.HIGH, "No conventionally named Python test files found.", "Add tests or configure an independent test gate."),
}

SECRET_NAME = re.compile(r"(?:^|_)(?:password|passwd|api_?key|access_?token|auth_?token|secret(?:_?key)?|client_?secret|private_?key)(?:$|_)", re.I)
PLACEHOLDER = re.compile(r"^(?:changeme|change_me|example.*|dummy.*|fake.*|test.*|your[_ -].*|placeholder.*|replace[_ -].*|<.*>|\$\{.*\}|\*+)$", re.I)


def is_test(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    return name.startswith("test_") or name.endswith("_test.py")


def finding(key: str, path: str, line: int = 1) -> Finding:
    rule = RULES[key]
    return Finding(rule.code, rule.severity, path, max(1, line), rule.message, rule.remediation)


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


def resolve(node: ast.AST, aliases: dict[str, str]) -> str:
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


def analyze(source: str, path: str, design_checks: bool = False) -> list[Finding]:
    try:
        tree = ast.parse(source, filename=path)
        compile(tree, path, "exec", dont_inherit=True)  # Validate scope syntax; never execute.
    except SyntaxError as exc:
        return [finding("syntax", path, exc.lineno or 1)]
    aliases = imports(tree)
    output: list[Finding] = []
    def emit(key: str, node: ast.AST) -> None:
        output.append(finding(key, path, getattr(node, "lineno", 1)))

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = resolve(node.func, aliases)
            if name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
                emit("dynamic", node)
            if name == "os.system" or (name in {"subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_call", "subprocess.check_output"} and literal_bool(node, "shell", True)):
                emit("shell", node)
            if name in {"pickle.load", "pickle.loads", "_pickle.load", "_pickle.loads", "dill.load", "dill.loads", "yaml.unsafe_load", "yaml.unsafe_load_all"}:
                emit("pickle", node)
            if (name.startswith(("requests.", "httpx.")) or name in {"ssl._create_unverified_context"}) and (literal_bool(node, "verify", False) or name == "ssl._create_unverified_context"):
                emit("tls", node)
            if isinstance(node.func, ast.Attribute) and node.func.attr in {"execute", "executemany", "executescript"} and node.args and unsafe_sql(node.args[0]):
                emit("sql", node)
        elif isinstance(node, ast.Assign):
            if any(credential(target, node.value) for target in node.targets):
                emit("secret", node)
        elif isinstance(node, ast.AnnAssign) and credential(node.target, node.value):
            emit("secret", node)
        elif isinstance(node, ast.ExceptHandler):
            broad = node.type is None or resolve(node.type, aliases) in {"Exception", "BaseException", "builtins.Exception", "builtins.BaseException"}
            if broad and all(isinstance(s, ast.Pass) or isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant) and s.value.value is Ellipsis for s in node.body):
                emit("except", node)
        elif isinstance(node, ast.Assert) and not is_test(path):
            emit("assert", node)
    if design_checks:
        output.extend(finding(key, path, line) for key, line in design_findings(tree, path, is_test(path)))
    return sorted(set(output), key=lambda f: (f.line, f.rule))
