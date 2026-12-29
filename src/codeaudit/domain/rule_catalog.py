"""Stable built-in rule metadata."""
from dataclasses import dataclass
from .models import Finding, Severity


@dataclass(frozen=True)
class Rule:
    """Public metadata of a built-in rule: stable ID, severity, message and fix."""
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
    "nesting": Rule("DES003", Severity.MEDIUM, "Control flow exceeds four nested blocks.",
                    "Consider guard clauses or extracting a named operation."),
    "parameters": Rule("DEBT001", Severity.LOW, "Signature has more than seven named parameters.",
                       "Review call sites for related inputs that change together."),
    "cohesion": Rule("SOL001", Severity.LOW, "Multiple public method groups use separate self members.",
                     "Check whether these groups have different reasons to change before splitting the class."),
    "wide_protocol": Rule("SOL002", Severity.LOW, "Protocol declares more than seven public methods.",
                          "Review which methods each client uses and consider smaller role-specific protocols."),
    "override_required_keywords": Rule("SOL003", Severity.LOW, "Override adds required keyword-only parameters.",
                                       "Review base-class call compatibility and preserve accepted calls."),
    "override_positional_capacity": Rule("SOL004", Severity.LOW, "Override accepts fewer positional arguments.",
                                         "Exercise the base method's longest valid positional call on the subtype; preserve positional capacity or use a separate interface."),
    "override_keyword_capacity": Rule("SOL005", Severity.LOW, "Override accepts fewer keyword argument names.",
                                      "Exercise base-method calls using named arguments on the subtype; preserve accepted names or use a separate interface."),
    "override_required_arity": Rule("SOL006", Severity.LOW, "Override increases required positional call constraints.",
                                    "Exercise a minimal valid base-method call on the subtype; preserve required arity and positional-only compatibility."),
    "override_parameter_types": Rule("SOL007", Severity.LOW, "Override narrows recognized input type annotations.",
                                     "Review parameter contravariance and preserve the base method's accepted input types."),
    "override_return_type": Rule("SOL008", Severity.LOW, "Override changes return annotation incompatibly.",
                                 "Review return covariance; preserve the base return contract and rerun type checks."),
    "type_dispatch": Rule("SOL009", Severity.LOW, "Type-dispatch chain branches on at least three distinct type names.",
                          "Review whether new types require edits to this dispatcher; consider an extensible registry or polymorphic interface."),
    "concrete_dependency": Rule("SOL010", Severity.LOW, "Inner layer directly constructs a recognized infrastructure client.",
                                "Review injecting a port or factory from the composition root instead of creating the concrete client here."),
    "unreachable_suffix": Rule("INT001", Severity.MEDIUM, "Statement follows an unconditional terminator in the same suite.",
                               "Review the intended control flow; move required work before the terminator or remove unreachable statements after testing."),
    "overwritten_literal": Rule("INT002", Severity.LOW, "Consecutive literal assignments overwrite a local name before an intervening read.",
                                "Review whether the first assignment is intended; remove a redundant store only after checking observable behavior and tests."),
    "mutable_default": Rule("INT003", Severity.MEDIUM, "Function has a mutable literal or comprehension as a default argument.",
                            "Review whether sharing state across calls is intentional; otherwise initialize a fresh value inside the function."),
    "trivial_test": Rule("TST001", Severity.MEDIUM, "Constant assertion is always true.", "Assert an observable result or behavior instead."),
    "empty_test": Rule("TST002", Severity.HIGH, "Test body contains only placeholders or literal returns.", "Implement an independent behavioral check or explicitly mark the test skipped."),
    "uncalled_assertion": Rule("TST003", Severity.MEDIUM, "Test references an assertion method without calling it.",
                               "Call the assertion method with the expected arguments and verify that the test can fail."),
    "missing_exception": Rule("TST004", Severity.MEDIUM, "Test may pass when the expected exception is not raised.",
                              "Wrap the operation in with pytest.raises(...) or with self.assertRaises(...) to require the exception."),
    "self_comparison": Rule("TST005", Severity.MEDIUM, "Test compares the same reference on both sides of an assertion.",
                            "Compare the observed result with an independent expected value or document an intentional reflexivity check."),
    "conditional_test": Rule("TST006", Severity.MEDIUM, "Test may finish without reaching assertions in its final conditional branch.",
                             "Require the intended precondition or verify both outcomes so the expected behavior cannot be silently skipped."),
    "early_return_test": Rule("TST007", Severity.MEDIUM, "Test may return successfully before reaching its assertions.",
                            "Assert the required precondition or explicitly skip or verify the early-return outcome."),
    "swallowed_assertion": Rule("TST008", Severity.MEDIUM, "Test may silently suppress an assertion failure in an AssertionError handler.",
                               "Let unexpected assertion failures propagate; use an explicit exception expectation for operations intended to raise."),
    "truthy_container_test": Rule("TST009", Severity.MEDIUM, "Test truth-checks a nonempty container literal rather than its contents.",
                                  "Assert the actual condition separately; for assert messages use assert condition, message without a surrounding tuple."),
    "masked_boolean_test": Rule("TST010", Severity.MEDIUM, "Test truth check may be satisfied by a literal operand that masks its intended condition.",
                                "Remove the truthy OR or falsey AND operand and assert the actual expected behavior; use the assertion message argument for diagnostics."),
    "tests": Rule("QA001", Severity.HIGH, "No conventionally named Python test files found.", "Add tests or configure an independent test gate."),
}

def finding(key: str, path: str, line: int = 1) -> Finding:
    """Build a finding for catalog ``key`` at ``path``; lines below 1 become 1."""
    rule = RULES[key]
    return Finding(rule.code, rule.severity, path, max(1, line), rule.message, rule.remediation)
