"""Compatibility API for the original static AST analyzer."""
from .domain.models import Finding
from .domain.rule_catalog import RULES, Rule, finding
from .domain.ast_rules import (
    SECRET_NAME, PLACEHOLDER, is_test, dotted, imports, resolve, literal_bool,
    unsafe_sql, credential, RuleStrategy, DEFAULT_STRATEGIES, DesignStrategy, analyze_ast,
)

__all__ = [
    "RULES", "Rule", "finding", "SECRET_NAME", "PLACEHOLDER", "is_test", "dotted",
    "imports", "resolve", "literal_bool", "unsafe_sql", "credential", "analyze",
]


def analyze(source: str, path: str, design_checks: bool = False,
            *, extra_strategies: tuple[RuleStrategy, ...] = ()) -> list[Finding]:
    strategies = DEFAULT_STRATEGIES + ((DesignStrategy(),) if design_checks else ())
    return analyze_ast(source, path, strategies + extra_strategies)
