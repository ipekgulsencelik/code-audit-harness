"""Engine orchestration depends only on domain contracts."""
from dataclasses import replace
from typing import Iterable

from ..domain.models import Finding, Report, Severity, ordered
from ..domain.ports import AuditContext, AuditEngine, EngineError


# Evidence sources that are not selectable engines; their names stay reserved
# so an engine can never overwrite their status.
RESERVED_ENGINE_NAMES = frozenset({"builtin", "module-graph", "pip-audit"})


class EngineRegistry:
    """Named verification engines; names are unique and not reserved."""
    def __init__(self, engines: Iterable[AuditEngine]):
        self._engines: dict[str, AuditEngine] = {}
        for engine in engines:
            if not engine.name or engine.name in self._engines or engine.name in RESERVED_ENGINE_NAMES:
                raise ValueError("Invalid or duplicate engine name.")
            self._engines[engine.name] = engine

    @property
    def names(self) -> tuple[str, ...]:
        """Registered engine names in registration order."""
        return tuple(self._engines)

    def get(self, name: str) -> AuditEngine:
        """The engine called ``name``; raises ValueError if unknown."""
        try:
            return self._engines[name]
        except KeyError:
            raise ValueError("Unknown verification engine.") from None


def _valid_finding(value: object, context: AuditContext) -> bool:
    """Check one normalized finding against its permitted snapshot."""
    return (isinstance(value, Finding)
            and isinstance(value.path, str) and value.path in context.files
            and isinstance(value.severity, Severity)
            and isinstance(value.rule, str) and bool(value.rule)
            and isinstance(value.message, str) and isinstance(value.remediation, str)
            and type(value.line) is int and value.line >= 1)


def run_verification(report: Report, context: AuditContext,
                     registry: EngineRegistry, selected: tuple[str, ...]) -> Report:
    """Run the selected engines and merge their validated findings into ``report``.

    An engine that fails or returns invalid evidence is marked incomplete.
    """
    engines = [registry.get(name) for name in dict.fromkeys(selected)]
    statuses = dict(report.engine_status)
    statuses.setdefault("builtin", "incomplete" if report.errors else "completed")
    findings = list(report.findings)
    errors = list(report.errors)
    for engine in engines:
        try:
            result = engine.analyze(context)
            if not isinstance(result, tuple) or any(not _valid_finding(f, context) for f in result):
                raise EngineError("Invalid normalized evidence.")
            findings.extend(result)
            statuses[engine.name] = "completed"
        except Exception:
            # Substitutable engines: an engine that raises anything, not only
            # EngineError, yields INCOMPLETE instead of crashing the audit.
            statuses[engine.name] = "incomplete"
            errors.append(f"{engine.name}: unavailable, failed or returned invalid evidence.")
    return replace(report, findings=ordered(findings), errors=tuple(sorted(errors)),
                   engine_status=tuple(statuses.items()))
