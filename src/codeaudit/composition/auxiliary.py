"""Wire Git and pinned-inventory audits independently of snapshot engines."""
from ..domain.ast_rules import default_strategies
from ..domain.ports import ProcessRunner
from ..infrastructure.advisories import read_pins
from ..infrastructure.dependency_audit_adapter import PinnedDependencyAudit
from ..infrastructure.git_audit_adapter import LocalGitAudit
from ..infrastructure.git_reader import GitReader


def default_git_audit() -> LocalGitAudit:
    """Audit committed Git trees with the production reader."""
    return LocalGitAudit(default_strategies, GitReader)


def default_dependency_audit(runner: ProcessRunner) -> PinnedDependencyAudit:
    """Audit pinned inventories with the supplied advisory process runner."""
    return PinnedDependencyAudit(runner, read_pins)
