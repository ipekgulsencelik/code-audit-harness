"""Connect the Git audit use case to an injected committed-source reader."""
from functools import partial
from typing import Callable

from ..application.audit import GitAuditRequest
from ..application.git_audit import audit_git
from ..domain.ast_rules import RuleSet
from ..domain.models import Report
from .git_reader import GitReader


class LocalGitAudit:
    def __init__(self, rules: RuleSet, reader_factory: Callable[..., GitReader] = GitReader):
        self.rules = rules
        self.reader_factory = reader_factory

    def run(self, request: GitAuditRequest) -> Report:
        return audit_git(request.root, request.base, request.severity, request.design_checks,
                         partial(self.reader_factory, trust_owner=request.trust_owner),
                         request.allow_no_python_changes,
                         strategies=self.rules(request.design_checks))
