"""Wire directory source and snapshot analysis with trusted policy evidence."""
from ..application.directory_audit import DirectoryAuditRunner
from ..application.verification import EngineRegistry
from ..domain.ast_rules import default_strategies
from ..infrastructure.audit_adapters import LocalDirectoryAudit
from ..infrastructure.graph_policy import load_policy_evidence
from ..infrastructure.snapshot import temporary_snapshot
from ..infrastructure.source_provider import FilesystemSourceProvider


def default_directory_audit(registry: EngineRegistry) -> LocalDirectoryAudit:
    """Provide the directory pipeline with production source and policy adapters."""
    runner = DirectoryAuditRunner(registry, default_strategies, temporary_snapshot,
                                  FilesystemSourceProvider)
    return LocalDirectoryAudit(runner, load_policy_evidence)
