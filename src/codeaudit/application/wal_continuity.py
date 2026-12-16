"""Conservative consistency check for a quiesced direct failover."""
from .failover_evidence import FailoverAssessment
from ..domain.trust_anchor import MAX_GENERATION
from ..domain.wal_continuity import WalCheckpoint, WalRecoveryObservation
from ..domain.writer_epoch import WriterEpochRecord


def assess_wal_continuity(
    previous: WriterEpochRecord, proposed: WriterEpochRecord, *,
    before: WalCheckpoint, after: WalCheckpoint,
    observation: WalRecoveryObservation | None,
) -> FailoverAssessment:
    """Compare supplied evidence; never infer ancestry from LSN ordering alone.

    This initial policy requires an unchanged, independently reconciled
    inventory while admission is disabled. Additional claims require a
    separate reconciliation procedure, not a relaxed equality check.
    The caller must independently authenticate history, positions and
    inventory. No PostgreSQL operation or authority transition is performed.
    """
    if (type(previous) is not WriterEpochRecord or type(proposed) is not WriterEpochRecord
            or type(before) is not WalCheckpoint or type(after) is not WalCheckpoint
            or type(observation) is not WalRecoveryObservation):
        return FailoverAssessment(False, "wal-evidence-unavailable")
    old, new = previous.topology, proposed.topology
    if (old.namespace != new.namespace or old.epoch >= MAX_GENERATION
            or new.epoch != old.epoch + 1 or new.timeline <= old.timeline
            or new.primary != old.standby or new.standby == old.primary):
        return FailoverAssessment(False, "invalid-wal-transition")
    if (previous.checkpoint != before.digest() or proposed.checkpoint != after.digest()
            or observation.previous != previous or observation.proposed != proposed):
        return FailoverAssessment(False, "wal-checkpoint-unbound")
    if (before.system_identifier != after.system_identifier
            or observation.system_identifier != before.system_identifier
            or before.timeline != old.timeline or after.timeline != new.timeline
            or observation.parent_timeline != old.timeline
            or observation.child_timeline != new.timeline):
        return FailoverAssessment(False, "wal-lineage-mismatch")
    if not (before.flush_lsn <= observation.candidate_replay_lsn
            == observation.fork_lsn <= after.flush_lsn):
        return FailoverAssessment(False, "wal-fork-or-replay-gap")
    if min(observation.primary_flush_lsn, observation.standby_flush_lsn) < after.flush_lsn:
        return FailoverAssessment(False, "wal-durability-gap")
    if not before.claims_digest == after.claims_digest == observation.claims_digest:
        return FailoverAssessment(False, "wal-claims-mismatch")
    return FailoverAssessment(True, "wal-continuity-evidence-only")
