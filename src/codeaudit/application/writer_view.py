"""Conservative split-brain evidence screen; never authorizes a write."""
from ..domain.trusted_time import TrustedTimeWindow
from ..domain.wal_continuity import WalCheckpoint
from ..domain.writer_epoch import WriterEpochRecord
from ..domain.writer_view import WriterView
from .failover_evidence import FailoverAssessment


def _check_view(
    view: WriterView, expected: WriterEpochRecord,
    checkpoint: WalCheckpoint, window: TrustedTimeWindow,
) -> str | None:
    if view.record != expected:
        return "writer-authority-mismatch"
    if not window.within(not_before=view.not_before, expires_at=view.expires_at):
        return "writer-view-expired"
    topology = expected.topology
    if (view.primary.node, view.standby.node) != (topology.primary, topology.standby):
        return "writer-endpoint-mismatch"
    primary, standby = view.primary.sample, view.standby.sample
    if primary.in_recovery or not standby.in_recovery:
        return "writer-role-conflict"
    if (primary.system_identifier != checkpoint.system_identifier
            or standby.system_identifier != checkpoint.system_identifier):
        return "writer-cluster-mismatch"
    if (primary.checkpoint_timeline != topology.timeline
            or standby.checkpoint_timeline != topology.timeline
            or standby.receiver_timeline != topology.timeline):
        return "writer-timeline-mismatch"
    if (primary.flush_lsn < checkpoint.flush_lsn
            or standby.flush_lsn < checkpoint.flush_lsn
            or standby.replay_lsn is None or standby.replay_lsn < checkpoint.flush_lsn):
        return "writer-checkpoint-gap"
    return None


def assess_writer_views(
    expected: WriterEpochRecord, checkpoint: WalCheckpoint, *,
    window: TrustedTimeWindow | None, controller: WriterView | None,
    witness: WriterView | None,
) -> FailoverAssessment:
    """Require both reported views to match a protected current epoch and floor.

    The caller must independently provision endpoint identities, authenticate
    and freshly collect reports, read a linearizable authority, and obtain
    guarded time. LSN samples are not atomic and can differ above the floor.
    Even matching views cannot exclude a hidden writer, a later partition,
    stale authority, or a check-to-use race. No fencing or authorization.
    """
    if type(expected) is not WriterEpochRecord or type(checkpoint) is not WalCheckpoint:
        return FailoverAssessment(False, "writer-checkpoint-unverified")
    if expected.checkpoint != checkpoint.digest() or expected.topology.timeline != checkpoint.timeline:
        return FailoverAssessment(False, "writer-checkpoint-unbound")
    if type(window) is not TrustedTimeWindow:
        return FailoverAssessment(False, "writer-time-unavailable")
    if type(controller) is not WriterView or type(witness) is not WriterView:
        return FailoverAssessment(False, "writer-view-unavailable")
    for view in (controller, witness):
        reason = _check_view(view, expected, checkpoint, window)
        if reason is not None:
            return FailoverAssessment(False, reason)
    return FailoverAssessment(True, "writer-views-evidence-only")
