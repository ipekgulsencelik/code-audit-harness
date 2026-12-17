"""Conservative physical-fence evidence screen, without executing fencing."""
from ..domain.fence_evidence import FenceObservation, FencePlan
from ..domain.trusted_time import TrustedTimeWindow
from .failover_evidence import FailoverAssessment


def assess_fence_evidence(
    expected: FencePlan, *, window: TrustedTimeWindow | None,
    controller: FenceObservation | None, witness: FenceObservation | None,
) -> FailoverAssessment:
    """Require both reports of all isolation controls for the exact pinned hold.

    The trusted caller must establish a unique current hold, an independently
    authenticated resource mapping, guarded time and fresh independent
    observations of out-of-band controls. Connectivity loss, process exit
    and role change alone are insufficient. A report does not prove a fence
    exists or will remain effective. No automatic release, promotion,
    reservation, admission or execution is performed.
    """
    if type(expected) is not FencePlan:
        return FailoverAssessment(False, "fence-plan-unverified")
    if type(window) is not TrustedTimeWindow:
        return FailoverAssessment(False, "fence-time-unavailable")
    if type(controller) is not FenceObservation or type(witness) is not FenceObservation:
        return FailoverAssessment(False, "fence-observation-unavailable")
    for observation in (controller, witness):
        if observation.plan != expected:
            return FailoverAssessment(False, "fence-plan-mismatch")
        if not window.within(not_before=observation.not_before, expires_at=observation.expires_at):
            return FailoverAssessment(False, "fence-observation-expired")
        if not all(observation.controls()):
            return FailoverAssessment(False, "fence-controls-unconfirmed")
    return FailoverAssessment(True, "fence-evidence-only")
