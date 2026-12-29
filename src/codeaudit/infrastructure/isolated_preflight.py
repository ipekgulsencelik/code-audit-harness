"""Compose registered approval, private staging and read-only prerequisites.

This dry run deliberately does not create/start containers, reserve or consume
an approval, retain source or hand off a materialized directory. The worker,
clock, registry and inspector must originate outside the audited target.
"""
import hashlib
from pathlib import Path
import re

from ..domain.isolated_preflight import (
    PreflightAssessment, PreflightInputs, PreflightObservation, PreflightStatus,
    ReadOnlyInspector,
)
from .bundle_materialization import PreparedBundles, prepare_bundles, verify_prepared
from .docker_preflight import inspect_prerequisites
from .registered_approval import assess_registered_approval


def _approval_matches(inputs: PreflightInputs) -> bool:
    try:
        return assess_registered_approval(
            inputs.manifest, store=inputs.store, now=inputs.now, candidate=inputs.request,
            target=inputs.target, suite=inputs.suite,
        ).approval_matched is True
    except Exception:
        return False


def _reported_image(evidence: object) -> str:
    """Require the exact dry-run prerequisite evidence contract."""
    if type(evidence) is not dict or set(evidence) != {
            "status", "image_id", "execution_performed", "runtime_verified", "quality_gate_passed"}:
        raise ValueError("Unexpected prerequisite evidence fields.")
    if (evidence["status"] != "prerequisites-reported"
            or any(evidence[key] is not False for key in
                   ("execution_performed", "runtime_verified", "quality_gate_passed"))):
        raise ValueError("Unexpected prerequisite evidence status.")
    image = evidence["image_id"]
    if type(image) is not str or re.fullmatch(r"sha256:[0-9a-f]{64}", image) is None:
        raise ValueError("Missing exact local image identity.")
    return image


def _observe_staged(inputs: PreflightInputs, prepared: PreparedBundles,
                    inspector: ReadOnlyInspector) -> PreflightAssessment:
    try:
        image = _reported_image(inspect_prerequisites(inputs.request.policy, inspector))
    except Exception:
        return PreflightAssessment(PreflightStatus.PREREQUISITES_UNAVAILABLE)
    try:
        # Recheck all bytes and metadata after inspection; no staged path is
        # ever supplied to the inspector or retained in a returned observation.
        verify_prepared(prepared, inputs.request, inputs.target, inputs.suite)
    except Exception:
        return PreflightAssessment(PreflightStatus.STAGING_UNVERIFIED)
    return PreflightAssessment(
        PreflightStatus.REPORTED,
        PreflightObservation(inputs.request, "sha256:" + hashlib.sha256(inputs.manifest).hexdigest(),
                             image),
    )


def _staging_absent(root: Path) -> bool:
    """A failed lstat only confirms absence when it is specifically ENOENT."""
    try:
        root.lstat()
    except FileNotFoundError:
        return True
    except OSError:
        return False
    return False


def _stage_and_observe(inputs: PreflightInputs,
                       inspector: ReadOnlyInspector) -> PreflightAssessment:
    root: Path | None = None
    try:
        with prepare_bundles(inputs.request, inputs.target, inputs.suite) as prepared:
            root = prepared.root
            outcome = _observe_staged(inputs, prepared, inspector)
    except Exception:
        # Entry can fail after writing files but before exposing the root.
        # In that case even the absence of a staging directory is unconfirmed.
        return PreflightAssessment(PreflightStatus.CLEANUP_UNVERIFIED)
    # Return no positive observation until the staging context has exited and
    # the exact staging root is confirmed absent on the trusted worker.
    if root is None or not _staging_absent(root):
        return PreflightAssessment(PreflightStatus.CLEANUP_UNVERIFIED)
    return outcome


def assess_isolated_preflight(
    inputs: PreflightInputs, *, inspector: ReadOnlyInspector,
    trusted_disposable_worker: bool = False,
) -> PreflightAssessment:
    """Opt-in dry run; no execution, no live mount and no approval consumption."""
    if trusted_disposable_worker is not True:
        return PreflightAssessment(PreflightStatus.WORKER_UNTRUSTED)
    if type(inputs) is not PreflightInputs or not _approval_matches(inputs):
        return PreflightAssessment(PreflightStatus.APPROVAL_UNMATCHED)
    return _stage_and_observe(inputs, inspector)
