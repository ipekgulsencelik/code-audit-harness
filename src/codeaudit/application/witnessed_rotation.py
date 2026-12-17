"""Witness-first publication, intentionally not a distributed transaction.

A partially committed rotation may block snapshot loading until an operator
reconciles the two independent stores. No automatic retry or rollback.
"""
from ..domain.trust_anchor import MAX_GENERATION, TrustAnchor
from ..domain.trust_witness import TrustAnchorPublisher, TrustAnchorSource


def publish_witnessed_rotation(
    previous: TrustAnchor, proposed: TrustAnchor, *,
    authority: TrustAnchorSource, witness: TrustAnchorSource,
    authority_publisher: TrustAnchorPublisher,
    witness_publisher: TrustAnchorPublisher,
) -> bool:
    """Acknowledge only matching successors after two confirmed writes.

    Trusted provisioning must stage reviewed snapshot bytes before publication.
    Sources and publishers must be independently deployed, bound to their
    intended stores, and use current primary reads. The object-identity checks
    below are only wiring guardrails, not proof of independence.
    """
    if (type(previous) is not TrustAnchor or type(proposed) is not TrustAnchor
            or previous.generation >= MAX_GENERATION
            or proposed.generation != previous.generation + 1
            or proposed.digest == previous.digest
            or authority is witness or authority_publisher is witness_publisher):
        return False
    try:
        current = authority.current()
        observed = witness.current()
        if (type(current) is not TrustAnchor or type(observed) is not TrustAnchor
                or current != previous or observed != previous):
            return False
        if witness_publisher.append(previous, proposed) is not True:
            return False
        observed = witness.current()
        if type(observed) is not TrustAnchor or observed != proposed:
            return False
        if authority_publisher.append(previous, proposed) is not True:
            return False
        current = authority.current()
        observed = witness.current()
        return (type(current) is TrustAnchor and type(observed) is TrustAnchor
                and current == proposed and observed == proposed)
    except Exception:
        return False
