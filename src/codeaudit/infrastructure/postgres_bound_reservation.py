"""Single-database reservation evidence, not runtime authorization.

Only for the unified authority schema. Never use as an additional replay
namespace or as a fallback to the existing replay authority.
"""
from collections.abc import Callable
import re

from ..domain.trust_anchor import TrustAnchor
from ..domain.trusted_time import TrustedTimeWindow
from .postgres_replay_authority import ReservationConnection

_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_RESERVE = (
    "SELECT manifest_digest, trust_digest, trust_generation "
    "FROM codeaudit_trust.reserve_bound("
    "%s::text, %s::text, %s::bigint, %s::bigint, %s::bigint, %s::bigint, %s::bigint)"
)


class PostgresBoundReservation:
    """Reserve once against an exact current trust anchor in one transaction."""

    def __init__(self, connect: Callable[[], ReservationConnection]) -> None:
        self._connect = connect

    def reserve(
        self, digest: str, *, anchor: TrustAnchor, window: TrustedTimeWindow,
    ) -> bool:
        """True confirms a bound claim, not time authenticity or admission.

        Caller must independently validate the signature, witness and time.
        An uncertain result may have consumed the claim; never retry or release.
        """
        if (type(digest) is not str or _DIGEST.fullmatch(digest) is None
                or type(anchor) is not TrustAnchor or type(window) is not TrustedTimeWindow
                or not window.within(not_before=anchor.not_before, expires_at=anchor.expires_at)):
            return False
        try:
            connection = self._connect()
            try:
                if connection.autocommit is not False:
                    return False
                try:
                    cursor = connection.cursor()
                    try:
                        cursor.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
                        cursor.execute("SET LOCAL synchronous_commit = 'on'")
                        cursor.execute("SET LOCAL statement_timeout = '3000ms'")
                        cursor.execute("SET LOCAL lock_timeout = '1000ms'")
                        cursor.execute(_RESERVE, (
                            digest, anchor.digest, str(anchor.generation),
                            str(anchor.not_before), str(anchor.expires_at),
                            str(window.earliest), str(window.latest),
                        ))
                        row = cursor.fetchone()
                    finally:
                        cursor.close()
                    if type(row) is not tuple or row != (
                        digest, anchor.digest, str(anchor.generation),
                    ):
                        connection.rollback()
                        return False
                    connection.commit()
                    return True
                except Exception:
                    connection.rollback()
                    return False
            finally:
                connection.close()
        except Exception:
            return False
