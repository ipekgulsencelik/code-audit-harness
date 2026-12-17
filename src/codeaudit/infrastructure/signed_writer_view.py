"""Challenge-bound independent writer views; evidence only."""
from collections.abc import Callable
from dataclasses import asdict, dataclass
import json
import secrets

from ..application.failover_evidence import FailoverAssessment
from ..application.writer_view import assess_writer_views
from ..domain.trusted_time import TrustedClock
from ..domain.wal_continuity import WalCheckpoint
from ..domain.writer_epoch import WriterEpochRecord
from ..domain.writer_view import WriterView

_DOMAIN = b"codeaudit:writer-view:v1\x00"


@dataclass(frozen=True)
class SignedWriterView:
    """Detached Ed25519 signature over a complete bounded writer view."""

    view: WriterView
    signature: bytes

    def __post_init__(self) -> None:
        if type(self.view) is not WriterView:
            raise ValueError("Invalid writer view.")
        if type(self.signature) is not bytes or len(self.signature) != 64:
            raise ValueError("Invalid writer view signature.")


def writer_view_message(report: SignedWriterView, *, role: str, challenge: bytes) -> bytes:
    """Bind role, challenge, record, both endpoints, WAL and validity."""
    if (type(report) is not SignedWriterView or type(role) is not str
            or role not in ("controller", "witness")
            or type(challenge) is not bytes or len(challenge) != 32):
        raise ValueError("Invalid writer view message.")
    payload = json.dumps(
        {"role": role, "view": asdict(report.view)},
        sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode("ascii")
    return _DOMAIN + challenge + len(payload).to_bytes(4, "big") + payload


def _valid_key(key: object) -> bool:
    return type(key) is bytes and len(key) == 32


class SignedWriterViewVerifier:
    """Authenticate each view, then apply the existing evidence-only policy.

    The independently provisioned keys, bounded exchanges, current authority
    record and guarded clock are trusted inputs. Signers must actually obtain
    fresh independent observations after receiving the challenge. Distinct
    keys do not establish physical independence. This verifier cannot stop
    blocked callbacks, exclude unseen writers, enforce a physical fence or
    make an admission atomic with the epoch. No authorization is granted.
    """

    def __init__(
        self, *, controller_key: bytes, witness_key: bytes, clock: TrustedClock,
        controller: Callable[[bytes], SignedWriterView],
        witness: Callable[[bytes], SignedWriterView],
    ) -> None:
        if (not _valid_key(controller_key) or not _valid_key(witness_key)
                or controller_key == witness_key or controller is witness):
            raise ValueError("Independent writer view signers required.")
        self._controller_key = controller_key
        self._witness_key = witness_key
        self._clock = clock
        self._controller = controller
        self._witness = witness

    def assess(
        self, expected: WriterEpochRecord, checkpoint: WalCheckpoint,
    ) -> FailoverAssessment:
        if type(expected) is not WriterEpochRecord or type(checkpoint) is not WalCheckpoint:
            return FailoverAssessment(False, "writer-checkpoint-unverified")
        if expected.checkpoint != checkpoint.digest() or expected.topology.timeline != checkpoint.timeline:
            return FailoverAssessment(False, "writer-checkpoint-unbound")
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

            controller_key = Ed25519PublicKey.from_public_bytes(self._controller_key)
            witness_key = Ed25519PublicKey.from_public_bytes(self._witness_key)
            challenge = secrets.token_bytes(32)
            controller = self._controller(challenge)
            message = writer_view_message(controller, role="controller", challenge=challenge)
            controller_key.verify(controller.signature, message)
            witness = self._witness(challenge)
            message = writer_view_message(witness, role="witness", challenge=challenge)
            witness_key.verify(witness.signature, message)
            window = self._clock.read()
            return assess_writer_views(
                expected, checkpoint, window=window,
                controller=controller.view, witness=witness.view,
            )
        except Exception:
            return FailoverAssessment(False, "writer-signature-unverified")
