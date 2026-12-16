"""Authenticated time response verifier with injected trusted transport.

This is a versioned application protocol, not an implementation of NTS or
Roughtime. The time service must sign its actual UTC uncertainty interval
after receiving the challenge, using a dedicated independently pinned key.
"""
from collections.abc import Callable
import secrets
from time import monotonic_ns

from ..domain.trusted_time import TrustedTimeWindow

_NONCE_BYTES = 32
_BODY_BYTES = 48
_SIGNATURE_BYTES = 64
_NS = 1_000_000_000
_MAX_ELAPSED_NS = 2 * _NS
_DOMAIN = b"codeaudit:trusted-time:v1\x00"


def time_signature_message(body: bytes) -> bytes:
    """Fixed-width nonce and two unsigned big-endian Unix-second bounds."""
    if type(body) is not bytes or len(body) != _BODY_BYTES:
        raise ValueError("Invalid time response body.")
    return _DOMAIN + body


class SignedTimeSource:
    """Verify one fresh challenge response, with no cached fallback.

    The transport must enforce a hard deadline and response size limit.
    Local monotonic time must be trusted; verification cannot interrupt
    a blocked transport or prove that the signer reports accurate UTC.
    """

    def __init__(
        self, exchange: Callable[[bytes], bytes], *, public_key: bytes,
        monotonic: Callable[[], int] = monotonic_ns,
    ) -> None:
        if type(public_key) is not bytes or len(public_key) != 32:
            raise ValueError("Invalid pinned time-service public key.")
        self._exchange = exchange
        self._public_key = public_key
        self._monotonic = monotonic

    def read(self) -> TrustedTimeWindow | None:
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

            start = self._monotonic()
            if type(start) is not int or start < 0:
                return None
            nonce = secrets.token_bytes(_NONCE_BYTES)
            response = self._exchange(nonce)
            if (type(response) is not bytes
                    or len(response) != _BODY_BYTES + _SIGNATURE_BYTES):
                return None
            body, signature = response[:_BODY_BYTES], response[_BODY_BYTES:]
            if body[:_NONCE_BYTES] != nonce:
                return None
            Ed25519PublicKey.from_public_bytes(self._public_key).verify(
                signature, time_signature_message(body),
            )
            window = TrustedTimeWindow(
                int.from_bytes(body[32:40], "big"),
                int.from_bytes(body[40:48], "big"),
            )
            end = self._monotonic()
            if type(end) is not int or not start <= end <= start + _MAX_ELAPSED_NS:
                return None
            # The timestamp is sampled after challenge receipt. Conservatively
            # include the entire local elapsed time, rounded upward, in latest.
            delay = (end - start + _NS - 1) // _NS
            return TrustedTimeWindow(window.earliest, window.latest + delay)
        except Exception:
            # Includes unavailable crypto, transport errors, invalid signatures
            # and observations too uncertain after accounting for elapsed time.
            return None
