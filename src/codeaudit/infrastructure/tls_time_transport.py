"""Direct TLS transport for a dedicated trusted time endpoint.

Configuration and CA bytes must be independently provisioned. No candidate
URL, DNS resolution, redirects, proxies, or plaintext fallback are used.
"""
from dataclasses import dataclass
import ipaddress
from pathlib import Path
import re
import socket
import ssl
from time import monotonic_ns

_NONCE_BYTES = 32
_RESPONSE_BYTES = 112
_DEADLINE_NS = 1_500_000_000
_HOST_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")


@dataclass(frozen=True)
class TimeEndpoint:
    address: str
    port: int
    hostname: str
    ca_certificate: Path

    def __post_init__(self) -> None:
        if type(self.address) is not str:
            raise ValueError("Expected a numeric IPv4 address.")
        ipaddress.IPv4Address(self.address)
        if type(self.port) is not int or not 1 <= self.port <= 65535:
            raise ValueError("Invalid time service port.")
        if (type(self.hostname) is not str or not 1 <= len(self.hostname) <= 253
                or any(_HOST_LABEL.fullmatch(label) is None
                       for label in self.hostname.split("."))):
            raise ValueError("Invalid TLS server identity.")
        if (not isinstance(self.ca_certificate, Path)
                or not self.ca_certificate.is_absolute()
                or ".." in self.ca_certificate.parts):
            raise ValueError("Expected a trusted absolute CA certificate path.")


def _remaining(deadline: int) -> float:
    remaining = deadline - monotonic_ns()
    if remaining <= 0 or remaining > _DEADLINE_NS:
        raise TimeoutError("Time exchange deadline exceeded.")
    return remaining / 1_000_000_000


class TlsChallengeTransport:
    """Bounded fixed-size exchange shared by dedicated trusted endpoints."""

    def __init__(self, endpoint: TimeEndpoint, *, response_bytes: int) -> None:
        if type(response_bytes) is not int or not 1 <= response_bytes <= 2048:
            raise ValueError("Invalid response size.")
        self._response_bytes = response_bytes
        if type(endpoint) is not TimeEndpoint:
            raise ValueError("Invalid time endpoint.")
        self._endpoint = endpoint
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.verify_mode = ssl.CERT_REQUIRED
        context.check_hostname = True
        context.hostname_checks_common_name = False
        context.load_verify_locations(cafile=str(endpoint.ca_certificate))
        self._context = context

    def __call__(self, nonce: bytes) -> bytes:
        if type(nonce) is not bytes or len(nonce) != _NONCE_BYTES:
            raise ValueError("Invalid time challenge.")
        deadline = monotonic_ns() + _DEADLINE_NS
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
            raw.settimeout(_remaining(deadline))
            raw.connect((self._endpoint.address, self._endpoint.port))
            raw.settimeout(_remaining(deadline))
            with self._context.wrap_socket(
                raw, server_hostname=self._endpoint.hostname,
            ) as secured:
                secured.settimeout(_remaining(deadline))
                secured.sendall(nonce)
                response = bytearray()
                while len(response) < self._response_bytes:
                    secured.settimeout(_remaining(deadline))
                    chunk = secured.recv(self._response_bytes - len(response))
                    if not chunk:
                        raise ValueError("Truncated time response.")
                    response.extend(chunk)
                _remaining(deadline)
                return bytes(response)


class TlsTimeTransport(TlsChallengeTransport):
    """Preserve the existing fixed-size trusted time protocol."""

    def __init__(self, endpoint: TimeEndpoint) -> None:
        super().__init__(endpoint, response_bytes=_RESPONSE_BYTES)
