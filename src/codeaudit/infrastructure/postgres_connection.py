"""Optional Psycopg connection factory for a trusted replay authority.

Configuration and credentials must come from a trusted deployment, never
the audited repository. The worker environment and certificate directory
must also be protected. This module does not grant execution authority.
"""
from dataclasses import dataclass
from pathlib import Path
import re
from typing import cast

from .postgres_replay_authority import ReservationConnection

_HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}")
_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,62}")


@dataclass(frozen=True)
class PostgresConnectionConfig:
    host: str
    port: int
    database: str
    user: str
    ca_certificate: Path

    def __post_init__(self) -> None:
        if type(self.host) is not str or _HOST.fullmatch(self.host) is None:
            raise ValueError("Expected one trusted DNS hostname.")
        if type(self.port) is not int or not 1 <= self.port <= 65535:
            raise ValueError("Invalid database port.")
        if any(type(value) is not str or _IDENTIFIER.fullmatch(value) is None
               for value in (self.database, self.user)):
            raise ValueError("Invalid database or worker identifier.")
        if (not isinstance(self.ca_certificate, Path)
                or not self.ca_certificate.is_absolute()
                or ".." in self.ca_certificate.parts):
            raise ValueError("Expected a trusted absolute CA certificate path.")


def connect_postgres(
    config: PostgresConnectionConfig, *, password: str,
) -> ReservationConnection:
    """Connect with certificate/hostname verification and no autocommit.

    The caller must isolate libpq environment/service settings and protect
    the CA file. Connection timeout is not an end-to-end network deadline.
    Missing drivers, invalid credentials or connection failures raise;
    the replay authority adapter denies the reservation on exceptions.
    """
    return _connect(config, password=password, target="read-write")


def connect_postgres_monitor(
    config: PostgresConnectionConfig, *, password: str, standby: bool,
) -> ReservationConnection:
    """Separate monitoring connection; never used as a reservation fallback."""
    if type(standby) is not bool:
        raise ValueError("Invalid expected monitor role.")
    return _connect(config, password=password, target="standby" if standby else "primary")


def _connect(
    config: PostgresConnectionConfig, *, password: str, target: str,
) -> ReservationConnection:
    if type(config) is not PostgresConnectionConfig:
        raise ValueError("Invalid connection configuration.")
    if type(password) is not str or not password or "\x00" in password:
        raise ValueError("Invalid database credential.")
    import psycopg

    return cast(ReservationConnection, psycopg.connect(
        host=config.host,
        port=config.port,
        dbname=config.database,
        user=config.user,
        password=password,
        sslmode="verify-full",
        sslrootcert=str(config.ca_certificate),
        gssencmode="disable",
        channel_binding="require",
        target_session_attrs=target,
        connect_timeout=5,
        autocommit=False,
    ))
