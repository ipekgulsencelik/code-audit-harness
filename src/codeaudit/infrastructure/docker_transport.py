"""Bounded Docker CLI transport for trusted Linux workers.

``LocalDockerInspector`` exposes only read-only inspection. The container
commands used by the opt-in test runner live in ``docker_runtime.py`` and
go through the same bounded ``invoke`` helper.
"""
import json
import os
from pathlib import Path
import selectors
import stat
import subprocess
import sys
import tempfile
import time

from ..domain.sandbox import IMAGE_REFERENCE, SandboxPolicy
from .docker_plan import validate_image_evidence

MAX_OUTPUT = 1_048_576
COMMAND_TIMEOUT = 10
DOCKER = "/usr/bin/docker"
SOCKET = "/var/run/docker.sock"


class DockerTransportError(Exception):
    """Docker evidence is unavailable or unverifiable."""


class DockerTimeoutError(DockerTransportError):
    """The Docker command did not finish before its deadline."""


class DockerOutputLimitError(DockerTransportError):
    """The Docker command produced more output than allowed."""


def _read_bounded_status(process, timeout: float, limit: int) -> tuple[int, bytes]:
    """Read at most ``limit`` bytes before ``timeout``; return exit code and output."""
    deadline = time.monotonic() + timeout
    output = bytearray()
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not selector.select(remaining):
                raise DockerTimeoutError("Docker command timed out.")
            block = os.read(process.stdout.fileno(), min(65536, limit + 1 - len(output)))
            if not block:
                break
            output.extend(block)
            if len(output) > limit:
                raise DockerOutputLimitError("Docker response exceeds limit.")
        try:
            code = process.wait(timeout=max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired as exc:
            raise DockerTimeoutError("Docker command timed out.") from exc
    return code, bytes(output)


def _read_bounded(process, timeout: int, limit: int) -> bytes:
    code, output = _read_bounded_status(process, timeout, limit)
    if code != 0:
        raise DockerTransportError("Docker command failed.")
    return output


def invoke(args: tuple[str, ...], timeout: float = COMMAND_TIMEOUT, limit: int = MAX_OUTPUT,
           merge_stderr: bool = False) -> tuple[int, bytes]:
    """Run one already-validated Docker CLI command against the local socket.

    Callers must validate ``args`` against their own allowlist first. The CLI
    gets a fresh empty config, a minimal environment and no stdin.
    """
    if sys.platform != "linux":
        raise DockerTransportError("A trusted Linux worker is required.")
    try:
        if not stat.S_ISSOCK(Path(SOCKET).stat().st_mode):
            raise DockerTransportError("Local Docker socket is unavailable.")
        with tempfile.TemporaryDirectory(prefix="codeaudit-docker-") as config:
            # Do not inherit Docker contexts, credentials, proxies or host env.
            env = {"PATH": "/usr/bin:/bin", "HOME": config, "LANG": "C"}
            with subprocess.Popen(
                [DOCKER, "--config", config, "--host", "unix://" + SOCKET, *args],
                cwd=config, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT if merge_stderr else subprocess.DEVNULL, shell=False,
            ) as process:
                try:
                    return _read_bounded_status(process, timeout, limit)
                finally:
                    if process.poll() is None:
                        process.kill()
    except OSError as exc:
        raise DockerTransportError("Docker transport unavailable.") from exc


def _run_readonly(args: tuple[str, ...]) -> bytes:
    if not (args == ("info", "--format", "{{json .}}") or
            (len(args) == 3 and args[:2] == ("image", "inspect")
             and isinstance(args[2], str) and len(args[2]) <= 255
             and IMAGE_REFERENCE.fullmatch(args[2]) is not None)):
        raise DockerTransportError("Unsupported Docker inspection command.")
    code, output = invoke(args)
    if code != 0:
        raise DockerTransportError("Docker command failed.")
    return output


def _decode(payload: bytes):
    try:
        return json.loads(payload)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise DockerTransportError("Invalid Docker JSON evidence.") from exc


class LocalDockerInspector:
    """Read-only inspection; the caller must independently trust the daemon."""

    def info(self) -> dict:
        document = _decode(_run_readonly(("info", "--format", "{{json .}}")))
        if not isinstance(document, dict):
            raise DockerTransportError("Invalid daemon evidence.")
        return document

    def image_identity(self, policy: SandboxPolicy) -> str:
        document = _decode(_run_readonly(("image", "inspect", policy.image)))
        try:
            return validate_image_evidence(policy, document)
        except ValueError as exc:
            raise DockerTransportError("Approved image evidence unavailable.") from exc
