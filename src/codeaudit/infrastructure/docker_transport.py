"""Bounded private Docker CLI transport and read-only inspector."""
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


def _read_bounded(process, timeout: int, limit: int) -> bytes:
    deadline = time.monotonic() + timeout
    output = bytearray()
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not selector.select(remaining):
                raise DockerTransportError("Docker command timed out.")
            block = os.read(process.stdout.fileno(), min(65536, limit + 1 - len(output)))
            if not block:
                break
            output.extend(block)
            if len(output) > limit:
                raise DockerTransportError("Docker response exceeds limit.")
        if process.wait(timeout=max(0, deadline - time.monotonic())) != 0:
            raise DockerTransportError("Docker command failed.")
    return bytes(output)


def _run_readonly(args: tuple[str, ...]) -> bytes:
    if not (args == ("info", "--format", "{{json .}}") or
            (len(args) == 3 and args[:2] == ("image", "inspect")
             and isinstance(args[2], str) and len(args[2]) <= 255
             and IMAGE_REFERENCE.fullmatch(args[2]) is not None)):
        raise DockerTransportError("Unsupported Docker inspection command.")
    return _invoke_local(args)


def _invoke_local(args: tuple[str, ...]) -> bytes:
    """Private subprocess primitive; callers must construct restricted argv."""
    if sys.platform != "linux":
        raise DockerTransportError("A trusted Linux worker is required.")
    try:
        if not stat.S_ISSOCK(Path(SOCKET).stat().st_mode):
            raise DockerTransportError("Local Docker socket is unavailable.")
        with tempfile.TemporaryDirectory(prefix="codeaudit-docker-") as config:
            # Do not inherit Docker contexts, credentials, proxies or host env.
            env = {"PATH": "/usr/bin:/bin", "HOME": config, "LANG": "C"}
            # API 1.52+ omits empty image Config fields, including Volumes.
            # Request the Docker 25 baseline only for read-only image inspect.
            # Require explicit volume evidence; no fallback on API failure.
            if args[:2] == ("image", "inspect"):
                env["DOCKER_API_VERSION"] = "1.44"
            with subprocess.Popen(
                [DOCKER, "--config", config, "--host", "unix://" + SOCKET, *args],
                cwd=config, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, shell=False,
            ) as process:
                try:
                    return _read_bounded(process, COMMAND_TIMEOUT, MAX_OUTPUT)
                finally:
                    if process.poll() is None:
                        process.kill()
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise DockerTransportError("Docker transport unavailable or timed out.") from exc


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
            raise DockerTransportError(str(exc)) from exc
