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

    def __init__(self, message: str, category: str = "unclassified"):
        super().__init__(message)
        self.category = category


def _failure_category(stderr: bytes) -> str:
    """Classify bounded diagnostics without emitting raw daemon text."""
    message = stderr.lower()
    for marker, category in (
        (b"no such image", "image-unavailable"),
        (b"unable to find image", "image-unavailable"),
        (b"bind source path does not exist", "mount-source-missing"),
        (b"bind-propagation", "mount-propagation-rejected"),
        (b"recursively read-only", "mount-recursive-readonly-rejected"),
        (b"bind-recursive", "mount-recursive-readonly-rejected"),
        (b"invalid mount config", "mount-rejected"),
        (b"unknown flag", "unsupported-option"),
        (b"permission denied", "permission-denied"),
        (b"conflict", "conflict"),
        (b"api version", "api-incompatible"),
        (b"cgroup", "resource-control-rejected"),
        (b"invalid", "invalid-configuration"),
    ):
        if marker in message:
            return category
    return "command-rejected"


def _read_bounded(process, timeout: int, limit: int) -> bytes:
    deadline = time.monotonic() + timeout
    output = bytearray()
    diagnostic = bytearray()
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ, output)
        if process.stderr is not None:
            selector.register(process.stderr, selectors.EVENT_READ, diagnostic)
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise DockerTransportError("Docker command timed out.", "timeout")
            ready = selector.select(remaining)
            if not ready:
                raise DockerTransportError("Docker command timed out.", "timeout")
            for key, _ in ready:
                remaining_bytes = limit + 1 - len(output) - len(diagnostic)
                block = os.read(key.fd, min(65536, remaining_bytes))
                if not block:
                    selector.unregister(key.fileobj)
                    continue
                key.data.extend(block)
                if len(output) + len(diagnostic) > limit:
                    raise DockerTransportError("Docker response exceeds limit.", "output-limit")
        if process.wait(timeout=max(0, deadline - time.monotonic())) != 0:
            raise DockerTransportError("Docker command failed.", _failure_category(bytes(diagnostic)))
    return bytes(output)


def _run_readonly(args: tuple[str, ...]) -> bytes:
    if not (args == ("info", "--format", "{{json .}}") or
            (len(args) == 3 and args[:2] == ("image", "inspect")
             and isinstance(args[2], str) and len(args[2]) <= 255
             and IMAGE_REFERENCE.fullmatch(args[2]) is not None)):
        raise DockerTransportError("Unsupported Docker inspection command.")
    return _invoke_local(args)


def _invoke_configured(args: tuple[str, ...], config: str, timeout: int) -> bytes:
    """Run restricted argv within the private configuration and clean up the process."""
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
        stderr=subprocess.PIPE, shell=False,
    ) as process:
        try:
            return _read_bounded(process, timeout, MAX_OUTPUT)
        finally:
            if process.poll() is None:
                process.kill()


def _invoke_local(args: tuple[str, ...], *, timeout: int = COMMAND_TIMEOUT) -> bytes:
    """Private subprocess primitive; callers must construct restricted argv."""
    if type(timeout) is not int or not 1 <= timeout <= COMMAND_TIMEOUT:
        raise DockerTransportError("Invalid Docker command deadline.")
    if sys.platform != "linux":
        raise DockerTransportError("A trusted Linux worker is required.")
    try:
        if not stat.S_ISSOCK(Path(SOCKET).stat().st_mode):
            raise DockerTransportError("Local Docker socket is unavailable.")
        with tempfile.TemporaryDirectory(prefix="codeaudit-docker-") as config:
            return _invoke_configured(args, config, timeout)
    except subprocess.TimeoutExpired as exc:
        raise DockerTransportError("Docker command timed out.", "timeout") from exc
    except OSError as exc:
        raise DockerTransportError("Docker transport unavailable.", "transport-failure") from exc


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
