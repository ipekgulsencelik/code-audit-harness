"""Concrete stopped-container probe for independently trusted disposable workers.

No target files, start, exec, pull, force-remove or arbitrary command input.
"""
from pathlib import Path, PurePosixPath
import re
import tempfile
from uuid import uuid4

from ..domain.sandbox import SandboxPolicy
from .docker_isolation import validate_stopped_configuration
from .docker_lifecycle import prepare_stopped_probe
from .docker_plan import build_create_args
from .docker_transport import DockerTransportError, LocalDockerInspector, _decode, _invoke_local

CONTAINER_ID = re.compile(r"[0-9a-f]{64}")
IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}")


class _StoppedProbe:
    _probe_code = "print('codeaudit-probe')"

    def __init__(self, directory: Path):
        self._snapshot = directory / "empty"
        self._snapshot.mkdir()
        self._name = "codeaudit-" + uuid4().hex
        self._identity: str | None = None
        self._image_id: str | None = None
        self._attempted = False
        self._policy: SandboxPolicy | None = None
        self.configuration_verified = False

    def create(self, policy: SandboxPolicy, image_id: str) -> str:
        if self._attempted or not isinstance(image_id, str) or IMAGE_ID.fullmatch(image_id) is None:
            raise DockerTransportError("Invalid or repeated probe creation.")
        self._attempted = True
        self._image_id = image_id
        self._policy = policy
        args = build_create_args(policy, PurePosixPath(self._snapshot), self._name)
        # Use the immutable local image ID obtained by digest inspection,
        # not a possibly changing tag or a second name resolution.
        index = args.index(policy.image)
        args = (*args[:index], image_id, *args[index + 1:-1], self._probe_code)
        payload = _invoke_local(args)
        try:
            identity = payload.decode("ascii").strip()
        except UnicodeError as exc:
            raise DockerTransportError("Invalid container identity.") from exc
        if CONTAINER_ID.fullmatch(identity) is None:
            raise DockerTransportError("Invalid container identity.")
        self._identity = identity
        return identity

    def _require_owned(self, container_id: str) -> None:
        if self._identity is None or container_id != self._identity:
            raise DockerTransportError("Container not owned by this probe.")

    def _matches_stopped_state(self, row: dict, container_id: str) -> bool:
        """Match the owned identity and exact stopped-state evidence."""
        state = row.get("State")
        return (row.get("Id") == container_id and row.get("Name") == "/" + self._name
                and row.get("Image") == self._image_id and isinstance(state, dict)
                and state.get("Status") == "created" and state.get("Running") is False
                and type(state.get("Pid")) is int and state["Pid"] == 0)

    def is_stopped(self, container_id: str) -> bool:
        self.configuration_verified = False
        self._require_owned(container_id)
        document = _decode(_invoke_local(("container", "inspect", container_id)))
        if not isinstance(document, list) or len(document) != 1 or not isinstance(document[0], dict):
            raise DockerTransportError("Invalid container evidence.")
        row = document[0]
        stopped = self._matches_stopped_state(row, container_id)
        if stopped:
            if self._policy is None:
                raise DockerTransportError("Missing probe policy.")
            validate_stopped_configuration(row, self._policy, PurePosixPath(self._snapshot),
                                           expected_command=["-I", "-B", "-c", self._probe_code])
            self.configuration_verified = True
        return stopped

    def remove(self, container_id: str) -> None:
        self._require_owned(container_id)
        # No force: if another actor starts the probe, cleanup must fail closed.
        _invoke_local(("container", "rm", container_id))

    def absent(self, container_id: str) -> bool:
        self._require_owned(container_id)
        # A successful full list is stronger evidence than a failed inspect,
        # which could also mean daemon unavailability or denied permission.
        payload = _invoke_local(("container", "ls", "--all", "--no-trunc", "--format", "{{.ID}}"))
        try:
            identities = payload.decode("ascii").splitlines()
        except UnicodeError as exc:
            raise DockerTransportError("Invalid container list.") from exc
        if any(CONTAINER_ID.fullmatch(item) is None for item in identities):
            raise DockerTransportError("Invalid container list.")
        return container_id not in identities


def probe_stopped_container(policy: SandboxPolicy, *, trusted_disposable_worker: bool = False) -> dict:
    """Explicit library-only opt-in. Never starts a container or runs target code."""
    if trusted_disposable_worker is not True:
        raise DockerTransportError("Explicit trusted disposable worker approval required.")
    with tempfile.TemporaryDirectory(prefix="codeaudit-probe-", dir="/tmp") as tmp:
        lifecycle = _StoppedProbe(Path(tmp))
        result = prepare_stopped_probe(policy, LocalDockerInspector(), lifecycle)
        result["configuration_verified"] = lifecycle.configuration_verified
    result["discard_worker_required"] = (result["creation_attempted"]
                                         and result["status"] != "stopped-probe-cleaned")
    return result
