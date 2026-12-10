"""Validated, non-executing contract for a future isolated test runner."""
from dataclasses import dataclass
import re


# Deliberately narrow reference grammar: explicit registry/repository and digest,
# no mutable tag, embedded credentials, registry port or implicit registry.
IMAGE_REFERENCE = re.compile(
    r"[a-z0-9]+(?:[.-][a-z0-9]+)+/[a-z0-9]+(?:[._-][a-z0-9]+)*"
    r"(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*@sha256:[0-9a-f]{64}"
)


@dataclass(frozen=True)
class SandboxPolicy:
    """Validated resource policy for a future isolated runner; executes nothing."""
    image: str
    cpu_millis: int = 1000
    memory_mib: int = 512
    pids: int = 64
    timeout_seconds: int = 60

    def __post_init__(self):
        if (not isinstance(self.image, str) or len(self.image) > 255
                or IMAGE_REFERENCE.fullmatch(self.image) is None):
            raise ValueError("Expected an explicit registry/repository@sha256 digest.")
        for name, value, lower, upper in (
            ("cpu_millis", self.cpu_millis, 100, 2000),
            ("memory_mib", self.memory_mib, 128, 2048),
            ("pids", self.pids, 16, 128),
            ("timeout_seconds", self.timeout_seconds, 1, 300),
        ):
            if type(value) is not int or not lower <= value <= upper:
                raise ValueError(f"{name} must be an integer in [{lower}, {upper}].")
