"""Trusted local tool runner; not an operating-system sandbox."""
import os
from pathlib import Path
import subprocess
import sys

from ..domain.ports import EngineError, ProcessResult


class LocalProcessRunner:
    def __init__(self, timeout: int = 60):
        if timeout <= 0:
            raise ValueError("Process timeout must be positive.")
        self.timeout = timeout

    def run(self, module: str, args: tuple[str, ...], cwd: Path) -> ProcessResult:
        env = {k: v for k, v in os.environ.items()
               if not k.upper().startswith(("PYTHON", "RUFF", "BANDIT", "MYPY"))}
        try:
            result = subprocess.run(
                [sys.executable, "-I", "-m", module, *args],
                cwd=cwd, env=env, stdin=subprocess.DEVNULL, capture_output=True,
                timeout=self.timeout, shell=False, check=False, encoding="utf-8", errors="strict",
            )
        except (OSError, subprocess.TimeoutExpired, UnicodeError) as exc:
            raise EngineError("Tool process failed.") from exc
        return ProcessResult(result.returncode, result.stdout)
