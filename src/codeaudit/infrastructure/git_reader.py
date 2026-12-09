"""Git object database adapter. Only trusted local Git metadata is supported."""
import os
from pathlib import Path
import shutil
import subprocess

from ..domain.ports import GitAuditError


class GitReader:
    def __init__(self, root: Path):
        self.root = root.resolve()
        self.git = shutil.which("git")
        if not self.git or not self.root.is_dir():
            raise GitAuditError("Git executable or repository directory unavailable.")
        # Do not inherit Git overrides that redirect the repository or configuration.
        self.env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
        self.env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                        GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1",
                        GIT_TERMINAL_PROMPT="0", GIT_OPTIONAL_LOCKS="0")
        top = self.run("rev-parse", "--show-toplevel").decode("utf-8").rstrip("\r\n")
        if Path(top).resolve() != self.root:
            raise GitAuditError("Git audit requires the repository root.")

    def run(self, *args: str) -> bytes:
        try:
            result = subprocess.run(
                [self.git, "-c", "core.fsmonitor=false", *args],
                cwd=self.root, env=self.env, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30,
                shell=False, check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            raise GitAuditError("Git command unavailable or timed out.") from None
        if result.returncode != 0:
            raise GitAuditError("Git command failed; check the commit and local object availability.")
        return result.stdout

    def commit(self, ref: str) -> str:
        return self.run("rev-parse", "--verify", "--end-of-options", ref + "^{commit}").decode("ascii").strip()

    def tree(self, commit: str) -> dict[str, tuple[str, str, str]]:
        output = {}
        for entry in self.run("ls-tree", "-r", "-z", commit).split(b"\0"):
            if not entry:
                continue
            metadata, path = entry.split(b"\t", 1)
            mode, kind, oid = metadata.decode("ascii").split()
            name = path.decode("utf-8")
            if name.endswith(".py"):
                output[name] = (mode, kind, oid)
        return output

    def blob_size(self, oid: str) -> int:
        return int(self.run("cat-file", "-s", oid))

    def blob(self, oid: str) -> bytes:
        return self.run("cat-file", "blob", oid)
