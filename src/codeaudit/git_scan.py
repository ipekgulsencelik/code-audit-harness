"""Audit changed Python blobs from committed Git snapshots, not the worktree."""
import io
import os
from pathlib import Path
import shutil
import subprocess
import tokenize

from .models import Report, Severity
from .rules import analyze
from .scanner import MAX_BYTES


class GitAuditError(Exception):
    pass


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


def scan_git(root: Path, base_ref: str, fail_on: Severity = Severity.HIGH, design_checks: bool = False) -> Report:
    findings = []
    errors = []
    scanned = 0
    base = head = None
    try:
        reader = GitReader(root)
        base = reader.commit(base_ref)
        head = reader.commit("HEAD")
        before, after = reader.tree(base), reader.tree(head)
        changed = sorted(name for name in after if before.get(name) != after[name])
        for name in changed:
            mode, kind, oid = after[name]
            try:
                if mode not in {"100644", "100755"} or kind != "blob":
                    raise GitAuditError("Non-regular Python blob.")
                size = int(reader.run("cat-file", "-s", oid))
                if size > MAX_BYTES:
                    raise GitAuditError("Python blob exceeds size limit.")
                data = reader.run("cat-file", "blob", oid)
                if len(data) != size:
                    raise GitAuditError("Unexpected blob size.")
                encoding, _ = tokenize.detect_encoding(io.BytesIO(data).readline)
                findings.extend(analyze(data.decode(encoding), name, design_checks))
                scanned += 1
            except (GitAuditError, UnicodeError, LookupError, SyntaxError, ValueError, RecursionError) as exc:
                errors.append(f"{name}: unable to audit committed blob ({type(exc).__name__}).")
    except (GitAuditError, UnicodeError, ValueError, OSError) as exc:
        errors.append(str(exc) if isinstance(exc, GitAuditError) else "Cannot read Git snapshot.")
    if scanned == 0:
        errors.append("No added or modified Python blobs were analyzed.")
    findings.sort(key=lambda f: (-int(f.severity), f.path, f.line, f.rule))
    return Report(tuple(findings), tuple(sorted(errors)), scanned, fail_on,
                  scope="git-diff", base_commit=base, head_commit=head)
