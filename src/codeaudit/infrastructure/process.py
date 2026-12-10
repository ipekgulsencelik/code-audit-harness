"""Bounded trusted local tool runner; not an operating-system sandbox."""
import os
from pathlib import Path
import queue
import subprocess
import sys
import tempfile
import threading
import time
from typing import BinaryIO

from ..domain.ports import EngineError, ProcessResult

MAX_OUTPUT_BYTES = 8 * 1024 * 1024
CHUNK_BYTES = 65536
QUEUE_DEPTH = 4
MAX_TIMEOUT = 300

# (stream name, bytes or EOF; None denotes a read failure).
Packet = tuple[str, bytes | None]


def tool_environment(home: Path) -> dict[str, str]:
    """Build a minimal environment, never inherit caller credentials/config."""
    env = {"HOME": str(home), "USERPROFILE": str(home), "TMPDIR": str(home),
           "TEMP": str(home), "TMP": str(home), "PIP_CONFIG_FILE": os.devnull,
           "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}
    if os.name == "nt":
        root = os.environ.get("SystemRoot")
        if not root or not Path(root).is_absolute():
            raise EngineError("Trusted Windows system directory unavailable.")
        env["SystemRoot"] = root
        env["PATH"] = os.pathsep.join((str(Path(root) / "System32"), root))
    else:
        env["PATH"] = "/usr/bin:/bin"
    return env


def _publish(packets: queue.Queue[Packet], stop: threading.Event, packet: Packet) -> None:
    while not stop.is_set():
        try:
            packets.put(packet, timeout=0.05)
            return
        except queue.Full:
            continue


def _pump(stream: BinaryIO, name: str, packets: queue.Queue[Packet],
          stop: threading.Event) -> None:
    try:
        with stream:
            while not stop.is_set():
                chunk = os.read(stream.fileno(), CHUNK_BYTES)
                _publish(packets, stop, (name, chunk))
                if not chunk:
                    return
    except OSError:
        _publish(packets, stop, (name, None))


def _collect(packets: queue.Queue[Packet], deadline: float, limit: int) -> bytes:
    stdout = bytearray()
    total = 0
    ended: set[str] = set()
    while len(ended) != 2:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise EngineError("Tool process timed out.")
        try:
            name, chunk = packets.get(timeout=remaining)
        except queue.Empty:
            raise EngineError("Tool process timed out.") from None
        if chunk is None:
            raise EngineError("Tool output unavailable.")
        if not chunk:
            ended.add(name)
            continue
        total += len(chunk)
        if total > limit:
            raise EngineError("Tool output exceeds limit.")
        if name == "stdout":
            stdout.extend(chunk)
    return bytes(stdout)


def _capture(argv: list[str], cwd: Path, env: dict[str, str],
             timeout: int, limit: int) -> ProcessResult:
    deadline = time.monotonic() + timeout
    packets: queue.Queue[Packet] = queue.Queue(maxsize=QUEUE_DEPTH)
    stop = threading.Event()
    process = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=False)
    try:
        if process.stdout is None or process.stderr is None:
            raise EngineError("Tool output pipes unavailable.")
        for name, stream in (("stdout", process.stdout), ("stderr", process.stderr)):
            threading.Thread(target=_pump, args=(stream, name, packets, stop),
                             daemon=True).start()
        data = _collect(packets, deadline, limit)
        code = process.wait(timeout=max(0, deadline - time.monotonic()))
        return ProcessResult(code, data.decode("utf-8", errors="strict"))
    finally:
        stop.set()
        # Kill/reap the direct child. A descendant holding an inherited pipe
        # can delay a daemon reader; full process-tree isolation is separate.
        if process.poll() is None:
            process.kill()
            process.wait(timeout=2)


class LocalProcessRunner:
    def __init__(self, timeout: int = 60, max_output: int = MAX_OUTPUT_BYTES):
        if type(timeout) is not int or not 1 <= timeout <= MAX_TIMEOUT:
            raise ValueError("Process timeout must be between 1 and 300 seconds.")
        if type(max_output) is not int or not 1 <= max_output <= MAX_OUTPUT_BYTES:
            raise ValueError("Invalid process output limit.")
        self.timeout = timeout
        self.max_output = max_output

    def run(self, module: str, args: tuple[str, ...], cwd: Path) -> ProcessResult:
        # The module and argv originate from trusted registered adapters.
        try:
            with tempfile.TemporaryDirectory(prefix="codeaudit-tool-") as home:
                env = tool_environment(Path(home))
                return _capture([sys.executable, "-I", "-X", "utf8", "-m", module, *args],
                                cwd, env, self.timeout, self.max_output)
        except (OSError, subprocess.TimeoutExpired, UnicodeError, RuntimeError) as exc:
            raise EngineError("Tool process failed.") from exc
