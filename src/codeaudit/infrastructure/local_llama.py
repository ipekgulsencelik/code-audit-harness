"""Optional local GGUF inference. No downloads, network client or CLI registration."""
from contextlib import contextmanager
from importlib import import_module
from io import BytesIO
import multiprocessing
from multiprocessing.sharedctypes import RawArray
from pathlib import Path
from time import monotonic_ns
from typing import Any, Iterator

from .review_quota import ReviewQuota
from .review_transport import BoundedReviewAdapter, ReviewStream, TransportCall
from ..domain.review_budget import MAX_REVIEW_CALL_MS
from ..domain.review_evidence import ReviewRequest
from ..domain.review_egress import ReviewEgressPermit
from ..domain.review_ports import MAX_REVIEW_RESPONSE_BYTES, require_review_response_bytes

_PROMPT = (
    b"Prioritize the audit rules for human review by severity, then frequency. "
    b"Return only JSON with schema_version 1, request_digest copied exactly, "
    b"and rule_order containing every evidence rule ID exactly once.\nInput: "
)


def _clock() -> int:
    return monotonic_ns() // 1_000_000


def _complete(model: Any, call: TransportCall) -> bytes:
    tokens = model.tokenize(_PROMPT + call.payload + b"\nJSON: ", add_bos=True, special=False)
    if not 0 < len(tokens) <= call.cap.input_tokens:
        raise ValueError("Prompt exceeds local reservation.")
    chunks = model.create_completion(prompt=tokens, max_tokens=call.cap.output_tokens,
                                     temperature=0.0, stream=True, echo=False)
    body = bytearray()
    for chunk in chunks:
        choice, = chunk["choices"]
        text = choice["text"]
        if type(text) is not str or len(text) > MAX_REVIEW_RESPONSE_BYTES:
            raise ValueError("Invalid local output.")
        piece = text.encode("utf-8")
        if len(body) + len(piece) > MAX_REVIEW_RESPONSE_BYTES:
            raise ValueError("Local output too large.")
        body.extend(piece)
        reason = choice["finish_reason"]
        if reason == "stop":
            return require_review_response_bytes(bytes(body))
        if reason is not None:
            break
    raise ValueError("Incomplete local output.")


def _worker(path: str, call: TransportCall, buffer: Any) -> None:
    # Only the spawned process loads the optional native runtime.
    try:
        llama = import_module("llama_cpp").Llama
        with llama(model_path=path, verbose=False,
                   n_ctx=call.cap.input_tokens + call.cap.output_tokens) as model:
            raw = _complete(model, call)
    except Exception:
        # Empty shared buffer signals failure without exporting a traceback.
        return
    buffer[2:2 + len(raw)] = raw
    buffer[:2] = len(raw).to_bytes(2, "big")


def _invoke(path: str, call: TransportCall) -> bytes:
    buffer = RawArray("B", MAX_REVIEW_RESPONSE_BYTES + 2)
    process = multiprocessing.get_context("spawn").Process(
        target=_worker, args=(path, call, buffer), daemon=True)
    if _clock() >= call.deadline_ms:
        raise TimeoutError
    process.start()
    try:
        process.join(max(0, call.deadline_ms - _clock()) / 1000)
        if process.exitcode != 0 or _clock() >= call.deadline_ms:
            raise RuntimeError("Local worker unavailable.")
        size = int.from_bytes(buffer[:2], "big")
        if size > MAX_REVIEW_RESPONSE_BYTES:
            raise ValueError("Invalid local response length.")
        return require_review_response_bytes(bytes(buffer[2:2 + size]))
    finally:
        if process.is_alive():
            process.kill()
            process.join()
        process.close()


class _Stream:
    def __init__(self, body: BytesIO):
        self._body = body

    def read(self, *, max_bytes: int, timeout_ms: int) -> bytes | None:
        return self._body.read(max_bytes) or None


class _LocalTransport:
    def __init__(self, model_path: Path):
        self._path = model_path

    @contextmanager
    def open(self, call: TransportCall) -> Iterator[ReviewStream]:
        if (call.route != "local-llama" or call.cap.input_rate_microusd_per_million
                or call.cap.output_rate_microusd_per_million
                or not self._path.is_absolute() or self._path.suffix.lower() != ".gguf"):
            raise ValueError("Invalid local review configuration.")
        with BytesIO(_invoke(str(self._path), call)) as body:
            yield _Stream(body)


class LocalLlamaProvider:
    """Single-provider entry point for review_report with a fixed call deadline."""
    def __init__(self, model_path: Path, permit: ReviewEgressPermit, quota: ReviewQuota,
                 *, enabled: bool = False):
        self._adapter = BoundedReviewAdapter(_LocalTransport(model_path), permit, quota, _clock,
                                             enabled=enabled)

    def review(self, request: ReviewRequest, *, timeout_ms: int = MAX_REVIEW_CALL_MS) -> bytes:
        return self._adapter.review(request, timeout_ms=timeout_ms)
