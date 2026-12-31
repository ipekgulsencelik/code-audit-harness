"""Bounded, strict JSON decoding for untrusted advisory responses."""
import json

from ..domain.review_ports import require_review_response_bytes


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate review response field.")
        result[key] = value
    return result


def _reject_noninteger(value: str) -> None:
    raise ValueError("Invalid review response number.")


def _advance_container_depth(depth: int, char: str) -> int:
    """Account for an unquoted bracket or brace, preserving the depth bound."""
    depth += 1 if char in "[{" else -1
    if depth > 2:
        raise ValueError("Review response nesting limit exceeded.")
    if depth < 0:
        raise ValueError("Invalid review response containers.")
    return depth


def _check_container_depth(text: str) -> None:
    # The response schema needs only an object containing one array.
    # Count containers outside quoted strings before invoking the JSON parser.
    depth = 0
    quoted = False
    escaped = False
    for char in text:
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char in "[]{}":
            depth = _advance_container_depth(depth, char)


def decode_review_response(raw: bytes) -> object:
    """Decode one UTF-8 JSON value; semantic validation is separate."""
    data = require_review_response_bytes(raw)
    try:
        text = data.decode("utf-8")
        _check_container_depth(text)
        return json.loads(text, object_pairs_hook=_unique_object,
                          parse_constant=_reject_noninteger, parse_float=_reject_noninteger)
    except (ValueError, RecursionError):
        raise ValueError("Invalid review response JSON.") from None
