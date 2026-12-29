"""Safe display of untrusted report strings in HTML text contexts."""
from html import escape


def visible_text(value: str) -> str:
    """Show control characters and unpaired surrogates as visible escapes."""
    return escape("".join(c if c.isprintable() else ascii(c)[1:-1] for c in value))
