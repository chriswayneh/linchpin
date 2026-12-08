"""Errors shared by the loader and the export parsers."""

from __future__ import annotations


class LoadError(Exception):
    """Raised when an export is missing or malformed."""


UNKNOWN_OKTA_MAX_VALUES = 20
UNKNOWN_OKTA_MAX_CHARS = 64
_ELLIPSIS = "..."


def truncate_display(shown: str, limit: int = UNKNOWN_OKTA_MAX_CHARS) -> str:
    r"""Cut ``shown`` to at most ``limit`` characters, ending with ``...`` when cut.

    Never cuts inside a backslash escape produced by ascii() (``\\``, ``\xHH``, ``\uHHHH``,
    ``\UHHHHHHHH``), so the result stays unambiguous.
    """
    if len(shown) <= limit:
        return shown
    cut = limit - len(_ELLIPSIS)
    # Walk the escape structure from the start; if an escape straddles the cut, drop it whole.
    i = 0
    while i < cut:
        if shown[i] != "\\":
            i += 1
            continue
        nxt = shown[i + 1 : i + 2]
        size = {"x": 4, "u": 6, "U": 10}.get(nxt, 2)
        if i + size > cut:
            break
        i += size
    return shown[:i] + _ELLIPSIS


ECHO_MAX_CHARS = UNKNOWN_OKTA_MAX_CHARS


def short_repr(value: object, limit: int = ECHO_MAX_CHARS) -> str:
    """``repr(value)`` capped at ``limit`` characters (ending in ``...``), keeping repr escaping.

    Used in error messages that echo a value from an export, so a huge value cannot flood
    stderr. The cut never splits a backslash escape. When ``repr`` is quoted and the value is
    cut, the closing quote is kept after the ``...`` (for example ``'abc...'``).
    """
    shown = repr(value)
    if len(shown) <= limit:
        return shown
    if len(shown) >= 2 and shown[0] in "'\"" and shown[-1] == shown[0]:
        return truncate_display(shown[:-1], limit - 1) + shown[-1]
    return truncate_display(shown, limit)
