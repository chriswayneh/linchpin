"""Run details attached to every output: schema and tool versions, run time, source hashes."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from . import __version__
from .loader import FILES

# Output schema version. 1 = the bare findings list/table of 0.1.x and 0.2.x (implicit, never
# printed). 2 = run details are added to every format and JSON is an envelope object.
OUTPUT_SCHEMA_VERSION = 2


@dataclass(frozen=True)
class SourceInfo:
    """One source read for this run: its provider, file name, and SHA-256."""

    provider: str
    file: str
    sha256: str


@dataclass(frozen=True)
class RunInfo:
    run_time: datetime
    sources: tuple[SourceInfo, ...]
    missing_sources: tuple[str, ...]
    tool_version: str = __version__
    schema_version: int = OUTPUT_SCHEMA_VERSION
    # Sorted distinct raw Okta status values that are not one of Okta's 8 documented statuses
    # after normalizing (NFKC, strip, upper). null/missing is not listed.
    unknown_okta_statuses: tuple[str, ...] = ()
    # Privileged Entra / admin Okta records whose MFA field is missing or null.
    mfa_unknown: int = 0
    # Entra, Okta and Crowd records evaluated by ID003 with no recorded last sign-in.
    never_signed_in: int = 0
    # Other reasons the run is incomplete, e.g. "entra users (paging incomplete)" when the last
    # page of a Graph Entra export still has an @odata.nextLink.
    incomplete_reasons: tuple[str, ...] = ()

    def unknown_okta_statuses_text(self) -> str:
        """``0`` or ``N: 'raw1', 'raw2'`` with each raw value shown safely via ascii().

        Capped (see ``capped_unknown_okta_displays``): at most 20 values, each at most 64
        characters, then ``(+K more)``. ``N`` is always the true distinct total.
        """
        n = len(self.unknown_okta_statuses)
        if n == 0:
            return "0"
        return f"{n}: " + ", ".join(capped_unknown_okta_displays(self.unknown_okta_statuses))

    @property
    def incomplete(self) -> bool:
        return bool(self.missing_sources) or bool(self.incomplete_reasons)

    def incomplete_reasons_text(self) -> str:
        return "; ".join(self.incomplete_reasons) or "(none)"

    def run_time_iso(self) -> str:
        """UTC ISO 8601 with a ``Z`` suffix, whole seconds."""
        utc = self.run_time.astimezone(timezone.utc)
        return utc.isoformat(timespec="seconds").replace("+00:00", "Z")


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


def capped_unknown_okta_displays(values: tuple[str, ...]) -> list[str]:
    """ascii() of the first 20 sorted distinct values, each truncated to 64 characters, plus
    ``(+K more)`` when K > 0 values are omitted."""
    shown = [truncate_display(ascii(v)) for v in values[:UNKNOWN_OKTA_MAX_VALUES]]
    extra = len(values) - UNKNOWN_OKTA_MAX_VALUES
    if extra > 0:
        shown.append(f"(+{extra} more)")
    return shown


def sha256_hex(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def canonical_json(value: Any) -> bytes:
    """Deterministic JSON bytes for in-memory data (demo): sorted keys, compact separators."""
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def demo_sources(data: dict[str, Any]) -> tuple[SourceInfo, ...]:
    """Source hashes for ``--demo``: no files are read, so hash each generated source's
    canonical JSON, labeled with the export file name the provider would use."""
    return tuple(
        SourceInfo(provider, fname, sha256_hex(canonical_json(data[provider])))
        for provider, fname in FILES.items()
    )
