"""Load export files from a directory (read-only)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import entra
from .errors import LoadError as LoadError
from .errors import short_repr
from .models import first_control_char, parse_ts

FILES = {
    "entra": "entra.json",
    "okta": "okta.json",
    "crowd": "crowd.json",
    "bitbucket": "bitbucket.json",
}


# Every identifier the rules may read (matching and display_id), in every section, must be a
# string without control characters, so rules never see a non-string identifier.
_ALL_IDS = ("email", "mail", "userPrincipalName", "login", "name", "username")
IDENTITY_FIELDS: dict[str, tuple[str, ...]] = {
    "entra": _ALL_IDS,
    "okta": _ALL_IDS,
    "crowd": _ALL_IDS,
    "bitbucket.users": _ALL_IDS,
    "bitbucket.events": _ALL_IDS,
}

# Other string fields the rules read: same string + control-character checks.
STRING_FIELDS: dict[str, tuple[str, ...]] = {
    "entra": (),
    "okta": ("status",),
    "crowd": (),
    "bitbucket.users": (),
    "bitbucket.events": (),
}

# Flags the rules test for truthiness must be real JSON booleans ("false" is truthy).
BOOL_FIELDS: dict[str, tuple[str, ...]] = {
    "entra": ("accountEnabled", "isPrivileged", "mfaRegistered"),
    "okta": ("isAdmin", "mfaEnrolled"),
    "crowd": ("active",),
    "bitbucket.users": ("active",),
    "bitbucket.events": (),
}

# Last sign-in fields may also hold the explicit value "never", "Never" or "NEVER" (never
# signed in). Other timestamp fields (leave date, events) do not accept it.
SIGN_IN_FIELDS: dict[str, tuple[str, ...]] = {
    "entra": ("lastSignInDateTime",),
    "okta": ("lastLogin",),
    "crowd": ("lastAuthenticated",),
    "bitbucket.users": (),
    "bitbucket.events": (),
}
NEVER_VALUES = frozenset({"never", "Never", "NEVER"})

TIMESTAMP_FIELDS: dict[str, tuple[str, ...]] = {
    "entra": ("lastSignInDateTime", "employeeLeaveDateTime"),
    "okta": ("lastLogin",),
    "crowd": ("lastAuthenticated",),
    "bitbucket.users": ("lastActivity",),
    "bitbucket.events": ("timestamp",),
}


MAX_FILE_BYTES = 200 * 1024 * 1024  # refuse exports over 200 MB before reading them


@dataclass(frozen=True)
class LoadedSources:
    """Which export files were read (provider, file name, SHA-256 of the bytes read) and
    which expected export files were missing (providers, in FILES order)."""

    read: tuple[tuple[str, str, str], ...]
    missing: tuple[str, ...]
    # Why the run is incomplete besides missing files, e.g. "entra users (paging incomplete)".
    incomplete_reasons: tuple[str, ...] = ()
    # Warnings about gaps in a Graph Entra export (printed by ``identity``); see entra.join.
    notes: tuple[str, ...] = ()
    # Enabled Entra accounts whose isPrivileged is missing or null: (count, distinct sorted
    # identifiers). See entra.privilege_unknown.
    privilege_unknown: tuple[int, tuple[str, ...]] = (0, ())
    # Disabled Entra accounts whose isPrivileged is missing or null.
    privilege_unknown_disabled: int = 0
    # File names in the data directory that differ from an export file name only in case.
    case_mismatched: tuple[str, ...] = ()


def load_dir(directory: str | Path) -> dict[str, Any]:
    return load_dir_with_sources(directory)[0]


def load_dir_with_sources(directory: str | Path) -> tuple[dict[str, Any], LoadedSources]:
    base = Path(directory)
    if not base.is_dir():
        raise LoadError(f"data directory not found: {base}")
    data: dict[str, Any] = {}
    read: list[tuple[str, str, str]] = []
    missing: list[str] = []
    notes: tuple[str, ...] = ()
    incomplete_reasons: tuple[str, ...] = ()
    entra_graph = entra_report = False
    for key, fname in FILES.items():
        if key == "entra":
            records, notes, entra_read, incomplete_reasons, entra_graph, entra_report = _load_entra(
                base
            )
            if entra_read is None:
                data[key] = []
                missing.append(key)
            else:
                data[key] = records
                read.extend(entra_read)
            continue
        path = base / fname
        if not _export_present(path):
            data[key] = {"users": [], "events": []} if key == "bitbucket" else []
            missing.append(key)
            continue
        raw = _read_capped(path)
        read.append((key, fname, hashlib.sha256(raw).hexdigest()))
        data[key] = _decode_json(path, raw)
    bb = data["bitbucket"]
    if not isinstance(bb, dict):
        raise LoadError("bitbucket.json must be an object with 'users' and 'events'")
    bb.setdefault("users", [])
    bb.setdefault("events", [])
    for key in ("users", "events"):
        if not isinstance(bb[key], list):
            raise LoadError(f"bitbucket.json: '{key}' must be a JSON array")
    for key in ("okta", "crowd"):
        if not isinstance(data[key], list):
            raise LoadError(f"{FILES[key]} must be a JSON array")
    sections = [
        ("entra.json", "entra", data["entra"]),
        ("okta.json", "okta", data["okta"]),
        ("crowd.json", "crowd", data["crowd"]),
        ("bitbucket.json", "bitbucket.users", bb["users"]),
        ("bitbucket.json", "bitbucket.events", bb["events"]),
    ]
    for fname, section, entries in sections:
        _validate_entries(fname, section, entries)
    count, values, disabled, priv_reasons = entra.privilege_unknown(
        data["entra"], graph=entra_graph, report_supplied=entra_report
    )
    return data, LoadedSources(
        tuple(read),
        tuple(missing),
        incomplete_reasons + priv_reasons,
        notes,
        (count, values),
        disabled,
        case_mismatched_export_names(base),
    )


def _decode_json(path: Path, raw: bytes) -> Any:
    try:
        return json.loads(raw.decode("utf-8"))
    except UnicodeDecodeError as exc:
        raise LoadError(f"{path}: not valid UTF-8 (byte offset {exc.start})") from exc
    except UnicodeError as exc:
        raise LoadError(f"{path}: not valid UTF-8 ({exc})") from exc
    except RecursionError as exc:
        raise LoadError(f"{path}: JSON is nested too deeply") from exc
    except json.JSONDecodeError as exc:
        raise LoadError(f"{path}: invalid JSON ({exc.msg} at line {exc.lineno})") from exc
    except ValueError as exc:  # e.g. integer literal over the int max-str-digits limit
        raise LoadError(f"{path}: invalid JSON value ({exc})") from exc


# Entra Graph exports: entra.json plus extra pages (entra-users-*.json) and the MFA registration
# report (entra-mfa.json plus entra-mfa-*.json). Extra names are strictly matched.
MAX_ENTRA_FILES = 100
_EXTRA_PREFIXES = ("entra-users-", "entra-mfa-")
_EXTRA_NAME = re.compile(r"^entra-(users|mfa)-[A-Za-z0-9._-]{1,64}\.json$")


def _natural_key(name: str) -> tuple[tuple[int, int, str], ...]:
    """Sort key that compares runs of digits by value, so ``-2`` comes before ``-10``.

    Each part is (kind, number, text). A digit run (kind 0) is compared numerically and sorts
    before a text run (kind 1) at the same position. Names equal ignoring leading zeros keep a
    stable order through the digit text.
    """
    parts: list[tuple[int, int, str]] = []
    for chunk in re.split(r"(\d+)", name):
        if chunk.isdigit():
            parts.append((0, int(chunk), chunk))
        elif chunk:
            parts.append((1, 0, chunk))
    return tuple(parts)


def _entra_file_names(base: Path) -> tuple[list[str], list[str]]:
    """(users files, MFA report files) present in ``base``, in read order.

    ``entra.json`` and ``entra-mfa.json`` come first when present, then sorted extra pages. A
    name that starts like an extra page but has other characters is a load error; other names are
    ignored.
    """
    try:
        listing = sorted(os.listdir(base))
    except OSError as exc:
        raise LoadError(f"{base}: cannot list directory ({exc.strerror or exc})") from exc
    users: list[str] = []
    mfa: list[str] = []
    for name in listing:
        if not (name.startswith(_EXTRA_PREFIXES) and name.endswith(".json")):
            continue
        if not _EXTRA_NAME.match(name):
            raise LoadError(
                f"{base}: unsupported file name {short_repr(name)}: use entra-users-<name>.json or "
                "entra-mfa-<name>.json with letters, digits, '.', '_' and '-' only"
            )
        _export_present(base / name)  # a dangling symlink or loop is a load error
        (users if name.startswith("entra-users-") else mfa).append(name)
    users.sort(key=_natural_key)
    mfa.sort(key=_natural_key)
    first_users = [n for n in ("entra.json",) if _export_present(base / n)]
    first_mfa = [n for n in ("entra-mfa.json",) if _export_present(base / n)]
    return first_users + users, first_mfa + mfa


# Export file names, matched exactly (case-sensitive) by the loader.
_EXPORT_NAME_PATTERNS = (
    re.compile(r"^(entra|okta|crowd|bitbucket)\.json$"),
    re.compile(r"^entra-(users|mfa)\.json$"),
    re.compile(r"^entra-(users|mfa)-[A-Za-z0-9._-]{1,64}\.json$"),
)
_EXPORT_NAME_PATTERNS_ANY_CASE = tuple(
    re.compile(p.pattern, re.IGNORECASE) for p in _EXPORT_NAME_PATTERNS
)


def case_mismatched_export_names(base: Path) -> tuple[str, ...]:
    """Names in ``base`` that look like an export file name but differ from it only in case.

    Such a file is not read (the loader matches names exactly), so without a warning it would
    be ignored silently. Sorted; empty if the directory cannot be listed (the load reports it).
    """
    try:
        listing = os.listdir(base)
    except OSError:
        return ()
    return tuple(
        sorted(
            name
            for name in listing
            if any(p.fullmatch(name) for p in _EXPORT_NAME_PATTERNS_ANY_CASE)
            and not any(p.fullmatch(name) for p in _EXPORT_NAME_PATTERNS)
        )
    )


def _load_entra(
    base: Path,
) -> tuple[
    list[dict[str, Any]],
    tuple[str, ...],
    list[tuple[str, str, str]] | None,
    tuple[str, ...],
    bool,
    bool,
]:
    """Read every Entra file.

    Returns (records, warnings, files read, incomplete reasons); files read is None if no Entra
    file exists.

    The simple array format (entra.json as a JSON array) is returned as is. Graph envelopes are
    parsed, validated and joined by ``entra.join``. Every file is read through ``_read_capped``
    and hashed; together they may not exceed MAX_FILE_BYTES.
    """
    user_files, mfa_files = _entra_file_names(base)
    if not user_files and not mfa_files:
        return [], (), None, (), False, False
    if len(user_files) + len(mfa_files) > MAX_ENTRA_FILES:
        raise LoadError(
            f"{base}: too many Entra export files (more than {MAX_ENTRA_FILES}): "
            "entra.json, entra-users-*.json, entra-mfa.json and entra-mfa-*.json"
        )
    read: list[tuple[str, str, str]] = []
    total = 0
    docs: dict[str, Any] = {}
    for fname in user_files + mfa_files:
        raw = _read_capped(base / fname)
        total += len(raw)
        if total > MAX_FILE_BYTES:
            raise LoadError(
                f"{base / fname}: Entra export files together are over the "
                f"{MAX_FILE_BYTES} byte limit"
            )
        read.append(("entra", fname, hashlib.sha256(raw).hexdigest()))
        docs[fname] = _decode_json(base / fname, raw)
    if isinstance(docs.get("entra.json"), list):
        others = [f for f in user_files + mfa_files if f != "entra.json"]
        if others:
            raise LoadError(
                "entra.json is the simple array format and cannot be combined with "
                + ", ".join(others)
                + ": use Graph envelopes for all Entra files, or only the simple entra.json"
            )
        entra.check_simple_array("entra.json", docs["entra.json"])
        return docs["entra.json"], (), read, (), False, False
    users_pages = [entra.parse_envelope(f, docs[f]) for f in user_files]
    report_pages = [entra.parse_envelope(f, docs[f]) for f in mfa_files]
    users: list[entra.GraphUser] = []
    for fname, page in zip(user_files, users_pages, strict=True):
        users += entra.parse_users(fname, page.rows)
    registration: list[entra.RegistrationRow] = []
    for fname, page in zip(mfa_files, report_pages, strict=True):
        registration += entra.parse_registration(fname, page.rows)
    records, notes = entra.join(
        users,
        registration,
        have_report=bool(mfa_files),
        users_pages=users_pages,
        report_pages=report_pages,
    )
    return (
        records,
        notes,
        read,
        entra.paging_incomplete_reasons(users_pages, report_pages),
        bool(user_files or mfa_files),
        bool(mfa_files),
    )


def _export_present(path: Path) -> bool:
    """True if the export exists, False only if its directory entry is absent (ENOENT).

    os.lstat does not follow symlinks, so a dangling symlink or a symlink loop still has a
    directory entry. If the entry is a symlink, os.stat follows it: a dangling target (ENOENT)
    is reported as a broken symlink and a loop as ELOOP. Any error other than ENOENT on the
    entry itself (permission denied, I/O error) is a LoadError too, so an export that exists but
    cannot be reached is never reported as missing.
    """
    try:
        entry = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise LoadError(f"{path}: cannot access ({exc.strerror or exc})") from exc
    if stat.S_ISLNK(entry.st_mode):
        try:
            os.stat(path)
        except FileNotFoundError as exc:
            raise LoadError(f"{path}: broken symlink (target does not exist)") from exc
        except OSError as exc:
            raise LoadError(f"{path}: cannot access ({exc.strerror or exc})") from exc
    return True


def _read_capped(path: Path) -> bytes:
    """Read a regular file, refusing anything over MAX_FILE_BYTES.

    st_size is not trusted: at most MAX_FILE_BYTES + 1 bytes are read and the length checked.
    Non-regular files (directories, devices such as /dev/zero via symlink) are refused.
    """
    if not path.is_file():
        raise LoadError(f"{path}: not a regular file")
    # Re-check on the opened descriptor: the path may be swapped (e.g. for a FIFO) after
    # is_file(). O_NONBLOCK keeps open() from blocking on a FIFO with no writer.
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(fd, "rb") as fh:
            if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                raise LoadError(f"{path}: not a regular file")
            os.set_blocking(fh.fileno(), True)
            raw = fh.read(MAX_FILE_BYTES + 1)
    except OSError as exc:
        raise LoadError(f"{path}: cannot read ({exc.strerror or exc})") from exc
    if len(raw) > MAX_FILE_BYTES:
        raise LoadError(f"{path}: file is over the {MAX_FILE_BYTES} byte limit")
    return raw


def _validate_entries(fname: str, section: str, entries: list[Any]) -> None:
    """Every entry must be an object and every known timestamp field must parse."""
    label = section.split(".", 1)[1] if "." in section else "entry"
    for i, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise LoadError(f"{fname}: {label} [{i}] must be a JSON object")
        for field in IDENTITY_FIELDS[section] + STRING_FIELDS[section]:
            if entry.get(field) is not None and not isinstance(entry[field], str):
                raise LoadError(
                    f"{fname}: {label} [{i}] field '{field}': expected a string, "
                    f"got {type(entry[field]).__name__}"
                )
            if isinstance(entry.get(field), str) and (bad := first_control_char(entry[field])):
                raise LoadError(
                    f"{fname}: {label} [{i}] field '{field}': contains U+{ord(bad):04X} "
                    "(control character)"
                )
        for field in BOOL_FIELDS[section]:
            if entry.get(field) is not None and not isinstance(entry[field], bool):
                raise LoadError(
                    f"{fname}: {label} [{i}] field '{field}': expected a JSON boolean, "
                    f"got {type(entry[field]).__name__}"
                )
        for field in TIMESTAMP_FIELDS[section]:
            value = entry.get(field)
            if value is None or value == "":
                continue
            if (
                field in SIGN_IN_FIELDS[section]
                and isinstance(value, str)
                and value in NEVER_VALUES
            ):
                continue
            try:
                if not isinstance(value, str):
                    raise ValueError("not a string")
                parse_ts(value)
            except (ValueError, OverflowError) as exc:
                raise LoadError(
                    f"{fname}: {label} [{i}] field '{field}': invalid ISO-8601 timestamp "
                    f"{short_repr(value)}"
                ) from exc
