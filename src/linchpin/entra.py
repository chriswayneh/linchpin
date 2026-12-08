"""Parser for Microsoft Graph Entra exports saved to files (read-only, no network).

Two documented Graph shapes are accepted, each as a ``{"value": [...]}`` envelope (one file or
several pages) and joined into the flat records the rules already read:

* users: ``GET /users`` (``user`` resource, with ``signInActivity`` when selected). Files:
  ``entra.json`` plus ``entra-users-*.json`` pages.
* MFA registration: ``GET /reports/authenticationMethods/userRegistrationDetails``
  (``userRegistrationDetails`` resource). Files: ``entra-mfa.json`` plus ``entra-mfa-*.json``.

Shape detection is strict: a row with fields of the other shape, or of the simple entra.json
array format, is a load error rather than a silent mis-parse. @odata.nextLink is never followed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from .errors import LoadError, short_repr
from .models import first_control_char, parse_ts

# Top-level keys other than "value" must be OData / Graph annotations.
_ANNOTATION_PREFIXES = ("@odata.", "@microsoft.graph.")

# userRegistrationDetails properties that the user resource does not have.
REGISTRATION_ONLY_FIELDS = (
    "isMfaRegistered",
    "isMfaCapable",
    "isAdmin",
    "methodsRegistered",
    "isSsprRegistered",
    "isSsprEnabled",
    "isSsprCapable",
    "isPasswordlessCapable",
    "userDisplayName",
)
# user properties that userRegistrationDetails does not have.
USER_ONLY_FIELDS = ("accountEnabled", "signInActivity", "mail", "employeeLeaveDateTime")
# Fields of the simple entra.json array format that Graph users do not have. Taking them from a
# Graph row would let an export set mfaRegistered / isPrivileged / lastSignInDateTime directly.
SIMPLE_ONLY_FIELDS = ("mfaRegistered", "isPrivileged", "lastSignInDateTime")
# Fields that only appear in Graph output; in a simple entra.json array they mean the Graph
# envelope was unwrapped, which would silently drop the sign-in and MFA data.
GRAPH_MARKER_FIELDS = (
    "signInActivity",
    "isMfaRegistered",
    "isMfaCapable",
    "methodsRegistered",
    "@odata.type",
)

_TS = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:\d{2})$")


@dataclass(frozen=True)
class GraphUser:
    id: str | None
    upn: str
    mail: str | None
    account_enabled: bool | None
    last_sign_in: str | None
    leave: str | None
    has_sign_in_activity: bool


@dataclass(frozen=True)
class RegistrationRow:
    id: str | None
    upn: str | None
    mfa: bool | None
    admin: bool | None


@dataclass(frozen=True)
class Page:
    """One envelope file: its rows and whether it carried an @odata.nextLink."""

    rows: list[Any]
    has_next: bool


def parse_envelope(fname: str, doc: Any) -> Page:
    """Validate the envelope ``{"value": [...], "@odata.*": ...}`` and return its rows."""
    if not isinstance(doc, dict):
        raise LoadError(f'{fname}: expected a Graph envelope object {{"value": [...]}}')
    for key in doc:
        if key != "value" and not key.startswith(_ANNOTATION_PREFIXES):
            raise LoadError(f"{fname}: unexpected top-level key {short_repr(key)}")
    if not isinstance(doc.get("value"), list):
        raise LoadError(f"{fname}: missing 'value' array")
    link = doc.get("@odata.nextLink")
    if "@odata.nextLink" in doc and not isinstance(link, str):
        raise LoadError(f"{fname}: '@odata.nextLink' must be a string")
    count = doc.get("@odata.count")
    if "@odata.count" in doc and (isinstance(count, bool) or not isinstance(count, int)):
        raise LoadError(f"{fname}: '@odata.count' must be an integer")
    return Page(doc["value"], link is not None)


def check_simple_array(fname: str, entries: list[Any]) -> None:
    """A simple entra.json array must not contain raw Graph rows."""
    for i, entry in enumerate(entries):
        if not isinstance(entry, dict):
            continue  # the loader reports non-objects with its usual message
        for key in GRAPH_MARKER_FIELDS:
            if key in entry:
                raise LoadError(
                    f"{fname}: entry [{i}] has Graph field '{key}': save Graph output in its "
                    '{"value": [...]} envelope as returned by Graph (not just the array), or '
                    "use the simple format"
                )


def normalize_timestamp(value: str) -> str:
    """Return ``value`` with its fractional seconds as exactly 6 digits, or raise ValueError.

    Graph timestamps can carry 7 fractional digits; Python 3.10's fromisoformat accepts only 3 or
    6, so the fraction is padded or truncated to microseconds. Only ``YYYY-MM-DDTHH:MM:SS`` with
    an optional fraction and ``Z`` or ``+HH:MM`` is accepted.
    """
    m = _TS.match(value)
    if m is None:
        raise ValueError("not an ISO-8601 date-time")
    head, frac, zone = m.groups()
    text = head + ("." + (frac + "000000")[:6] if frac else "") + zone
    parse_ts(text)
    return text


def _str_or_none(fname: str, label: str, i: int, row: dict[str, Any], key: str) -> str | None:
    value = row.get(key)
    if value is None:
        return None
    if not isinstance(value, str):
        raise LoadError(f"{fname}: {label} [{i}] field '{key}': expected a string or null")
    if bad := first_control_char(value):
        raise LoadError(
            f"{fname}: {label} [{i}] field '{key}': contains U+{ord(bad):04X} (control character)"
        )
    return value


def _bool_or_none(fname: str, label: str, i: int, row: dict[str, Any], key: str) -> bool | None:
    value = row.get(key)
    if value is None:
        return None
    if not isinstance(value, bool):
        raise LoadError(f"{fname}: {label} [{i}] field '{key}': expected a JSON boolean or null")
    return value


def _timestamp(fname: str, label: str, i: int, value: Any, key: str) -> str | None:
    if value is None:
        return None
    try:
        if not isinstance(value, str):
            raise ValueError("not a string")
        return normalize_timestamp(value)
    except (ValueError, OverflowError) as exc:
        raise LoadError(
            f"{fname}: {label} [{i}] field '{key}': invalid ISO-8601 timestamp {short_repr(value)}"
        ) from exc


_EARLIEST = datetime(1, 1, 1, tzinfo=timezone.utc)


def _when(value: str) -> datetime:
    return parse_ts(value) or _EARLIEST


def _last_sign_in(fname: str, i: int, activity: dict[str, Any]) -> str | None:
    """The effective last sign-in from signInActivity.

    ``lastSuccessfulSignInDateTime`` is the last successful interactive or non-interactive
    sign-in. When the key is present it is used as is (null means no successful sign-in is
    recorded). Only when the key is absent (older exports) is the later of the two attempt times,
    ``lastSignInDateTime`` (interactive) and ``lastNonInteractiveSignInDateTime``, used.
    """
    base = "signInActivity."
    values = {
        key: _timestamp(fname, "user", i, activity.get(key), base + key)
        for key in (
            "lastSuccessfulSignInDateTime",
            "lastSignInDateTime",
            "lastNonInteractiveSignInDateTime",
        )
    }
    if "lastSuccessfulSignInDateTime" in activity:
        return values["lastSuccessfulSignInDateTime"]
    attempts = [
        v
        for v in (values["lastSignInDateTime"], values["lastNonInteractiveSignInDateTime"])
        if v is not None
    ]
    return max(attempts, key=_when, default=None)


def parse_users(fname: str, rows: list[Any]) -> list[GraphUser]:
    out: list[GraphUser] = []
    for i, row in enumerate(rows):
        if not isinstance(row, dict):
            raise LoadError(f"{fname}: user [{i}] must be a JSON object")
        for key in REGISTRATION_ONLY_FIELDS:
            if key in row:
                raise LoadError(
                    f"{fname}: user [{i}] has field '{key}', which belongs to the "
                    "userRegistrationDetails report: save that report as entra-mfa.json"
                )
        for key in SIMPLE_ONLY_FIELDS:
            if key in row:
                raise LoadError(
                    f"{fname}: user [{i}] has field '{key}', which is a field of the simple "
                    "entra.json array format, not of a Graph user: mixed shapes"
                )
        upn = row.get("userPrincipalName")
        if not isinstance(upn, str) or not upn:
            raise LoadError(
                f"{fname}: user [{i}] field 'userPrincipalName': expected a non-empty string "
                "(export with userPrincipalName in $select)"
            )
        upn = _str_or_none(fname, "user", i, row, "userPrincipalName") or upn
        activity = row.get("signInActivity")
        if activity is not None and not isinstance(activity, dict):
            raise LoadError(
                f"{fname}: user [{i}] field 'signInActivity': expected an object or null"
            )
        out.append(
            GraphUser(
                id=_str_or_none(fname, "user", i, row, "id"),
                upn=upn,
                mail=_str_or_none(fname, "user", i, row, "mail"),
                account_enabled=_bool_or_none(fname, "user", i, row, "accountEnabled"),
                last_sign_in=_last_sign_in(fname, i, activity) if activity else None,
                leave=_timestamp(
                    fname, "user", i, row.get("employeeLeaveDateTime"), "employeeLeaveDateTime"
                ),
                has_sign_in_activity="signInActivity" in row,
            )
        )
    return out


def parse_registration(fname: str, rows: list[Any]) -> list[RegistrationRow]:
    out: list[RegistrationRow] = []
    for i, row in enumerate(rows):
        label = "registration row"
        if not isinstance(row, dict):
            raise LoadError(f"{fname}: {label} [{i}] must be a JSON object")
        for key in USER_ONLY_FIELDS:
            if key in row:
                raise LoadError(
                    f"{fname}: {label} [{i}] has field '{key}', which belongs to the users "
                    "export: save it as entra.json"
                )
        rid = _str_or_none(fname, label, i, row, "id")
        upn = _str_or_none(fname, label, i, row, "userPrincipalName")
        if not rid and not upn:
            raise LoadError(f"{fname}: {label} [{i}] needs 'id' or 'userPrincipalName'")
        out.append(
            RegistrationRow(
                id=rid or None,
                upn=upn or None,
                mfa=_bool_or_none(fname, label, i, row, "isMfaRegistered"),
                admin=_bool_or_none(fname, label, i, row, "isAdmin"),
            )
        )
    return out


def _merge_mfa(rows: list[RegistrationRow]) -> bool | None:
    """Conservative: any False wins; True only when every row says True; else unknown."""
    values = [r.mfa for r in rows]
    if False in values:
        return False
    return True if values and all(v is True for v in values) else None


def _merge_admin(rows: list[RegistrationRow]) -> bool | None:
    """Any True wins; False only when every row says False; else unknown."""
    values = [r.admin for r in rows]
    if True in values:
        return True
    return False if values and all(v is False for v in values) else None


def _record(
    upn: str,
    mail: str | None,
    enabled: bool | None,
    last: str | None,
    leave: str | None,
    mfa: bool | None,
    priv: bool | None,
) -> dict[str, Any]:
    return {
        "userPrincipalName": upn,
        "mail": mail,
        "accountEnabled": enabled,
        "lastSignInDateTime": last,
        "employeeLeaveDateTime": leave,
        "mfaRegistered": mfa,
        "isPrivileged": priv,
    }


PAGING_USERS = "entra users"
PAGING_REPORT = "entra mfa report"


def _terminal_pages(pages: list[Page]) -> int:
    """Number of pages without an @odata.nextLink (the last page of a chain has none)."""
    return sum(1 for p in pages if not p.has_next)


def _paging_problem(pages: list[Page]) -> str | None:
    """Why a chain of pages is not exactly one complete chain, or None if it is.

    A complete chain has exactly one page without @odata.nextLink, whatever the file order.
    Every page having one means later pages were not saved; more than one page without one
    means pages of two chains, or a duplicated last page, are mixed.
    """
    if not pages:
        return None
    terminal = _terminal_pages(pages)
    if terminal == 1:
        # Order-aware check: in read order, nothing that has an @odata.nextLink may follow the
        # one terminal page (that page says there are more pages that were not saved).
        first_terminal = next(i for i, p in enumerate(pages) if not p.has_next)
        if any(p.has_next for p in pages[first_terminal + 1 :]):
            return "page after terminal page has @odata.nextLink"
        return None
    if terminal == 0:
        return "every page has @odata.nextLink"
    return f"{terminal} pages have no @odata.nextLink"


def paging_incomplete_reasons(users_pages: list[Page], report_pages: list[Page]) -> tuple[str, ...]:
    """Run-details ``incomplete_reasons`` entries for bad page chains, users first."""
    reasons = []
    for what, pages in ((PAGING_USERS, users_pages), (PAGING_REPORT, report_pages)):
        if problem := _paging_problem(pages):
            reasons.append(f"{what} (paging incomplete: {problem})")
    return tuple(reasons)


def paging_warnings(users_pages: list[Page], report_pages: list[Page]) -> list[str]:
    """stderr warnings for bad page chains."""
    out = []
    for what, pages in (
        ("users export", users_pages),
        ("MFA registration report", report_pages),
    ):
        if problem := _paging_problem(pages):
            out.append(f"Entra {what} looks incomplete: {problem}")
    return out


def join(
    users: list[GraphUser],
    registration: list[RegistrationRow],
    *,
    have_report: bool,
    users_pages: list[Page],
    report_pages: list[Page],
) -> tuple[list[dict[str, Any]], tuple[str, ...]]:
    """Join users to the report into rule records (case-insensitive).

    A user joins the report rows with its id; only when the user or the row has no id does the
    userPrincipalName decide.

    Returns the records and the warnings (stderr notes) about gaps in the export.
    """
    by_id: dict[str, list[int]] = {}
    by_upn: dict[str, list[int]] = {}
    by_upn_no_id: dict[str, list[int]] = {}
    for n, r in enumerate(registration):
        if r.id:
            by_id.setdefault(r.id.lower(), []).append(n)
        if r.upn:
            by_upn.setdefault(r.upn.lower(), []).append(n)
            if not r.id:
                by_upn_no_id.setdefault(r.upn.lower(), []).append(n)
    used: set[int] = set()
    records: list[dict[str, Any]] = []
    missing_from_report = 0
    for u in users:
        picked = by_id.get(u.id.lower()) if u.id else None
        if not picked:
            # The id is the stable key: a UPN match only counts when the user or the row has
            # no id. Two different ids are two different users, whatever their UPNs say.
            # Both lookups are dictionary lookups, so the join is linear in the number of rows.
            index = by_upn_no_id if u.id else by_upn
            picked = index.get(u.upn.lower(), [])
        rows = [registration[n] for n in picked]
        used.update(picked)
        if not rows:
            missing_from_report += 1
        records.append(
            _record(
                u.upn,
                u.mail,
                u.account_enabled,
                u.last_sign_in,
                u.leave,
                _merge_mfa(rows),
                _merge_admin(rows),
            )
        )
    unmatched = [r for n, r in enumerate(registration) if n not in used]
    for r in unmatched:
        records.append(_record(r.upn or r.id or "", None, None, None, None, r.mfa, r.admin))

    notes: list[str] = []
    if users and not any(u.has_sign_in_activity for u in users):
        notes.append(
            f"no Entra user has signInActivity ({len(users)} user(s)): ID003 reports every user "
            "as never signed in; export with $select=signInActivity (needs Entra ID P1 or P2 "
            "and AuditLog.Read.All)"
        )
    if users and not have_report:
        notes.append(
            "no MFA registration report (entra-mfa.json): MFA and admin status are unknown "
            f"for all {len(users)} Entra user(s), so ID004 cannot fire"
        )
    if users and have_report and missing_from_report:
        notes.append(
            f"{missing_from_report} Entra user(s) are missing from the MFA registration report: "
            "their MFA and admin status are unknown, so ID004 cannot evaluate them"
        )
    if unmatched:
        notes.append(
            f"{len(unmatched)} MFA registration row(s) match no Entra user: kept as Entra "
            "records with no sign-in data, so ID003 reports them as never signed in"
        )
    notes += paging_warnings(users_pages, report_pages)
    return records, tuple(notes)


# Privilege unknown (Red Team M1): accounts whose isPrivileged is missing or null, so ID004
# cannot evaluate them.
REPORT_MISSING_REASON = "entra mfa report missing (ID004 not evaluated)"


def report_gap_reason(n: int) -> str:
    return f"entra mfa report: {n} enabled user(s) missing (ID004 not evaluated)"


def simple_gap_reason(n: int) -> str:
    return f"entra isPrivileged missing or null: {n} enabled user(s) (ID004 not evaluated)"


def privilege_identifier(record: dict[str, Any]) -> str:
    """Identifier of an Entra record: the userPrincipalName, plus `` (mail)`` only when ``mail``
    differs from it case-insensitively. A record without a UPN falls back to ``mail``."""
    upn = record.get("userPrincipalName")
    mail = record.get("mail")
    upn = upn if isinstance(upn, str) and upn else None
    mail = mail if isinstance(mail, str) and mail else None
    if upn is None:
        return mail or "(no identifier)"
    if mail is not None and mail.lower() != upn.lower():
        return f"{upn} ({mail})"
    return upn


def privilege_unknown(
    records: list[Any], *, graph: bool, report_supplied: bool
) -> tuple[int, tuple[str, ...], int, tuple[str, ...]]:
    """(enabled count, enabled identifiers, disabled count, incomplete reasons).

    An account is privilege-unknown when its ``isPrivileged`` is missing or null. Enabled means
    ``accountEnabled`` true or null; disabled accounts (``accountEnabled`` false) are counted
    separately, because Microsoft's registration report does not cover disabled users.
    ``graph`` is true when the Graph envelope format was used; ``report_supplied`` when an MFA
    registration report file was read.
    """
    enabled: list[str] = []
    disabled = 0
    for r in records:
        if not isinstance(r, dict) or r.get("isPrivileged") is not None:
            continue
        if r.get("accountEnabled") is False:
            disabled += 1
        else:
            enabled.append(privilege_identifier(r))
    reasons: list[str] = []
    if graph and not report_supplied:
        reasons.append(REPORT_MISSING_REASON)
    elif enabled and graph:
        reasons.append(report_gap_reason(len(enabled)))
    elif enabled:
        reasons.append(simple_gap_reason(len(enabled)))
    return len(enabled), tuple(sorted(set(enabled))), disabled, tuple(reasons)
