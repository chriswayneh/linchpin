"""Explainable detection rules.

Identity hygiene:
  ID001 orphaned app account (no Entra/Okta identity)
  ID002 disabled in IdP but active in an app
  ID003 stale login (> stale_days)
  ID004 privileged without MFA
Insider signals:
  SIG001 off-hours mass repo access
  SIG002 recent leaver activity
"""

from __future__ import annotations

import unicodedata
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any

from .loader import NEVER_VALUES
from .models import Finding, norm_email, parse_ts

RULES = {
    "ID001": "Orphaned app account: active in an app with no Entra or Okta identity",
    "ID002": "Disabled in IdP but still active in an app",
    "ID003": "Stale login: no authentication within the stale window",
    "ID004": "Privileged account without MFA",
    "ID005": "Duplicate identity: several records in one export share a normalized email",
    "SIG001": "Off-hours mass repository access",
    "SIG002": "Activity by a recent leaver after their leave date",
}


NO_EMAIL = "(no email)"


def display_id(u: dict[str, Any], source: str | None = None) -> str:
    """Best identifier for a finding, else ``(no email)``.

    With ``source``, the record's correlation key (see ``_match_key``) comes first, so a finding
    is labeled with the same identity it is matched on. Then email/mail/UPN, then
    login/name/username.
    """
    if source is not None and (key := _match_key(source, u)):
        return key
    for key in ("email", "mail", "userPrincipalName"):
        value = u.get(key)
        if isinstance(value, str) and (email := norm_email(value)):
            return email
    for key in ("login", "name", "username"):
        value = u.get(key)
        if ident := norm_email(value if isinstance(value, str) else None):
            return ident  # lowercased, matching how identities are compared
    return NO_EMAIL


def _match_key(source: str, u: dict[str, Any]) -> str:
    """Normalized email used to correlate a record ("" when it has none)."""
    if source == "entra":
        return norm_email(u.get("mail")) or norm_email(u.get("userPrincipalName"))
    if source == "okta":
        return norm_email(u.get("email")) or norm_email(u.get("login"))
    return norm_email(u.get("email"))


def _records(data: dict[str, Any], source: str) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = (
        data["bitbucket"]["users"] if source == "bitbucket" else data[source]
    )
    return records


def _idp_index(data: dict[str, Any]) -> dict[str, dict[str, list[dict[str, Any]]]]:
    """Index every Entra and Okta record by normalized email, in file order.

    Duplicate policy: all duplicate records are kept, so ID002 fires when ANY of them is
    disabled (order-independent; a duplicate can never hide a disabled account). ID005 reports
    the duplicates.
    """
    idx: dict[str, dict[str, list[dict[str, Any]]]] = defaultdict(lambda: defaultdict(list))
    for source in ("entra", "okta"):
        for u in data[source]:
            if email := _match_key(source, u):
                idx[email][source].append(u)
    return idx


_DUP_EVIDENCE_FIELDS = (
    "email",
    "mail",
    "userPrincipalName",
    "login",
    "name",
    "username",
    "status",
    "accountEnabled",
    "active",
)


def _duplicate_findings(data: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    for source in ("entra", "okta", "crowd", "bitbucket"):
        groups: dict[str, list[int]] = defaultdict(list)
        for i, u in enumerate(_records(data, source)):
            if key := _match_key(source, u):
                groups[key].append(i)
        for email, indexes in groups.items():
            if len(indexes) < 2:
                continue
            records = [
                {
                    "index": i,
                    **{
                        k: _records(data, source)[i][k]
                        for k in _DUP_EVIDENCE_FIELDS
                        if k in _records(data, source)[i]
                    },
                }
                for i in indexes
            ]
            findings.append(
                Finding(
                    "ID005",
                    "medium",
                    email,
                    source,
                    RULES["ID005"],
                    {"count": len(indexes), "first_index": indexes[0], "records": records},
                )
            )
    return findings


def _apps(data: dict[str, Any]) -> list[tuple[str, str, dict[str, Any]]]:
    out = [("crowd", norm_email(u.get("email")), u) for u in data["crowd"]]
    out += [("bitbucket", norm_email(u.get("email")), u) for u in data["bitbucket"]["users"]]
    # Accounts with no email cannot be correlated; skip rather than match on "".
    return [row for row in out if row[1]]


# Okta user statuses (https://help.okta.com/en-us/content/topics/users-groups-profiles/
# usgp-end-user-states.htm), grouped by what they mean for access:
# - live: the account can sign in, or gets access back by unlocking or resetting/changing the
#   password. Counted as enabled.
# - pending: created but not activated yet (STAGED) or waiting for the user to finish
#   activation (PROVISIONED). Neither enabled nor disabled.
# - disabled: an admin suspended or deactivated the account.
# A non-null status is normalized before matching: NFKC (fullwidth letters become ASCII),
# surrounding whitespace stripped, uppercased. So "suspended", " Suspended " and the fullwidth
# form all match SUSPENDED.
# - null or missing: unknown. Never fires ID002, not listed as unrecognized.
# - non-null but still not one of the 8 after normalizing (e.g. "", "DELETED", a Cyrillic
#   lookalike): unrecognized. ID002 fails closed and treats it as possibly disabled. It is
#   listed in the run details (unknown_okta_statuses) with a stderr warning.
# ID003 checks live, unknown and unrecognized Okta statuses.
OKTA_LIVE_STATUSES = frozenset({"ACTIVE", "PASSWORD_EXPIRED", "LOCKED_OUT", "RECOVERY"})
OKTA_PENDING_STATUSES = frozenset({"STAGED", "PROVISIONED"})
OKTA_DISABLED_STATUSES = frozenset({"SUSPENDED", "DEPROVISIONED"})
# ID003 (stale login) skips accounts that are disabled or not activated yet; live, unknown and
# unrecognized Okta statuses are checked.
OKTA_ID003_SKIP_STATUSES = OKTA_PENDING_STATUSES | OKTA_DISABLED_STATUSES


def normalize_okta_status(status: str) -> str:
    """NFKC, strip surrounding whitespace, uppercase."""
    return unicodedata.normalize("NFKC", status).strip().upper()


def okta_status_group(status: Any) -> str:
    """``absent`` (null/missing), ``live``, ``pending``, ``disabled`` or ``unrecognized``."""
    if status is None:
        return "absent"
    norm = normalize_okta_status(status) if isinstance(status, str) else ""
    if norm in OKTA_LIVE_STATUSES:
        return "live"
    if norm in OKTA_PENDING_STATUSES:
        return "pending"
    if norm in OKTA_DISABLED_STATUSES:
        return "disabled"
    return "unrecognized"


def unknown_okta_statuses(data: dict[str, Any]) -> tuple[str, ...]:
    """Sorted distinct raw Okta ``status`` values that are unrecognized (see
    ``okta_status_group``), across every Okta record, correlated or not."""
    return tuple(
        sorted(
            {
                st
                for u in data["okta"]
                if (st := u.get("status")) is not None and okta_status_group(st) == "unrecognized"
            }
        )
    )


def identity_findings(data: dict[str, Any], now: datetime, stale_days: int = 90) -> list[Finding]:
    findings: list[Finding] = _duplicate_findings(data)
    idp = _idp_index(data)

    for source, email, u in _apps(data):
        if not u.get("active"):
            continue
        rec = idp.get(email)
        if not rec:
            findings.append(
                Finding(
                    "ID001",
                    "high",
                    email,
                    source,
                    RULES["ID001"],
                    {"email": email, "active": True, "idp_sources_checked": ["entra", "okta"]},
                )
            )
            continue
        # Every duplicate record is checked; evidence lists each disabled value once, sorted, so
        # it is identical whatever the file order. A null or missing value is unknown, not
        # disabled. Known disabled statuses are listed normalized (SUSPENDED/DEPROVISIONED);
        # unrecognized non-null statuses fail closed and are listed raw, safely with ascii().
        disabled: dict[str, Any] = {}
        if any(r.get("accountEnabled") is False for r in rec.get("entra", [])):
            disabled["entra.accountEnabled"] = [False]
        okta_bad: set[str] = set()
        okta_unrecognized: set[str] = set()
        for r in rec.get("okta", []):
            st = r.get("status")
            group = okta_status_group(st)
            if group == "disabled" and isinstance(st, str):
                okta_bad.add(normalize_okta_status(st))
            elif group == "unrecognized" and isinstance(st, str):
                okta_unrecognized.add(st)
        if okta_bad:
            disabled["okta.status"] = sorted(okta_bad)
        if okta_unrecognized:
            disabled["okta.status_unrecognized"] = [ascii(v) for v in sorted(okta_unrecognized)]
        if disabled:
            reason = RULES["ID002"]
            if okta_unrecognized:
                shown = ", ".join(disabled["okta.status_unrecognized"])
                reason += f" (unrecognized Okta status: {shown}; treated as possibly disabled)"
            findings.append(
                Finding(
                    "ID002",
                    "high",
                    email,
                    source,
                    reason,
                    {**disabled, f"{source}.active": True},
                )
            )

    cutoff = now - timedelta(days=stale_days)
    for source, ts_field in SIGN_IN_SOURCES:  # null/missing active = unknown, checked
        for u in data[source]:
            if id003_skipped(source, u):
                continue
            raw = u.get(ts_field)
            if is_never_signed_in(raw):
                findings.append(
                    Finding(
                        "ID003",
                        "medium",
                        display_id(u, source),
                        source,
                        NEVER_SIGNED_IN_REASON,
                        {
                            f"{source}.{ts_field}": raw,
                            "days_since": None,
                            "stale_days": stale_days,
                            "sign_in": SIGN_IN_NEVER,
                        },
                    )
                )
                continue
            last = parse_ts(raw)
            if last is not None and last < cutoff:
                email = display_id(u, source)
                days = (now - last).days
                findings.append(
                    Finding(
                        "ID003",
                        "medium",
                        email,
                        source,
                        RULES["ID003"],
                        {
                            f"{source}.{ts_field}": raw,
                            "days_since": days,
                            "stale_days": stale_days,
                            "sign_in": SIGN_IN_STALE,
                        },
                    )
                )

    for source, priv_field in (("entra", "isPrivileged"), ("okta", "isAdmin")):
        mfa_field = MFA_FIELDS[source]
        for u in data[source]:
            if not u.get(priv_field):
                continue
            mfa = u.get(mfa_field)
            if mfa is False:
                reason, label = RULES["ID004"], MFA_FALSE
            elif mfa is None:  # missing or null: unknown, fail closed
                reason, label = MFA_UNKNOWN_REASON, MFA_UNKNOWN
            else:
                continue
            findings.append(
                Finding(
                    "ID004",
                    "critical",
                    display_id(u, source),
                    source,
                    reason,
                    {f"{source}.{priv_field}": True, f"{source}.{mfa_field}": mfa, "mfa": label},
                )
            )
    return _sorted(findings)


# (source, last sign-in field) for the identity sources ID003 evaluates.
SIGN_IN_SOURCES = (
    ("entra", "lastSignInDateTime"),
    ("okta", "lastLogin"),
    ("crowd", "lastAuthenticated"),
)

SIGN_IN_STALE = "stale"
SIGN_IN_NEVER = "never"
NEVER_SIGNED_IN_REASON = "Never signed in: no recorded sign-in"


def is_never_signed_in(value: Any) -> bool:
    """True when a last sign-in value says the account never signed in: missing, null, empty
    string, or the explicit ``never`` / ``Never`` / ``NEVER`` (the loader rejects other
    spellings and other non-ISO strings)."""
    return value is None or value == "" or (isinstance(value, str) and value in NEVER_VALUES)


MFA_FIELDS = {"entra": "mfaRegistered", "okta": "mfaEnrolled"}
MFA_FALSE = "false"
MFA_UNKNOWN = "unknown"
MFA_UNKNOWN_REASON = "Privileged account: MFA status unknown"


def id003_skipped(source: str, u: dict[str, Any]) -> bool:
    """Accounts ID003 does not evaluate: disabled in the IdP (any source), and Okta pending
    (STAGED, PROVISIONED)."""
    if source == "okta":
        return okta_status_group(u.get("status")) in ("pending", "disabled")
    active_field = "accountEnabled" if source == "entra" else "active"
    state = u.get(active_field)
    return state is not None and state is not True


def never_signed_in_count(data: dict[str, Any]) -> int:
    """Number of Entra, Okta and Crowd records ID003 evaluates whose last sign-in is never
    signed in (missing, null, empty or explicit never)."""
    n = 0
    for source, ts_field in SIGN_IN_SOURCES:
        for u in data[source]:
            if not id003_skipped(source, u) and is_never_signed_in(u.get(ts_field)):
                n += 1
    return n


def mfa_unknown_count(data: dict[str, Any]) -> int:
    """Number of privileged Entra (isPrivileged) and admin Okta (isAdmin) records whose MFA
    field is missing or null: MFA status unknown. ID004 fails closed and reports each of these
    as critical with the reason "Privileged account: MFA status unknown"."""
    n = 0
    for source, priv_field in (("entra", "isPrivileged"), ("okta", "isAdmin")):
        for u in data[source]:
            if u.get(priv_field) and u.get(MFA_FIELDS[source]) is None:
                n += 1
    return n


def is_off_hours(ts: datetime, start: int = 7, end: int = 20) -> bool:
    """Weekend, or outside [start, end) hours UTC."""
    return ts.weekday() >= 5 or not (start <= ts.hour < end)


def signal_findings(
    data: dict[str, Any], now: datetime, mass_threshold: int = 10, leaver_window_days: int = 30
) -> list[Finding]:
    findings: list[Finding] = []
    events = data["bitbucket"]["events"]

    buckets: dict[tuple[str, str], list[tuple[datetime, dict[str, Any]]]] = defaultdict(list)
    for e in events:
        ts = parse_ts(e.get("timestamp"))
        email = norm_email(e.get("email"))
        # anonymous events are never merged; events after --now never count
        if email and ts and ts <= now and is_off_hours(ts):
            buckets[(email, ts.date().isoformat())].append((ts, e))
    for (email, day), timed in sorted(buckets.items()):
        timed.sort(key=lambda pair: pair[0])  # by parsed UTC time, not string order
        evs = [e for _, e in timed]
        repos = _repos(evs)
        if len(repos) >= mass_threshold:
            findings.append(
                Finding(
                    "SIG001",
                    "high",
                    email,
                    "bitbucket",
                    RULES["SIG001"],
                    {
                        "date": day,
                        "distinct_repos": len(repos),
                        "threshold": mass_threshold,
                        "repos": repos,
                        "first": evs[0]["timestamp"],
                        "last": evs[-1]["timestamp"],
                    },
                )
            )

    # Index timed events by normalized email once: O(events + leavers), not O(events x leavers).
    by_email: dict[str, list[tuple[datetime, dict[str, Any]]]] = defaultdict(list)
    for e in events:
        if (key := norm_email(e.get("email"))) and (ts := parse_ts(e.get("timestamp"))):
            by_email[key].append((ts, e))

    window = now - timedelta(days=leaver_window_days)
    for u in data["entra"]:
        leave = parse_ts(u.get("employeeLeaveDateTime"))
        if not leave or not window <= leave <= now:  # future leave dates never fire
            continue
        email = norm_email(u.get("mail")) or norm_email(u.get("userPrincipalName"))
        if not email:  # an anonymous leaver must never match anonymous events
            continue
        after = sorted(
            ((ts, e) for ts, e in by_email.get(email, []) if leave < ts <= now),
            key=lambda pair: pair[0],
        )
        if after:
            findings.append(
                Finding(
                    "SIG002",
                    "critical",
                    email,
                    "bitbucket",
                    RULES["SIG002"],
                    {
                        "entra.employeeLeaveDateTime": u["employeeLeaveDateTime"],
                        "events_after_leave": len(after),
                        "repos": _repos([e for _, e in after]),
                        "last_event": after[-1][1]["timestamp"],
                    },
                )
            )
    return _sorted(findings)


def _repos(events: list[dict[str, Any]]) -> list[str]:
    """Distinct, sorted repo names; events with a missing/None/non-string repo are skipped."""
    return sorted({r for e in events if isinstance(r := e.get("repo"), str) and r})


def _sorted(findings: list[Finding]) -> list[Finding]:
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    return sorted(findings, key=lambda f: (order.get(f.severity, 9), f.rule_id, f.user, f.source))
