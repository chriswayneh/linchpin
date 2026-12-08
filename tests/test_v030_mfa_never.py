"""v0.3 PR 3: MFA reported as unknown when the data is missing, and never signed in labeled
separately from stale.

Before: ID004 fired for a privileged account whose MFA field was missing or null (falsy), so
missing data silently counted as "no MFA". ID003 reported a missing, null or empty last
sign-in as "Stale login".
"""

import json
from datetime import datetime, timedelta, timezone

import pytest

from linchpin import cli
from linchpin.loader import LoadError, load_dir
from linchpin.rules import identity_findings

NOW = datetime(2026, 10, 1, 15, 0, tzinfo=timezone.utc)
OLD = (NOW - timedelta(days=200)).isoformat().replace("+00:00", "Z")
RECENT = (NOW - timedelta(days=1)).isoformat().replace("+00:00", "Z")
MISSING = object()


def empty():
    return {"entra": [], "okta": [], "crowd": [], "bitbucket": {"users": [], "events": []}}


def ids(findings, rule):
    return [f for f in findings if f.rule_id == rule]


def write(directory, **files):
    for name in ("entra", "okta", "crowd"):
        files.setdefault(name, [])
    files.setdefault("bitbucket", {"users": [], "events": []})
    for name, content in files.items():
        (directory / f"{name}.json").write_text(json.dumps(content), encoding="utf-8")


def run_cli(capsys, *argv):
    code = cli.main(list(argv))
    cap = capsys.readouterr()
    return code, cap.out, cap.err


def entra_priv(mfa):
    u = {"mail": "p@x.com", "isPrivileged": True, "lastSignInDateTime": RECENT}
    if mfa is not MISSING:
        u["mfaRegistered"] = mfa
    return u


def okta_admin(mfa):
    u = {"email": "a@x.com", "isAdmin": True, "status": "ACTIVE", "lastLogin": RECENT}
    if mfa is not MISSING:
        u["mfaEnrolled"] = mfa
    return u


# ---- ID004: unknown MFA on privileged/admin accounts fails closed (Red Team M1, PR #39) ---
# These tests first asserted that missing/null MFA gave no ID004 (e36d8b8). Red Team M1 showed
# that let a shaped export hide a critical finding, so unknown MFA now fires ID004 critical.


@pytest.mark.parametrize("mfa", [MISSING, None])
def test_id004_entra_missing_or_null_mfa_fails_closed(mfa):
    d = empty()
    d["entra"] = [entra_priv(mfa)]
    [f] = ids(identity_findings(d, NOW), "ID004")
    assert (f.severity, f.reason) == ("critical", "Privileged account: MFA status unknown")
    assert f.evidence["mfa"] == "unknown"


@pytest.mark.parametrize("mfa", [MISSING, None])
def test_id004_okta_missing_or_null_mfa_fails_closed(mfa):
    d = empty()
    d["okta"] = [okta_admin(mfa)]
    [f] = ids(identity_findings(d, NOW), "ID004")
    assert (f.severity, f.reason) == ("critical", "Privileged account: MFA status unknown")
    assert f.evidence["mfa"] == "unknown"


def test_id004_explicit_false_still_fires_critical():
    d = empty()
    d["entra"] = [entra_priv(False)]
    d["okta"] = [okta_admin(False)]
    found = ids(identity_findings(d, NOW), "ID004")
    by_source = {f.source: f for f in found}
    assert sorted(by_source) == ["entra", "okta"]
    assert all(f.severity == "critical" for f in found)
    assert all(f.reason == "Privileged account without MFA" for f in found)
    assert by_source["entra"].evidence["entra.mfaRegistered"] is False
    assert by_source["okta"].evidence["okta.mfaEnrolled"] is False


@pytest.mark.parametrize("mfa", [True])
def test_id004_mfa_true_does_not_fire(mfa):
    d = empty()
    d["entra"] = [entra_priv(mfa)]
    d["okta"] = [okta_admin(mfa)]
    assert ids(identity_findings(d, NOW), "ID004") == []


# ---- ID003: never signed in vs stale ---------------------------------------------------

SIGNIN = [
    ("entra", "lastSignInDateTime", "accountEnabled"),
    ("okta", "lastLogin", "status"),
    ("crowd", "lastAuthenticated", "active"),
]


def record(source, ts_field, ts):
    key = "mail" if source == "entra" else "email"
    u = {key: "n@x.com"}
    if source == "okta":
        u["status"] = "ACTIVE"
    if ts is not MISSING:
        u[ts_field] = ts
    return u


@pytest.mark.parametrize(("source", "ts_field", "_active"), SIGNIN)
@pytest.mark.parametrize("ts", [MISSING, None, "", "never", "Never", "NEVER"])
def test_id003_never_signed_in_is_labeled_separately(source, ts_field, _active, ts):
    d = empty()
    d[source] = [record(source, ts_field, ts)]
    [f] = ids(identity_findings(d, NOW), "ID003")
    assert f.source == source
    assert f.reason == "Never signed in: no recorded sign-in"
    assert f.evidence["sign_in"] == "never"
    assert f.evidence[f"{source}.{ts_field}"] == (None if ts is MISSING else ts)
    assert f.evidence["days_since"] is None


@pytest.mark.parametrize(("source", "ts_field", "_active"), SIGNIN)
def test_id003_old_sign_in_is_stale(source, ts_field, _active):
    d = empty()
    d[source] = [record(source, ts_field, OLD)]
    [f] = ids(identity_findings(d, NOW), "ID003")
    assert f.reason == "Stale login: no authentication within the stale window"
    assert f.evidence["sign_in"] == "stale"
    assert f.evidence["days_since"] == 200
    assert f.evidence["stale_days"] == 90


@pytest.mark.parametrize(("source", "ts_field", "_active"), SIGNIN)
def test_id003_recent_sign_in_no_finding(source, ts_field, _active):
    d = empty()
    d[source] = [record(source, ts_field, RECENT)]
    assert ids(identity_findings(d, NOW), "ID003") == []


def test_never_value_is_case_sensitive_other_spellings_rejected(tmp_path):
    write(tmp_path, okta=[{"email": "n@x.com", "lastLogin": "nEver"}])
    with pytest.raises(LoadError, match="invalid ISO-8601 timestamp"):
        load_dir(tmp_path)


@pytest.mark.parametrize("value", ["never", "Never", "NEVER"])
def test_loader_accepts_never_in_sign_in_fields(tmp_path, value):
    write(
        tmp_path,
        entra=[{"mail": "a@x.com", "lastSignInDateTime": value}],
        okta=[{"email": "a@x.com", "lastLogin": value}],
        crowd=[{"email": "a@x.com", "lastAuthenticated": value}],
    )
    load_dir(tmp_path)


def test_loader_rejects_never_in_leave_date(tmp_path):
    write(tmp_path, entra=[{"mail": "a@x.com", "employeeLeaveDateTime": "never"}])
    with pytest.raises(LoadError, match="invalid ISO-8601 timestamp"):
        load_dir(tmp_path)


def test_id003_never_respects_skip_rules():
    d = empty()
    d["okta"] = [
        {"email": "s@x.com", "status": "STAGED"},
        {"email": "x@x.com", "status": "SUSPENDED"},
    ]
    d["entra"] = [{"mail": "d@x.com", "accountEnabled": False}]
    assert ids(identity_findings(d, NOW), "ID003") == []


# ---- run details counts ----------------------------------------------------------------


def counts_dir(tmp_path):
    write(
        tmp_path,
        entra=[
            {"mail": "p1@x.com", "isPrivileged": True, "lastSignInDateTime": RECENT},
            {"mail": "p2@x.com", "isPrivileged": True, "mfaRegistered": None},
            {"mail": "p3@x.com", "isPrivileged": True, "mfaRegistered": False},
            {"mail": "u1@x.com", "isPrivileged": False},
        ],
        okta=[
            {"email": "o1@x.com", "isAdmin": True, "status": "ACTIVE", "lastLogin": "never"},
            {"email": "o2@x.com", "isAdmin": False, "status": "SUSPENDED"},
        ],
        crowd=[{"email": "c1@x.com", "active": True, "lastAuthenticated": OLD}],
    )
    return tmp_path


@pytest.mark.parametrize("command", ["identity", "signals"])
def test_json_run_details_counts(command, tmp_path, capsys):
    code, out, _ = run_cli(capsys, command, "--data", str(counts_dir(tmp_path)), "--format", "json")
    assert code == 0
    doc = json.loads(out)
    assert doc["schema_version"] == 2
    assert doc["mfa_unknown"] == 3  # p1 missing, p2 null, o1 missing; p3 is explicit false
    # never: u1 (missing), p2 (missing), p3 (missing) in entra; o1 ("never") in okta.
    # o2 is SUSPENDED so ID003 skips it; c1 is stale, not never.
    assert doc["never_signed_in"] == 4


def test_text_run_details_counts(tmp_path, capsys):
    d = counts_dir(tmp_path)
    _, table, _ = run_cli(capsys, "identity", "--data", str(d))
    assert "  mfa_unknown:     3" in table.splitlines()
    assert "  never_signed_in: 4" in table.splitlines()
    _, csv_out, _ = run_cli(capsys, "identity", "--data", str(d), "--format", "csv")
    comments = [ln for ln in csv_out.splitlines() if ln.startswith("#")]
    assert "# mfa_unknown: 3" in comments
    assert "# never_signed_in: 4" in comments
    _, md, _ = run_cli(capsys, "identity", "--data", str(d), "--format", "markdown")
    assert "| mfa_unknown | 3 |" in md
    assert "| never_signed_in | 4 |" in md


def test_demo_counts_are_zero_and_finding_count_unchanged(capsys):
    _, out, _ = run_cli(capsys, "identity", "--demo", "--format", "json")
    doc = json.loads(out)
    assert doc["mfa_unknown"] == 0
    assert doc["never_signed_in"] == 0
    assert len(doc["findings"]) == 11


@pytest.mark.parametrize("value", [[], {}, ["never"], 5, True])
def test_loader_non_string_sign_in_is_load_error_not_crash(tmp_path, capsys, value):
    write(tmp_path, entra=[{"mail": "a@x.com", "lastSignInDateTime": value}])
    code, _, err = run_cli(capsys, "identity", "--data", str(tmp_path))
    assert code == 2
    assert "invalid ISO-8601 timestamp" in err


@pytest.mark.parametrize("value", [" never", "never ", "nEver", "never\n"])
def test_loader_rejects_padded_or_other_case_never(tmp_path, value):
    write(tmp_path, crowd=[{"email": "a@x.com", "lastAuthenticated": value}])
    with pytest.raises(LoadError, match="invalid ISO-8601 timestamp"):
        load_dir(tmp_path)
