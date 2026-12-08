"""Red Team M1 on PR #39 (e36d8b8): a privileged Entra or admin Okta account with missing or
null MFA only added to the run-details mfa_unknown count and got no finding, so dropping the
MFA field from the export hid a critical ID004. Unknown MFA on these accounts now fails closed:
ID004 critical with the reason "Privileged account: MFA status unknown".
"""

import json

import pytest

from linchpin import cli
from linchpin.models import parse_ts
from linchpin.rules import identity_findings

NOW = parse_ts("2026-12-01T00:00:00Z")
RECENT = "2026-11-30T00:00:00Z"
MISSING = object()
UNKNOWN_REASON = "Privileged account: MFA status unknown"
FALSE_REASON = "Privileged account without MFA"


def empty():
    return {"entra": [], "okta": [], "crowd": [], "bitbucket": {"users": [], "events": []}}


def id004(findings):
    return [f for f in findings if f.rule_id == "ID004"]


CASES = [
    ("entra", "mail", "isPrivileged", "mfaRegistered"),
    ("okta", "email", "isAdmin", "mfaEnrolled"),
]


def rec(source, id_key, priv_key, mfa_key, mfa, **extra):
    u = {id_key: f"{source}-acct@example.com", priv_key: True}
    u["lastSignInDateTime" if source == "entra" else "lastLogin"] = RECENT
    if source == "okta":
        u["status"] = "ACTIVE"
    if mfa is not MISSING:
        u[mfa_key] = mfa
    u.update(extra)
    return u


@pytest.mark.parametrize(("source", "id_key", "priv_key", "mfa_key"), CASES)
@pytest.mark.parametrize("mfa", [MISSING, None])
def test_unknown_mfa_privileged_fails_closed_critical_id004(source, id_key, priv_key, mfa_key, mfa):
    d = empty()
    d[source] = [rec(source, id_key, priv_key, mfa_key, mfa)]
    [f] = id004(identity_findings(d, NOW))
    assert f.severity == "critical"
    assert f.user == f"{source}-acct@example.com"
    assert f.source == source
    assert f.reason == UNKNOWN_REASON
    assert f.evidence == {f"{source}.{priv_key}": True, f"{source}.{mfa_key}": None,
                          "mfa": "unknown"}  # fmt: skip


@pytest.mark.parametrize(("source", "id_key", "priv_key", "mfa_key"), CASES)
def test_explicit_false_keeps_reason_and_adds_mfa_false(source, id_key, priv_key, mfa_key):
    d = empty()
    d[source] = [rec(source, id_key, priv_key, mfa_key, False)]
    [f] = id004(identity_findings(d, NOW))
    assert f.severity == "critical"
    assert f.reason == FALSE_REASON
    assert f.evidence == {f"{source}.{priv_key}": True, f"{source}.{mfa_key}": False,
                          "mfa": "false"}  # fmt: skip


@pytest.mark.parametrize(("source", "id_key", "priv_key", "mfa_key"), CASES)
@pytest.mark.parametrize("mfa", [MISSING, None, False])
def test_non_privileged_no_id004(source, id_key, priv_key, mfa_key, mfa):
    d = empty()
    u = rec(source, id_key, priv_key, mfa_key, mfa)
    u[priv_key] = False
    d[source] = [u]
    assert id004(identity_findings(d, NOW)) == []


@pytest.mark.parametrize(("source", "id_key", "priv_key", "mfa_key"), CASES)
def test_mfa_true_no_id004(source, id_key, priv_key, mfa_key):
    d = empty()
    d[source] = [rec(source, id_key, priv_key, mfa_key, True)]
    assert id004(identity_findings(d, NOW)) == []


def test_disabled_privileged_unknown_mfa_same_as_explicit_false():
    """ID004 does not skip disabled privileged accounts for explicit false, so unknown MFA
    is treated the same way."""
    d = empty()
    d["entra"] = [
        {"mail": "d1@x.com", "isPrivileged": True, "accountEnabled": False},
        {"mail": "d2@x.com", "isPrivileged": True, "accountEnabled": False, "mfaRegistered": False},
    ]
    d["okta"] = [
        {"email": "s1@x.com", "isAdmin": True, "status": "SUSPENDED"},
        {"email": "s2@x.com", "isAdmin": True, "status": "DEPROVISIONED", "mfaEnrolled": False},
    ]
    got = sorted((f.user, f.reason) for f in id004(identity_findings(d, NOW)))
    assert got == [
        ("d1@x.com", UNKNOWN_REASON),
        ("d2@x.com", FALSE_REASON),
        ("s1@x.com", UNKNOWN_REASON),
        ("s2@x.com", FALSE_REASON),
    ]


def write_poc(directory):
    (directory / "entra.json").write_text(
        json.dumps(
            [
                {
                    "mail": "priv-unknown@example.com",
                    "isPrivileged": True,
                    "lastSignInDateTime": RECENT,
                }
            ]  # fmt: skip
        ),
        encoding="utf-8",
    )
    (directory / "okta.json").write_text(
        json.dumps(
            [
                {
                    "email": "admin-unknown@example.com",
                    "isAdmin": True,
                    "status": "ACTIVE",
                    "lastLogin": RECENT,
                }
            ]  # fmt: skip
        ),
        encoding="utf-8",
    )
    (directory / "crowd.json").write_text("[]", encoding="utf-8")
    (directory / "bitbucket.json").write_text('{"users": [], "events": []}', encoding="utf-8")


@pytest.mark.parametrize("fmt", ["table", "json", "csv", "markdown"])
def test_red_team_poc_cli(tmp_path, capsys, fmt):
    write_poc(tmp_path)
    code = cli.main(["identity", "--data", str(tmp_path), "--now", "2026-12-01T00:00:00Z",
                     "--format", fmt])  # fmt: skip
    out = capsys.readouterr().out
    assert code == 0
    assert "No findings." not in out
    if fmt == "json":
        doc = json.loads(out)
        got = [
            (f["rule_id"], f["severity"], f["user"], f["source"], f["reason"], f["evidence"])
            for f in doc["findings"]
        ]
        assert ("ID004", "critical", "priv-unknown@example.com", "entra", UNKNOWN_REASON,
                {"entra.isPrivileged": True, "entra.mfaRegistered": None,
                 "mfa": "unknown"}) in got  # fmt: skip
        assert ("ID004", "critical", "admin-unknown@example.com", "okta", UNKNOWN_REASON,
                {"okta.isAdmin": True, "okta.mfaEnrolled": None,
                 "mfa": "unknown"}) in got  # fmt: skip
        assert doc["mfa_unknown"] == 2
    elif fmt == "markdown":
        # Markdown writes ':' as a character reference plus a word joiner.
        assert out.count(UNKNOWN_REASON.replace(":", "&#58;&#8288;")) == 2
    else:
        assert out.count(UNKNOWN_REASON) == 2
        assert "priv-unknown@example.com" in out and "admin-unknown@example.com" in out
