"""QE Low on PR #39 (797e002): nothing pinned the ID003 stale boundary. Changing
``last < cutoff`` to ``last <= cutoff`` left all tests passing. ID003 is stale only when the
last sign-in is strictly older than ``now - stale_days``.
"""

from datetime import datetime, timedelta, timezone

import pytest

from linchpin.rules import identity_findings

NOW = datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc)
SIGNIN = [
    ("entra", "lastSignInDateTime"),
    ("okta", "lastLogin"),
    ("crowd", "lastAuthenticated"),
]
BOUNDARY = [
    ("exactly 90 days", timedelta(days=90), False),
    ("90 days plus 1 second", timedelta(days=90, seconds=1), True),
    ("89 days", timedelta(days=89), False),
]


def empty():
    return {"entra": [], "okta": [], "crowd": [], "bitbucket": {"users": [], "events": []}}


def record(source, ts_field, age):
    key = "mail" if source == "entra" else "email"
    u = {key: "b@x.com", ts_field: (NOW - age).isoformat().replace("+00:00", "Z")}
    if source == "okta":
        u["status"] = "ACTIVE"
    return u


@pytest.mark.parametrize(("source", "ts_field"), SIGNIN)
@pytest.mark.parametrize(("label", "age", "stale"), BOUNDARY, ids=[b[0] for b in BOUNDARY])
@pytest.mark.parametrize("stale_days", [90, 30])
def test_id003_stale_boundary(source, ts_field, label, age, stale, stale_days):
    if stale_days != 90:
        age = age - timedelta(days=90 - stale_days)  # same relative offsets around 30 days
    d = empty()
    d[source] = [record(source, ts_field, age)]
    found = [f for f in identity_findings(d, NOW, stale_days=stale_days) if f.rule_id == "ID003"]
    assert len(found) == (1 if stale else 0), (source, label, stale_days)
    if stale:
        assert found[0].evidence["sign_in"] == "stale"
        assert found[0].evidence["stale_days"] == stale_days
