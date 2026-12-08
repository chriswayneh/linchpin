"""v0.3 PR 2: explicit Okta status mapping for ID002 and ID003.

Okta's documented user statuses (help.okta.com "User account status"):
STAGED, PROVISIONED, ACTIVE, RECOVERY, PASSWORD_EXPIRED, LOCKED_OUT, SUSPENDED, DEPROVISIONED.

Mapping:
- live (enabled):     ACTIVE, PASSWORD_EXPIRED, LOCKED_OUT, RECOVERY
- not yet active:     STAGED, PROVISIONED
- disabled:           SUSPENDED, DEPROVISIONED
- unknown:            null, missing
- unrecognized:       non-null, still not one of the 8 after normalizing (NFKC, strip, upper);
                      ID002 fails closed (Red Team M1 follow-up,
                      tests/test_v030_okta_fail_closed.py)
"""

from datetime import datetime, timedelta, timezone

import pytest

from linchpin.rules import identity_findings

NOW = datetime(2026, 10, 1, 15, 0, tzinfo=timezone.utc)
OLD = (NOW - timedelta(days=200)).isoformat().replace("+00:00", "Z")

LIVE = ["ACTIVE", "PASSWORD_EXPIRED", "LOCKED_OUT", "RECOVERY"]
PENDING = ["STAGED", "PROVISIONED"]
DISABLED = ["SUSPENDED", "DEPROVISIONED"]
ALL_8 = LIVE + PENDING + DISABLED


def empty():
    return {"entra": [], "okta": [], "crowd": [], "bitbucket": {"users": [], "events": []}}


def ids(findings, rule):
    return [f for f in findings if f.rule_id == rule]


# ---- ID002: fires only for SUSPENDED / DEPROVISIONED ---------------------------------


@pytest.mark.parametrize("status", ALL_8)
def test_id002_per_okta_status(status):
    d = empty()
    d["okta"] = [{"email": "a@x.com", "status": status}]
    d["crowd"] = [{"email": "a@x.com", "active": True}]
    found = ids(identity_findings(d, NOW), "ID002")
    if status in DISABLED:
        assert len(found) == 1
        assert found[0].evidence["okta.status"] == [status]
    else:
        assert found == []


def test_id002_null_okta_status_does_not_fire():
    # Red Team M1 follow-up: only null/missing is unknown without firing ID002. A non-null
    # unrecognized value such as "SOMETHING_NEW" or "" now fails closed (see
    # tests/test_v030_okta_fail_closed.py); "active" normalizes to the live status ACTIVE.
    d = empty()
    d["okta"] = [{"email": "a@x.com", "status": None}]
    d["crowd"] = [{"email": "a@x.com", "active": True}]
    assert ids(identity_findings(d, NOW), "ID002") == []


def test_id002_missing_okta_status_does_not_fire():
    d = empty()
    d["okta"] = [{"email": "a@x.com"}]
    d["crowd"] = [{"email": "a@x.com", "active": True}]
    assert ids(identity_findings(d, NOW), "ID002") == []


def test_id002_duplicates_live_plus_disabled_lists_only_disabled():
    d = empty()
    d["okta"] = [
        {"email": "a@x.com", "status": "LOCKED_OUT"},
        {"email": "a@x.com", "status": "STAGED"},
        {"email": "a@x.com", "status": "SUSPENDED"},
    ]
    d["bitbucket"] = {"users": [{"email": "a@x.com", "active": True}], "events": []}
    [f] = ids(identity_findings(d, NOW), "ID002")
    assert f.evidence["okta.status"] == ["SUSPENDED"]


# ---- ID003: checks live and unknown statuses; skips pending and disabled -------------


@pytest.mark.parametrize("status", ALL_8)
def test_id003_per_okta_status(status):
    d = empty()
    d["okta"] = [{"email": "a@x.com", "status": status, "lastLogin": OLD}]
    found = ids(identity_findings(d, NOW), "ID003")
    if status in PENDING or status in DISABLED:
        assert found == []
    else:
        assert len(found) == 1
        assert found[0].source == "okta"


@pytest.mark.parametrize("status", [None, "SOMETHING_NEW"])
def test_id003_unknown_okta_status_is_still_checked(status):
    d = empty()
    d["okta"] = [{"email": "a@x.com", "status": status, "lastLogin": OLD}]
    assert len(ids(identity_findings(d, NOW), "ID003")) == 1


def test_mapping_constants_cover_the_eight_documented_statuses():
    from linchpin import rules

    assert set(rules.OKTA_LIVE_STATUSES) == set(LIVE)
    assert set(rules.OKTA_PENDING_STATUSES) == set(PENDING)
    assert set(rules.OKTA_DISABLED_STATUSES) == set(DISABLED)
    assert len(set(LIVE) | set(PENDING) | set(DISABLED)) == 8
