"""v0.2.1 tests for the 2026-10-15 review findings (written before the fixes)."""

import os
import threading
from datetime import datetime, timezone
from pathlib import Path

import pytest
from conftest import RUN

from linchpin import loader, output, rules
from linchpin.models import Finding
from linchpin.output import to_table
from linchpin.rules import identity_findings, signal_findings

NOW = datetime(2026, 10, 1, 12, tzinfo=timezone.utc)
RECENT = "2026-09-30T00:00:00Z"


def empty():
    return {"entra": [], "okta": [], "crowd": [], "bitbucket": {"users": [], "events": []}}


# 1) a duplicate IdP record must never hide a disabled account, whatever the file order
@pytest.mark.parametrize("order", [0, 1])
def test_duplicate_never_hides_disabled_okta(order):
    a = {"email": "a@x.com", "status": "ACTIVE", "lastLogin": RECENT}
    b = {"email": "A@x.com", "status": "SUSPENDED", "lastLogin": RECENT}
    d = empty()
    d["okta"] = [a, b] if order == 0 else [b, a]
    d["crowd"] = [{"email": "a@x.com", "active": True, "lastAuthenticated": RECENT}]
    [f] = [x for x in identity_findings(d, NOW) if x.rule_id == "ID002"]
    assert f.evidence["okta.status"] == ["SUSPENDED"]


@pytest.mark.parametrize("order", [0, 1])
def test_duplicate_never_hides_disabled_entra(order):
    a = {"mail": "u@x.com", "accountEnabled": True, "lastSignInDateTime": RECENT}
    b = {"mail": "", "userPrincipalName": "U@x.com", "accountEnabled": False}
    d = empty()
    d["entra"] = [a, b] if order == 0 else [b, a]
    d["bitbucket"]["users"] = [{"email": "u@x.com", "active": True}]
    [f] = [x for x in identity_findings(d, NOW) if x.rule_id == "ID002"]
    assert f.evidence["entra.accountEnabled"] == [False]


# 1b) ID002 evidence is identical under every file order: all disabled values, deduped, sorted
def test_id002_evidence_is_order_independent():
    import itertools

    okta = [
        {"email": "a@x.com", "status": "ACTIVE"},
        {"email": "A@x.com", "status": "SUSPENDED"},
        {"email": " a@x.com", "status": "DEPROVISIONED"},
        {"email": "a@X.com", "status": "SUSPENDED"},
        {"email": "a@x.com", "status": None},
    ]
    entra = [
        {"mail": "a@x.com", "accountEnabled": True},
        {"mail": "A@x.com", "accountEnabled": False},
        {"userPrincipalName": "a@x.com", "accountEnabled": None},
    ]
    seen = set()
    for po in itertools.permutations(okta):
        for pe in itertools.permutations(entra):
            d = empty()
            d["okta"], d["entra"] = list(po), list(pe)
            d["crowd"] = [{"email": "a@x.com", "active": True}]
            [f] = [x for x in identity_findings(d, NOW) if x.rule_id == "ID002"]
            seen.add(repr(sorted(f.evidence.items())))
            assert f.evidence["okta.status"] == ["DEPROVISIONED", "SUSPENDED"]
            assert f.evidence["entra.accountEnabled"] == [False]
    assert len(seen) == 1


# 2) SIG001 must ignore events after --now, like SIG002
def test_sig001_ignores_events_after_now():
    d = empty()
    d["bitbucket"]["events"] = [
        {"email": "f@x.com", "repo": f"r{i}", "timestamp": "2026-10-03T02:00:00Z"}
        for i in range(12)
    ]
    assert signal_findings(d, NOW) == []
    assert len(signal_findings(d, datetime(2026, 10, 4, tzinfo=timezone.utc))) == 1


# 3) a finding is labeled with the identifier its source correlates on
def test_display_id_matches_correlation_key():
    d = empty()
    d["entra"] = [
        {
            "email": "alias@x.com",
            "mail": "Real@x.com",
            "isPrivileged": True,
            "mfaRegistered": False,
            "accountEnabled": True,
            "lastSignInDateTime": RECENT,
        }
    ]
    d["okta"] = [
        {
            "email": "o@x.com",
            "login": "other@x.com",
            "isAdmin": True,
            "mfaEnrolled": False,
            "status": "ACTIVE",
            "lastLogin": "2020-01-01T00:00:00Z",
        }
    ]
    users = {(f.rule_id, f.source): f.user for f in identity_findings(d, NOW)}
    assert users[("ID004", "entra")] == "real@x.com"
    assert users[("ID004", "okta")] == "o@x.com"
    assert users[("ID003", "okta")] == "o@x.com"
    assert rules.display_id({"login": "L@x.com"}, "okta") == "l@x.com"
    assert rules.display_id({"name": "Crowd.N"}, "crowd") == "crowd.n"


# 4) one long value must not pad every table row
def test_table_width_is_capped():
    long_user = "u" * 5000 + "@x.com"
    fs = [
        Finding("ID001", "high", long_user, "crowd", "r", {}),
        Finding("ID001", "high", "s@x.com", "crowd", "r", {}),
    ]
    out = to_table(fs, RUN)
    short = [ln for ln in out.splitlines() if "s@x.com" in ln and "evidence" not in ln][0]
    assert len(short) < 200
    assert long_user in out  # never truncated, only not used for padding
    assert 20 <= output.TABLE_MAX_WIDTH <= 80


# 5) SIG002 scans events once, not once per leaver
def test_sig002_scans_events_once(monkeypatch):
    calls = {"n": 0}
    real = rules.norm_email

    def counting(value):
        calls["n"] += 1
        return real(value)

    monkeypatch.setattr(rules, "norm_email", counting)
    d = empty()
    d["entra"] = [
        {"mail": f"l{i}@x.com", "employeeLeaveDateTime": "2026-09-20T00:00:00Z"} for i in range(50)
    ]
    d["bitbucket"]["events"] = [
        {"email": f"l{i % 50}@x.com", "repo": "r", "timestamp": "2026-09-25T10:00:00Z"}
        for i in range(200)
    ]
    fs = signal_findings(d, NOW)
    assert len([f for f in fs if f.rule_id == "SIG002"]) == 50
    assert calls["n"] <= 2 * 200 + 2 * 50  # linear, not 50 x 200


# 5b) SIG002 index keys are normalized emails (mixed case / padded event emails still match)
def test_sig002_matches_unnormalized_event_emails():
    d = empty()
    d["entra"] = [{"mail": "Leaver@X.com", "employeeLeaveDateTime": "2026-09-20T00:00:00Z"}]
    d["bitbucket"]["events"] = [
        {"email": "  LEAVER@x.COM ", "repo": "r1", "timestamp": "2026-09-25T10:00:00Z"},
        {"email": "leaver@x.com\t", "repo": "r2", "timestamp": "2026-09-26T10:00:00Z"},
    ]
    [f] = [x for x in signal_findings(d, NOW) if x.rule_id == "SIG002"]
    assert f.user == "leaver@x.com" and f.evidence["events_after_leave"] == 2
    assert f.evidence["repos"] == ["r1", "r2"]


# 6) a path that passes is_file() but is swapped to a FIFO must be refused, never block.
# No writer ever opens the FIFO: a blocking open would hang, so the load runs in a daemon thread
# and must finish within 1 s.
@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs FIFOs")
def test_fifo_swap_is_refused_without_blocking(tmp_path, monkeypatch):
    fifo = tmp_path / "okta.json"
    os.mkfifo(fifo)
    monkeypatch.setattr(Path, "is_file", lambda self: True)  # the race: checked as a file
    result: dict[str, BaseException] = {}

    def load():
        try:
            loader._read_capped(fifo)
        except BaseException as exc:  # noqa: BLE001 - recorded and asserted below
            result["exc"] = exc

    t = threading.Thread(target=load, daemon=True)
    t.start()
    t.join(timeout=1.0)
    blocked = t.is_alive()
    if blocked:  # pragma: no cover - only on regression: unblock the hung open, then fail
        fd = os.open(fifo, os.O_WRONLY | os.O_NONBLOCK)
        os.close(fd)
        t.join(timeout=5)
    assert not blocked, "loading a FIFO blocked (open without O_NONBLOCK?)"
    assert isinstance(result.get("exc"), loader.LoadError)
    assert "not a regular file" in str(result["exc"])


def test_version_021_docs():
    from linchpin import __version__

    root = Path(__file__).resolve().parents[1]
    assert __version__ == "0.2.1"
    assert 'version = "0.2.1"' in (root / "pyproject.toml").read_text()
    assert "## [0.2.1] - 2026-10-15" in (root / "CHANGELOG.md").read_text()
    # v0.3.0 is the only unreleased section; the 0.2.1 section stays dated.
    changelog_all = (root / "CHANGELOG.md").read_text()
    assert changelog_all.count("Unreleased") == 1
    assert "## [0.3.0] - Unreleased" in changelog_all
    readme = (root / "README.md").read_text()
    assert "fires if any of them is" in readme and "incomplete" in readme
    assert "release-v0.2.1-blue" in readme and "releases/tag/v0.2.1" in readme
    assert "release-v0.2.0" not in readme and "releases/tag/v0.2.0" not in readme
    # The @v0.2.1 install keeps the v0.2.1 sample; the v0.3 sample is in its own section
    # labeled "Unreleased v0.3.0 (main)" with an install-from-main line.
    try_it = readme.split("### Try it\n")[1].split("### Unreleased v0.3.0 (main)\n")[0]
    v030 = readme.split("### Unreleased v0.3.0 (main)\n")[1].split("### Install\n")[0]
    assert "linchpin.git@v0.2.1" in try_it and "Real output from v0.2.1." in try_it
    assert "Run details" not in try_it and "git@main" not in try_it
    assert "linchpin.git@main" in v030 and "Real output from unreleased v0.3.0 (main)" in v030
    assert "Run details" in v030
    assert "Real output from v0.2.0" not in readme and "linchpin.git@v0.2.0" not in readme
    assert "used_for_matching" not in readme and "`first_index`" in readme
    assert "informational" in readme
    roadmap = (root / "ROADMAP.md").read_text()
    assert "v0.2.1 checks every duplicate" in roadmap
    changelog = (root / "CHANGELOG.md").read_text().split("## [0.2.0]")[0]
    assert "### Changed" in changelog and "`used_for_matching`" in changelog
    assert "`first_index`" in changelog
    demo_src = (root / "src" / "linchpin" / "demo.py").read_text()
    assert "used for matching" not in demo_src


# 1c) the sort is real: records are given in reverse-sorted order, so an implementation that
# keeps file order fails, and PYTHONHASHSEED=1 makes a plain set of these values iterate in
# non-sorted order, so an implementation that drops sorted() fails too.
_SORT_SCRIPT = """
import json, sys
from datetime import datetime, timezone
from linchpin.rules import identity_findings
d = {"entra": [], "crowd": [{"email": "a@x.com", "active": True}],
     "okta": [{"email": "a@x.com", "status": s} for s in sys.argv[1:]],
     "bitbucket": {"users": [], "events": []}}
[f] = [x for x in identity_findings(d, datetime(2026, 10, 1, tzinfo=timezone.utc))
       if x.rule_id == "ID002"]
print(json.dumps(f.evidence))
"""


def test_id002_okta_status_list_is_sorted_full_set():
    import json
    import subprocess
    import sys

    # Reverse-sorted input: SUSPENDED before DEPROVISIONED, unrecognized ZZZ .. ARCHIVED.
    statuses = [
        "SUSPENDED",
        "DEPROVISIONED",
        "STAGED",
        "LOCKED_OUT",
        "PROVISIONED",
        "RECOVERY",
        "ZZZ",
        "DELETED",
        "ARCHIVED",
    ]
    env = dict(os.environ, PYTHONHASHSEED="1")
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
    out = subprocess.run(  # noqa: S603
        [sys.executable, "-c", _SORT_SCRIPT, *statuses],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    ).stdout
    ev = json.loads(out)
    # v0.3 Okta status mapping: only SUSPENDED and DEPROVISIONED are disabled.
    assert ev["okta.status"] == ["DEPROVISIONED", "SUSPENDED"]
    # Red Team M1 follow-up: unrecognized non-null statuses fail closed and are listed too.
    assert ev["okta.status_unrecognized"] == ["'ARCHIVED'", "'DELETED'", "'ZZZ'"]
