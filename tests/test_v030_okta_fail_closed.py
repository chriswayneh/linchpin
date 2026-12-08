"""v0.3 PR 2 follow-up: Red Team M1. Okta statuses are normalized before matching, and a
non-null status that is still not one of the 8 documented statuses fails closed for ID002.

Normalization: unicodedata.normalize("NFKC", status).strip().upper().
- Known after normalizing: grouped as that documented status (live / pending / disabled).
- Not known after normalizing (e.g. "", "DELETED", a Cyrillic lookalike): unrecognized. ID002
  treats it as possibly disabled; ID003 still checks it. It is listed in the run details as
  unknown_okta_statuses and triggers one stderr warning per run.
- null or missing: unknown, never fires ID002, not listed.
"""

import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from linchpin import cli
from linchpin.rules import identity_findings

NOW = datetime(2026, 10, 1, 15, 0, tzinfo=timezone.utc)
OLD = (NOW - timedelta(days=200)).isoformat().replace("+00:00", "Z")
RECENT = (NOW - timedelta(days=1)).isoformat().replace("+00:00", "Z")

CYRILLIC_SUSPENDED = "\u0405USPENDED"  # U+0405 CYRILLIC CAPITAL LETTER DZE, not Latin S
FULLWIDTH_SUSPENDED = "\uff33\uff35\uff33\uff30\uff25\uff2e\uff24\uff25\uff24"

# Raw values that normalize to the known disabled status SUSPENDED.
NORMALIZES_TO_SUSPENDED = [
    "suspended",
    "Suspended",
    "SUSPENDED ",
    " SUSPENDED",
    "SUSPENDED\u00a0",  # trailing no-break space
    FULLWIDTH_SUSPENDED,
]
# Raw values that are still not one of the 8 after normalizing: unrecognized, fail closed.
UNRECOGNIZED = [CYRILLIC_SUSPENDED, "", "DELETED"]


def empty():
    return {"entra": [], "okta": [], "crowd": [], "bitbucket": {"users": [], "events": []}}


def ids(findings, rule):
    return [f for f in findings if f.rule_id == rule]


def with_okta_status(*statuses, app_active=True, last_login=None):
    d = empty()
    d["okta"] = [{"email": "insider@example.com", "status": st} for st in statuses]
    if last_login is not None:
        for u in d["okta"]:
            u["lastLogin"] = last_login
    d["crowd"] = [{"email": "insider@example.com", "active": app_active}]
    return d


def write(directory: Path, **files):
    """Write the given exports; any other expected export is written empty (complete run)."""
    for name in ("entra", "okta", "crowd"):
        files.setdefault(name, [])
    files.setdefault("bitbucket", {"users": [], "events": []})
    for name, content in files.items():
        (directory / f"{name}.json").write_text(json.dumps(content), encoding="utf-8")


def run_cli(capsys, *argv):
    code = cli.main(list(argv))
    cap = capsys.readouterr()
    return code, cap.out, cap.err


# ---- ID002: normalized known disabled statuses -----------------------------------------


@pytest.mark.parametrize("status", NORMALIZES_TO_SUSPENDED)
def test_id002_status_normalizing_to_suspended_fires_as_suspended(status):
    found = ids(identity_findings(with_okta_status(status), NOW), "ID002")
    assert len(found) == 1
    assert found[0].evidence["okta.status"] == ["SUSPENDED"]
    assert "okta.status_unrecognized" not in found[0].evidence
    assert found[0].reason == "Disabled in IdP but still active in an app"


@pytest.mark.parametrize("status", NORMALIZES_TO_SUSPENDED)
def test_status_normalizing_to_known_is_not_listed_as_unknown(status, tmp_path, capsys):
    write(
        tmp_path,
        okta=[{"email": "insider@example.com", "status": status}],
        crowd=[{"email": "insider@example.com", "active": True}],
    )
    code, out, err = run_cli(capsys, "identity", "--data", str(tmp_path), "--format", "json")
    assert code == 0
    doc = json.loads(out)
    assert doc["unknown_okta_statuses"] == {"count": 0, "values": []}
    assert err == ""
    assert "ID002" in {f["rule_id"] for f in doc["findings"]}


# ---- ID002: unrecognized statuses fail closed ------------------------------------------


@pytest.mark.parametrize("status", UNRECOGNIZED)
def test_id002_unrecognized_status_fails_closed(status):
    found = ids(identity_findings(with_okta_status(status), NOW), "ID002")
    assert len(found) == 1
    f = found[0]
    assert f.evidence["okta.status_unrecognized"] == [ascii(status)]
    assert "okta.status" not in f.evidence
    assert "unrecognized Okta status" in f.reason
    assert ascii(status) in f.reason


@pytest.mark.parametrize("status", UNRECOGNIZED)
def test_id002_unrecognized_status_needs_active_app_account(status):
    d = with_okta_status(status, app_active=False)
    assert ids(identity_findings(d, NOW), "ID002") == []


def test_id002_known_disabled_and_unrecognized_duplicates_both_listed():
    d = with_okta_status("suspended", "DELETED", CYRILLIC_SUSPENDED)
    [f] = ids(identity_findings(d, NOW), "ID002")
    assert f.evidence["okta.status"] == ["SUSPENDED"]
    assert f.evidence["okta.status_unrecognized"] == sorted(
        [ascii("DELETED"), ascii(CYRILLIC_SUSPENDED)]
    )


def test_red_team_poc_lowercase_suspended_fires_id002(tmp_path, capsys):
    # Red Team PoC: base reported ID002 high plus ID003; head 3e341b1 reported only ID003.
    write(
        tmp_path,
        okta=[{"email": "insider@example.com", "status": "suspended"}],
        crowd=[{"email": "insider@example.com", "active": True}],
    )
    code, out, _ = run_cli(capsys, "identity", "--data", str(tmp_path), "--format", "json")
    assert code == 0
    rules = [(f["rule_id"], f["severity"]) for f in json.loads(out)["findings"]]
    assert ("ID002", "high") in rules
    assert ("ID003", "medium") in rules


# ---- live and pending statuses normalize too -------------------------------------------


@pytest.mark.parametrize("status", ["active", " Active ", "\uff21CTIVE", "locked_out"])
def test_id002_lowercase_or_padded_live_status_counts_as_live(status):
    assert ids(identity_findings(with_okta_status(status), NOW), "ID002") == []


@pytest.mark.parametrize("status", ["staged", " Staged ", "provisioned", "\u00a0provisioned\u00a0"])
def test_pending_status_normalizes_no_id002_and_id003_skips(status):
    d = with_okta_status(status, last_login=OLD)
    found = identity_findings(d, NOW)
    assert ids(found, "ID002") == []
    assert [f for f in ids(found, "ID003") if f.source == "okta"] == []


@pytest.mark.parametrize("status", ["staged", " Staged "])
def test_pending_status_variants_are_not_listed_as_unknown(status, tmp_path, capsys):
    write(tmp_path, okta=[{"email": "a@x.com", "status": status}])
    _, out, err = run_cli(capsys, "identity", "--data", str(tmp_path), "--format", "json")
    assert json.loads(out)["unknown_okta_statuses"] == {"count": 0, "values": []}
    assert err == ""


# ---- ID003: unrecognized statuses are still checked; null/missing unchanged --------------


@pytest.mark.parametrize("status", UNRECOGNIZED)
def test_id003_unrecognized_status_is_still_checked(status):
    d = with_okta_status(status, last_login=OLD)
    assert [f for f in ids(identity_findings(d, NOW), "ID003") if f.source == "okta"]


@pytest.mark.parametrize("okta", [{"status": None}, {}])
def test_null_or_missing_status_no_id002_and_not_listed(okta, tmp_path, capsys):
    write(
        tmp_path,
        okta=[{"email": "a@x.com", **okta}],
        crowd=[{"email": "a@x.com", "active": True}],
    )
    code, out, err = run_cli(capsys, "identity", "--data", str(tmp_path), "--format", "json")
    assert code == 0 and err == ""
    doc = json.loads(out)
    assert "ID002" not in {f["rule_id"] for f in doc["findings"]}
    assert doc["unknown_okta_statuses"] == {"count": 0, "values": []}


# ---- run details: unknown_okta_statuses in every format, one stderr warning -------------

UNKNOWN_RAW = ["DELETED", CYRILLIC_SUSPENDED, "", "suspended", "ACTIVE", "staged"]
UNKNOWN_SHOWN = sorted([ascii("DELETED"), ascii(CYRILLIC_SUSPENDED), ascii("")])


def unknown_dir(tmp_path):
    write(
        tmp_path,
        okta=[{"email": f"u{i}@x.com", "status": st} for i, st in enumerate(UNKNOWN_RAW)]
        + [{"email": "dup@x.com", "status": "DELETED"}, {"email": "nul@x.com", "status": None}],
    )
    return tmp_path


def test_json_unknown_okta_statuses_sorted_distinct_ascii(tmp_path, capsys):
    code, out, _ = run_cli(
        capsys, "identity", "--data", str(unknown_dir(tmp_path)), "--format", "json"
    )
    assert code == 0
    doc = json.loads(out)
    assert doc["schema_version"] == 2
    assert doc["unknown_okta_statuses"] == {"count": 3, "values": UNKNOWN_SHOWN}
    assert "\\u0405" in out  # the lookalike is shown escaped, never as a raw lookalike


def test_csv_unknown_okta_statuses_comment_line(tmp_path, capsys):
    _, out, _ = run_cli(capsys, "identity", "--data", str(unknown_dir(tmp_path)), "--format", "csv")
    comments = [ln for ln in out.splitlines() if ln.startswith("#")]
    # CSV comment lines escape ',' as \u002c so each comment is one CSV cell (Red Team M2).
    assert "# unknown_okta_statuses: 3: " + "\\u002c ".join(UNKNOWN_SHOWN) in comments


def test_table_unknown_okta_statuses_run_details(tmp_path, capsys):
    _, out, _ = run_cli(capsys, "identity", "--data", str(unknown_dir(tmp_path)))
    lines = out.splitlines()
    header = next(i for i, ln in enumerate(lines) if ln.startswith("RULE_ID"))
    block = lines[:header]
    expected = "  unknown_okta_statuses: 3: " + ", ".join(UNKNOWN_SHOWN)
    assert expected in block
    # the existing labels keep their v0.3 alignment
    assert "  schema_version:  2" in block


def test_markdown_unknown_okta_statuses_run_details(tmp_path, capsys):
    _, out, _ = run_cli(
        capsys, "identity", "--data", str(unknown_dir(tmp_path)), "--format", "markdown"
    )
    assert "| unknown_okta_statuses |" in out
    line = next(ln for ln in out.splitlines() if ln.startswith("| unknown_okta_statuses |"))
    # ':' is written as a character reference in Markdown cells (no autolinks).
    assert line.startswith("| unknown_okta_statuses | 3&#58;&#8288; ")
    assert "DELETED" in line


@pytest.mark.parametrize("command", ["identity", "signals"])
def test_one_stderr_warning_per_run_for_unknown_okta_statuses(command, tmp_path, capsys):
    code, _, err = run_cli(capsys, command, "--data", str(unknown_dir(tmp_path)))
    assert code == 0
    warnings = [ln for ln in err.splitlines() if "unrecognized Okta status" in ln]
    assert len(warnings) == 1
    assert warnings[0].startswith("linchpin: warning: ")
    for shown in UNKNOWN_SHOWN:
        assert shown in warnings[0]


def test_no_warning_and_zero_count_when_all_statuses_known(capsys):
    code, out, err = run_cli(capsys, "identity", "--demo", "--format", "json")
    assert code == 0 and err == ""
    assert json.loads(out)["unknown_okta_statuses"] == {"count": 0, "values": []}


def test_demo_identity_finding_count_unchanged(capsys):
    _, out, _ = run_cli(capsys, "identity", "--demo", "--format", "json")
    assert len(json.loads(out)["findings"]) == 11


# ---- the evidence sort is real (hash-order independent) --------------------------------

SORT_SCRIPT = """
import json, sys
from datetime import datetime, timezone
from linchpin.rules import identity_findings
statuses = sys.argv[1:]
d = {"entra": [], "crowd": [{"email": "a@x.com", "active": True}],
     "okta": [{"email": "a@x.com", "status": s} for s in statuses],
     "bitbucket": {"users": [], "events": []}}
[f] = [x for x in identity_findings(d, datetime(2026, 10, 1, tzinfo=timezone.utc))
       if x.rule_id == "ID002"]
print(json.dumps(f.evidence, ensure_ascii=True))
"""


def evidence_under_seed(seed, statuses):
    env = dict(os.environ, PYTHONHASHSEED=str(seed))
    src = str(Path(__file__).resolve().parents[1] / "src")
    env["PYTHONPATH"] = src
    out = subprocess.run(  # noqa: S603
        [sys.executable, "-c", SORT_SCRIPT, *statuses],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    ).stdout
    return json.loads(out)


@pytest.mark.parametrize("seed", [1, 5])
def test_id002_evidence_lists_are_sorted_under_fixed_hash_seeds(seed):
    # Seeds 1 and 5 make a plain set of these strings iterate in non-sorted order.
    known = ["SUSPENDED", "DEPROVISIONED"]
    unknown = ["DELETED", "ARCHIVED", "ZZZ", "", "X1", "X2"]
    ev = evidence_under_seed(seed, known[::-1] + unknown[::-1])
    assert ev["okta.status"] == ["DEPROVISIONED", "SUSPENDED"]
    assert ev["okta.status_unrecognized"] == sorted(ascii(s) for s in unknown)
