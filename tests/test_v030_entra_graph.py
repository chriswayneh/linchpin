"""v0.3 PR 4: parser for real Microsoft Graph Entra exports (read from files, no network).

Users: the Graph /users envelope ({"value": [...], "@odata.context", "@odata.nextLink"}) in
entra.json and more pages in entra-users-*.json. MFA: the userRegistrationDetails report
envelope in entra-mfa.json and entra-mfa-*.json. The simple entra.json array keeps working.
"""

import hashlib
import json
import os
import re
import shutil
from pathlib import Path

import pytest

from linchpin import cli, loader
from linchpin.loader import LoadError, load_dir, load_dir_with_sources

FIXTURES = Path(__file__).parent / "fixtures" / "entra_graph"
NOW = "2026-12-01T00:00:00Z"
ID1 = "00000000-0000-4000-8000-000000000001"
ID2 = "00000000-0000-4000-8000-000000000002"
UPN = "Ann.Example@example.com"


def user(**kw):
    row = {"id": ID1, "userPrincipalName": UPN, "mail": "ann.example@example.com"}
    row.update(kw)
    return row


def reg(**kw):
    row = {"id": ID1, "userPrincipalName": UPN, "isAdmin": False, "isMfaRegistered": True}
    row.update(kw)
    return row


def env(rows, **kw):
    return {"@odata.context": "https://graph.microsoft.com/v1.0/$metadata#x", **kw, "value": rows}


def put(directory, name, obj):
    text = obj if isinstance(obj, str) else json.dumps(obj)
    (directory / name).write_text(text, encoding="utf-8")


def write(directory, **files):
    """Write files; keyword names use ``_`` for ``-`` and omit ``.json``. Defaults for the other
    sources so the run is complete."""
    files.setdefault("okta", [])
    files.setdefault("crowd", [])
    files.setdefault("bitbucket", {"users": [], "events": []})
    for name, obj in files.items():
        put(directory, name.replace("_", "-") + ".json", obj)


def cli_run(capsys, directory, command="identity", fmt="json", *extra):
    code = cli.main([command, "--data", str(directory), "--now", NOW, "--format", fmt, *extra])
    cap = capsys.readouterr()
    return code, cap.out, cap.err


def records(directory):
    return load_dir(directory)["entra"]


def fixture_copy(tmp_path):
    dst = tmp_path / "fx"
    shutil.copytree(FIXTURES, dst)
    return dst


# ---- end to end on the fictional fixture set ------------------------------------------------


def test_fixture_dir_findings(capsys):
    code, out, err = cli_run(capsys, FIXTURES)
    assert code == 0
    doc = json.loads(out)
    # carol.nomfa is enabled and missing from the MFA report, so privilege is unknown (Red Team M1)
    assert doc["incomplete"] is True
    assert doc["incomplete_reasons"] == [
        "entra mfa report: 1 enabled user(s) missing (ID004 not evaluated)"
    ]
    assert doc["privilege_unknown"] == {"count": 1, "values": ["'carol.nomfa@example.com'"]}
    assert doc["privilege_unknown_disabled"] == 1  # frank.disabled
    got = sorted((f["rule_id"], f["user"], f["reason"]) for f in doc["findings"])
    assert got == [
        ("ID002", "frank.disabled@example.com", "Disabled in IdP but still active in an app"),
        (
            "ID003",
            "dave.stale@example.com",
            "Stale login: no authentication within the stale window",
        ),
        ("ID003", "erin.never@example.com", "Never signed in: no recorded sign-in"),
        ("ID003", "zoe.reportonly@example.com", "Never signed in: no recorded sign-in"),
        (
            "ID004",
            "bob.admin@example.com",
            "Privileged account without MFA",
        ),
        ("ID004", "zoe.reportonly@example.com", "Privileged account without MFA"),
        (
            "ID005",
            "grace.dup@example.com",
            "Duplicate identity: several records in one export share a normalized email",
        ),
    ]
    assert doc["never_signed_in"] == 2
    assert doc["mfa_unknown"] == 0


def test_fixture_dave_uses_last_successful_not_newer_failed_attempts(capsys):
    _, out, _ = cli_run(capsys, FIXTURES)
    [f] = [x for x in json.loads(out)["findings"] if x["user"] == "dave.stale@example.com"
           and x["rule_id"] == "ID003"]  # fmt: skip
    assert f["evidence"]["entra.lastSignInDateTime"] == "2026-06-01T08:30:00Z"
    assert f["evidence"]["sign_in"] == "stale"
    assert f["evidence"]["days_since"] == 182


def test_fixture_sources_list_every_file_with_sha256(capsys):
    _, out, _ = cli_run(capsys, FIXTURES)
    sources = json.loads(out)["sources"]
    assert [(s["provider"], s["file"]) for s in sources] == [
        ("entra", "entra.json"),
        ("entra", "entra-users-2.json"),
        ("entra", "entra-mfa.json"),
        ("entra", "entra-mfa-2.json"),
        ("okta", "okta.json"),
        ("crowd", "crowd.json"),
        ("bitbucket", "bitbucket.json"),
    ]
    for s in sources:
        assert s["sha256"] == hashlib.sha256((FIXTURES / s["file"]).read_bytes()).hexdigest()


def test_fixture_table_and_csv_list_every_file(capsys):
    _, table, _ = cli_run(capsys, FIXTURES, fmt="table")
    _, csv_out, _ = cli_run(capsys, FIXTURES, fmt="csv")
    for name in ("entra.json", "entra-users-2.json", "entra-mfa.json", "entra-mfa-2.json"):
        assert name in table
        assert f"# source: entra {name} sha256=" in csv_out


def test_fixture_stderr_warnings_exact(capsys):
    _, _, err = cli_run(capsys, FIXTURES)
    assert err.splitlines() == [
        "linchpin: warning: 2 Entra user(s) are missing from the MFA registration report: "
        "their MFA and admin status are unknown, so ID004 cannot evaluate them",
        "linchpin: warning: 1 MFA registration row(s) match no Entra user: kept as Entra "
        "records with no sign-in data, so ID003 reports them as never signed in",
    ]


def test_signals_prints_no_entra_identity_warnings(capsys):
    code, _, err = cli_run(capsys, FIXTURES, command="signals")
    assert code == 0
    assert err == ""


def test_duplicate_users_across_pages_are_kept_and_reported_by_id005():
    recs = records(FIXTURES)
    assert [r["userPrincipalName"] for r in recs].count("grace.dup@example.com") == 2


# ---- shape of the records handed to the rules ----------------------------------------------

RECORD_KEYS = {
    "userPrincipalName",
    "mail",
    "accountEnabled",
    "lastSignInDateTime",
    "employeeLeaveDateTime",
    "mfaRegistered",
    "isPrivileged",
}


def test_record_has_exactly_the_internal_fields(tmp_path):
    write(tmp_path, entra=env([user(accountEnabled=True)]), entra_mfa=env([reg()]))
    [r] = records(tmp_path)
    assert set(r) == RECORD_KEYS
    assert r["userPrincipalName"] == UPN
    assert r["mail"] == "ann.example@example.com"
    assert r["accountEnabled"] is True
    assert r["mfaRegistered"] is True
    assert r["isPrivileged"] is False


def test_graph_only_fields_do_not_leak_into_records(tmp_path):
    row = user(
        displayName="Ann", userType="Guest", signInActivity={"lastSuccessfulSignInDateTime": None}
    )
    write(tmp_path, entra=env([row]))
    [r] = records(tmp_path)
    assert set(r) == RECORD_KEYS


def test_employee_leave_date_time_is_mapped(tmp_path):
    write(tmp_path, entra=env([user(employeeLeaveDateTime="2026-11-20T00:00:00Z")]))
    assert records(tmp_path)[0]["employeeLeaveDateTime"] == "2026-11-20T00:00:00Z"
    write(tmp_path, entra=env([user()]))
    assert records(tmp_path)[0]["employeeLeaveDateTime"] is None


@pytest.mark.parametrize("missing", ["accountEnabled", "mail"])
def test_absent_optional_fields_are_none(tmp_path, missing):
    row = user(accountEnabled=True)
    row.pop(missing, None)
    write(tmp_path, entra=env([row]))
    assert records(tmp_path)[0][missing] is None


# ---- join to the registration report --------------------------------------------------------


def joined(tmp_path, users, rows):
    write(tmp_path, entra=env(users), entra_mfa=env(rows))
    return records(tmp_path)


@pytest.mark.parametrize("flip", [str.upper, str.lower])
def test_join_by_id_case_insensitive(tmp_path, flip):
    gid = "abcdef00-0000-4000-8000-00000000000a"
    [r] = joined(
        tmp_path,
        [user(id=flip(gid))],
        [reg(id=flip(gid).swapcase(), userPrincipalName="other@example.com")],
    )
    assert r["mfaRegistered"] is True


def test_join_by_upn_case_insensitive_when_report_row_has_no_id(tmp_path):
    row = reg(userPrincipalName=UPN.upper(), isMfaRegistered=False)
    row.pop("id")
    [r] = joined(tmp_path, [user()], [row])
    assert r["mfaRegistered"] is False


def test_join_by_upn_when_user_has_no_id(tmp_path):
    u = user()
    del u["id"]
    [r] = joined(tmp_path, [u], [reg(userPrincipalName=UPN.lower(), isMfaRegistered=False)])
    assert r["mfaRegistered"] is False


def test_id_match_wins_over_upn_match(tmp_path):
    """The id is the stable key: a renamed user (new UPN, same id) still joins by id, and a
    different user who now holds the old UPN does not steal the row."""
    renamed = user(id=ID1, userPrincipalName="new.name@example.com", mail="new.name@example.com")
    other = user(id=ID2, userPrincipalName="old.name@example.com", mail="old.name@example.com")
    rows = [
        reg(id=ID1, userPrincipalName="old.name@example.com", isMfaRegistered=True, isAdmin=True)
    ]
    r_renamed, r_other = joined(tmp_path, [renamed, other], rows)
    assert (r_renamed["mfaRegistered"], r_renamed["isPrivileged"]) == (True, True)
    assert (r_other["mfaRegistered"], r_other["isPrivileged"]) == (None, None)


def test_user_missing_from_report_is_mfa_unknown_and_privilege_unknown(tmp_path):
    [r] = joined(tmp_path, [user()], [reg(id=ID2, userPrincipalName="someone.else@example.com")])[
        :1
    ]
    assert r["mfaRegistered"] is None
    assert r["isPrivileged"] is None


@pytest.mark.parametrize(
    ("admin", "expected"), [(True, True), (False, False), (None, None), ("missing", None)]
)
def test_is_admin_sets_privileged_only_when_true(tmp_path, admin, expected):
    row = reg()
    if admin == "missing":
        del row["isAdmin"]
    else:
        row["isAdmin"] = admin
    [r] = joined(tmp_path, [user()], [row])
    assert r["isPrivileged"] is expected
    assert "isAdmin" not in r


@pytest.mark.parametrize(
    ("mfa", "expected"), [(True, True), (False, False), (None, None), ("missing", None)]
)
def test_is_mfa_registered_maps_to_mfa_registered(tmp_path, mfa, expected):
    row = reg()
    if mfa == "missing":
        del row["isMfaRegistered"]
    else:
        row["isMfaRegistered"] = mfa
    [r] = joined(tmp_path, [user()], [row])
    assert r["mfaRegistered"] is expected


def test_is_mfa_capable_is_not_used(tmp_path):
    [r] = joined(tmp_path, [user()], [reg(isMfaRegistered=True, isMfaCapable=False)])
    assert r["mfaRegistered"] is True


@pytest.mark.parametrize(
    ("rows", "mfa", "priv"),
    [
        ([dict(isMfaRegistered=True), dict(isMfaRegistered=False)], False, False),
        ([dict(isMfaRegistered=True), dict(isMfaRegistered=None)], None, False),
        ([dict(isMfaRegistered=True), dict(isMfaRegistered=True)], True, False),
        ([dict(isAdmin=False), dict(isAdmin=True)], True, True),
        ([dict(isAdmin=False), dict(isAdmin=None)], True, None),
        ([dict(isAdmin=None), dict(isAdmin=None)], True, None),
    ],
)
def test_duplicate_report_rows_merge_conservatively(tmp_path, rows, mfa, priv):
    rows = [reg(**r) for r in rows]
    [r] = joined(tmp_path, [user()], rows)
    assert r["mfaRegistered"] is mfa
    assert r["isPrivileged"] is priv


def test_report_only_row_is_kept_as_an_entra_record(tmp_path):
    rows = [reg(), reg(id=ID2, userPrincipalName="Zed.Only@example.com", isAdmin=True,
                       isMfaRegistered=False)]  # fmt: skip
    recs = joined(tmp_path, [user()], rows)
    assert len(recs) == 2
    z = recs[1]
    assert set(z) == RECORD_KEYS
    assert (z["userPrincipalName"], z["mail"]) == ("Zed.Only@example.com", None)
    assert (z["mfaRegistered"], z["isPrivileged"]) == (False, True)
    assert z["lastSignInDateTime"] is None and z["accountEnabled"] is None


def test_report_only_row_without_upn_uses_its_id(tmp_path):
    row = reg(id=ID2, isMfaRegistered=False, isAdmin=True)
    del row["userPrincipalName"]
    recs = joined(tmp_path, [user()], [reg(), row])
    assert recs[1]["userPrincipalName"] == ID2


def test_report_only_without_users_file(tmp_path, capsys):
    write(tmp_path, entra_mfa=env([reg(isMfaRegistered=False, isAdmin=True)]))
    code, out, _ = cli_run(capsys, tmp_path)
    doc = json.loads(out)
    assert code == 0 and doc["missing_sources"] == []
    assert sorted((f["rule_id"], f["user"]) for f in doc["findings"]) == [
        ("ID003", "ann.example@example.com"),
        ("ID004", "ann.example@example.com"),
    ]


# ---- ID004 and ID003 on mapped records -----------------------------------------------------


def test_admin_with_null_registration_flag_fails_closed(tmp_path, capsys):
    write(tmp_path, entra=env([user()]), entra_mfa=env([reg(isAdmin=True, isMfaRegistered=None)]))
    _, out, _ = cli_run(capsys, tmp_path)
    doc = json.loads(out)
    [f] = [x for x in doc["findings"] if x["rule_id"] == "ID004"]
    assert f["reason"] == "Privileged account: MFA status unknown"
    assert f["evidence"]["mfa"] == "unknown"
    assert doc["mfa_unknown"] == 1


def test_admin_missing_from_report_is_not_evaluated_by_id004(tmp_path, capsys):
    write(tmp_path, entra=env([user()]), entra_mfa=env([]))
    _, out, _ = cli_run(capsys, tmp_path)
    doc = json.loads(out)
    assert [x for x in doc["findings"] if x["rule_id"] == "ID004"] == []
    assert doc["mfa_unknown"] == 0


# ---- signInActivity mapping ----------------------------------------------------------------


def sia(**kw):
    return {"signInActivity": kw}


def last_sign_in(tmp_path, row):
    write(tmp_path, entra=env([row]))
    return records(tmp_path)[0]["lastSignInDateTime"]


T1, T2, T3 = "2026-10-01T00:00:00Z", "2026-10-02T00:00:00Z", "2026-10-03T00:00:00Z"


def test_last_successful_wins_over_newer_attempts(tmp_path):
    row = user(**sia(lastSuccessfulSignInDateTime=T1, lastSignInDateTime=T3,
                     lastNonInteractiveSignInDateTime=T2))  # fmt: skip
    assert last_sign_in(tmp_path, row) == T1


def test_null_last_successful_is_never_signed_in_even_with_attempts(tmp_path):
    row = user(**sia(lastSuccessfulSignInDateTime=None, lastSignInDateTime=T3,
                     lastNonInteractiveSignInDateTime=T2))  # fmt: skip
    assert last_sign_in(tmp_path, row) is None


@pytest.mark.parametrize(
    ("interactive", "non_interactive", "expected"),
    [(T1, T3, T3), (T3, T2, T3), (T2, None, T2), (None, T1, T1), (None, None, None)],
)
def test_absent_last_successful_falls_back_to_latest_attempt(
    tmp_path, interactive, non_interactive, expected
):
    row = user(
        **sia(lastSignInDateTime=interactive, lastNonInteractiveSignInDateTime=non_interactive)
    )
    assert last_sign_in(tmp_path, row) == expected


@pytest.mark.parametrize("value", [None, "absent", {}])
def test_null_absent_or_empty_sign_in_activity_is_never(tmp_path, value):
    row = user()
    if value != "absent":
        row["signInActivity"] = value
    assert last_sign_in(tmp_path, row) is None


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("2026-11-29T10:00:00.1234567Z", "2026-11-29T10:00:00.123456Z"),
        ("2026-11-29T10:00:00.1Z", "2026-11-29T10:00:00.100000Z"),
        ("2026-11-29T10:00:00.123Z", "2026-11-29T10:00:00.123000Z"),
        ("2026-11-29T10:00:00Z", "2026-11-29T10:00:00Z"),
        ("2026-11-29T10:00:00+01:00", "2026-11-29T10:00:00+01:00"),
        ("2026-11-29T10:00:00.5-05:00", "2026-11-29T10:00:00.500000-05:00"),
    ],
)
def test_timestamps_are_normalized_for_python_310(tmp_path, raw, expected):
    assert last_sign_in(tmp_path, user(**sia(lastSuccessfulSignInDateTime=raw))) == expected


# ---- strict shape detection and clear exit-2 errors ----------------------------------------


def fails(capsys, directory, *needles):
    code, out, err = cli_run(capsys, directory)
    assert code == 2, (out, err)
    assert out == ""
    assert err.startswith("linchpin: error: ")
    assert err.count("\n") == 1
    for needle in needles:
        assert needle in err, (needle, err)


@pytest.mark.parametrize(
    ("doc", "needle"),
    [
        ({"@odata.context": "x"}, "'value' array"),
        ({"value": {"a": 1}}, "'value' array"),
        ({"value": "no"}, "'value' array"),
        ({"value": [], "extra": 1}, "unexpected top-level key 'extra'"),
        ({"value": [], "@odata.nextLink": 5}, "'@odata.nextLink' must be a string"),
        ({"value": [], "@odata.count": "x"}, "'@odata.count' must be an integer"),
        ("not-json{", "invalid JSON"),
        ("5", "Graph envelope"),
        ('"x"', "Graph envelope"),
        ("null", "Graph envelope"),
    ],
)
@pytest.mark.parametrize("name", ["entra", "entra_users_2", "entra_mfa", "entra_mfa_2"])
def test_bad_envelopes(tmp_path, capsys, name, doc, needle):
    files = {"entra": env([user()])} if name != "entra" else {}
    files[name] = doc
    write(tmp_path, **files)
    fails(capsys, tmp_path, needle, name.replace("_", "-") + ".json")


def test_odata_annotations_are_allowed_and_ignored(tmp_path):
    doc = env([user()])
    doc["@odata.count"] = 1
    doc["@microsoft.graph.tips"] = "hint"
    doc["@odata.nextLink"] = "https://graph.microsoft.com/v1.0/users?$skiptoken=x"
    write(tmp_path, entra=doc)
    assert len(records(tmp_path)) == 1


@pytest.mark.parametrize(
    ("row", "needle"),
    [
        ("text", "user [0] must be a JSON object"),
        ([1], "user [0] must be a JSON object"),
        ({"id": ID1}, "field 'userPrincipalName': expected a non-empty string"),
        ({"userPrincipalName": ""}, "field 'userPrincipalName': expected a non-empty string"),
        ({"userPrincipalName": None}, "field 'userPrincipalName': expected a non-empty string"),
        ({"userPrincipalName": 5}, "field 'userPrincipalName': expected a non-empty string"),
        (user(mail=5), "field 'mail': expected a string or null"),
        (user(id=5), "field 'id': expected a string or null"),
        (user(accountEnabled="true"), "field 'accountEnabled': expected a JSON boolean or null"),
        (user(accountEnabled=1), "field 'accountEnabled': expected a JSON boolean or null"),
        (user(signInActivity="x"), "field 'signInActivity': expected an object or null"),
        (user(signInActivity=[]), "field 'signInActivity': expected an object or null"),
        (user(**sia(lastSignInDateTime=5)), "signInActivity.lastSignInDateTime"),
        (user(**sia(lastSuccessfulSignInDateTime="never")), "invalid ISO-8601 timestamp 'never'"),
        (user(**sia(lastNonInteractiveSignInDateTime="2026-11-01")), "invalid ISO-8601 timestamp"),
        (user(**sia(lastSignInDateTime="2026-11-01 10:00:00")), "invalid ISO-8601 timestamp"),
        (user(**sia(lastSignInDateTime="2026-13-45T00:00:00Z")), "invalid ISO-8601 timestamp"),
        (user(employeeLeaveDateTime="soon"), "field 'employeeLeaveDateTime': invalid ISO-8601"),
        (user(employeeLeaveDateTime=5), "field 'employeeLeaveDateTime'"),
        (user(userPrincipalName="a\x1b[31m@example.com"), "contains U+001B (control character)"),
        (user(mail="a\u202e@example.com"), "contains U+202E (control character)"),
        (user(id="a\nb"), "contains U+000A (control character)"),
    ],
)
def test_bad_user_rows(tmp_path, capsys, row, needle):
    write(tmp_path, entra=env([row]))
    fails(capsys, tmp_path, "entra.json", needle)


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("isMfaRegistered", True),
        ("isMfaCapable", True),
        ("methodsRegistered", []),
        ("isAdmin", True),
        ("userDisplayName", "Ann"),
        ("isSsprRegistered", False),
    ],  # fmt: skip
)
def test_registration_fields_in_users_file_are_a_mixed_shape(tmp_path, capsys, key, value):
    write(tmp_path, entra=env([user(**{key: value})]))
    fails(capsys, tmp_path, f"has field '{key}'", "userRegistrationDetails", "entra-mfa.json")


@pytest.mark.parametrize(
    ("key", "value"),
    [("mfaRegistered", True), ("isPrivileged", True), ("lastSignInDateTime", T1)],
)
def test_simple_format_fields_in_graph_rows_are_a_mixed_shape(tmp_path, capsys, key, value):
    write(tmp_path, entra=env([user(**{key: value})]))
    fails(capsys, tmp_path, f"has field '{key}'", "mixed shapes")


@pytest.mark.parametrize(
    ("row", "needle"),
    [
        ("text", "registration row [0] must be a JSON object"),
        ({"isAdmin": True}, "needs 'id' or 'userPrincipalName'"),
        ({"id": None, "userPrincipalName": ""}, "needs 'id' or 'userPrincipalName'"),
        (reg(id=5), "field 'id': expected a string or null"),
        (reg(userPrincipalName=5), "field 'userPrincipalName': expected a string or null"),
        (reg(isMfaRegistered="yes"), "field 'isMfaRegistered': expected a JSON boolean or null"),
        (reg(isMfaRegistered=1), "field 'isMfaRegistered': expected a JSON boolean or null"),
        (reg(isAdmin="false"), "field 'isAdmin': expected a JSON boolean or null"),
        (reg(isAdmin=0), "field 'isAdmin': expected a JSON boolean or null"),
        (reg(userPrincipalName="a\x00@example.com"), "contains U+0000 (control character)"),
        (reg(id="a\u2028b"), "contains U+2028 (control character)"),
    ],
)
def test_bad_registration_rows(tmp_path, capsys, row, needle):
    write(tmp_path, entra=env([user()]), entra_mfa=env([row]))
    fails(capsys, tmp_path, "entra-mfa.json", needle)


@pytest.mark.parametrize(
    "key", ["signInActivity", "accountEnabled", "mail", "employeeLeaveDateTime"]
)
def test_users_fields_in_registration_file_are_a_mixed_shape(tmp_path, capsys, key):
    write(tmp_path, entra=env([user()]), entra_mfa=env([reg(**{key: None})]))
    fails(capsys, tmp_path, f"has field '{key}'", "users export", "entra.json")


def test_registration_report_saved_as_entra_json_is_rejected(tmp_path, capsys):
    write(tmp_path, entra=env([reg()]))
    fails(capsys, tmp_path, "entra.json", "has field", "entra-mfa.json")


def test_users_export_saved_as_entra_mfa_is_rejected(tmp_path, capsys):
    write(tmp_path, entra=env([user()]), entra_mfa=env([user(signInActivity=None)]))
    fails(capsys, tmp_path, "entra-mfa.json", "users export")


@pytest.mark.parametrize("name", ["entra_users_2", "entra_mfa", "entra_mfa_2"])
def test_extra_files_must_be_envelopes_not_arrays(tmp_path, capsys, name):
    write(tmp_path, entra=env([user()]), **{name: []})
    fails(capsys, tmp_path, name.replace("_", "-") + ".json", "Graph envelope")


@pytest.mark.parametrize("other", ["entra_users_2", "entra_mfa"])
def test_simple_array_cannot_be_combined_with_graph_files(tmp_path, capsys, other):
    write(tmp_path, entra=[{"mail": "a@x.com"}], **{other: env([])})
    fails(capsys, tmp_path, "entra.json", "simple array format", "cannot be combined")


@pytest.mark.parametrize(
    "marker",
    [
        {"signInActivity": None},
        {"isMfaRegistered": True},
        {"isMfaCapable": False},
        {"methodsRegistered": []},
        {"@odata.type": "#microsoft.graph.user"},
    ],  # fmt: skip
)
def test_graph_fields_in_simple_array_are_rejected(tmp_path, capsys, marker):
    write(tmp_path, entra=[{"mail": "a@x.com"}, {"mail": "b@x.com", **marker}])
    fails(capsys, tmp_path, "entra.json: entry [1]", "Graph", "envelope")


def test_simple_array_still_works_unchanged(tmp_path, capsys):
    rows = [
        {
            "mail": "a@x.com",
            "accountEnabled": True,
            "isPrivileged": True,
            "mfaRegistered": False,
            "lastSignInDateTime": "2026-11-30T00:00:00Z",
        },  # fmt: skip
        {"mail": "b@x.com", "lastSignInDateTime": "never"},
    ]
    write(tmp_path, entra=rows)
    assert records(tmp_path) == rows
    code, out, err = cli_run(capsys, tmp_path)
    assert code == 0 and err == ""
    got = {(f["rule_id"], f["user"]) for f in json.loads(out)["findings"]}
    assert got == {("ID004", "a@x.com"), ("ID003", "b@x.com")}


@pytest.mark.parametrize(
    "name",
    [
        "entra-users-.json",
        "entra-users-a b.json",
        "entra-users-é.json",
        "entra-mfa-a;b.json",
        "entra-mfa-.json",
        "entra-users-" + "x" * 65 + ".json",
    ],  # fmt: skip
)
def test_unsupported_file_names_are_rejected(tmp_path, capsys, name):
    write(tmp_path, entra=env([user()]))
    put(tmp_path, name, env([]))
    fails(capsys, tmp_path, "unsupported file name")


def test_unrelated_file_names_are_ignored(tmp_path, capsys):
    write(tmp_path, entra=env([user()]))
    for name in ("entra-users.json", "entra-mfa.txt", "entra-other-1.json", "notes.json",
                 "entra-users-1.json.bak", "Entra-users-1.json"):  # fmt: skip
        put(tmp_path, name, "not even json")
    code, out, _ = cli_run(capsys, tmp_path)
    assert code == 0
    assert [s["file"] for s in json.loads(out)["sources"] if s["provider"] == "entra"] == [
        "entra.json"
    ]


def test_too_many_entra_files(tmp_path, capsys):
    write(tmp_path, entra=env([]))
    for i in range(loader.MAX_ENTRA_FILES):
        put(tmp_path, f"entra-users-{i}.json", env([]))
    fails(capsys, tmp_path, "too many Entra export files", str(loader.MAX_ENTRA_FILES))


def test_exactly_the_file_limit_is_allowed(tmp_path):
    write(tmp_path, entra=env([]))
    for i in range(loader.MAX_ENTRA_FILES - 1):
        put(tmp_path, f"entra-users-{i}.json", env([]))
    assert records(tmp_path) == []


def test_total_entra_bytes_are_capped(tmp_path, capsys, monkeypatch):
    page = json.dumps(env([user()]))
    monkeypatch.setattr(loader, "MAX_FILE_BYTES", len(page) * 2 - 1)
    write(tmp_path, entra=page, entra_users_2=page)
    fails(capsys, tmp_path, "Entra export files", "byte limit", "entra-users-2.json")


def test_one_entra_file_at_the_cap_is_allowed(tmp_path, monkeypatch):
    page = json.dumps(env([user()]))
    monkeypatch.setattr(loader, "MAX_FILE_BYTES", len(page.encode()))
    write(tmp_path, entra=page)
    assert len(records(tmp_path)) == 1


def test_single_extra_file_over_the_cap_is_refused(tmp_path, capsys, monkeypatch):
    write(tmp_path, entra=env([user()]), entra_mfa=env([reg()]))
    monkeypatch.setattr(loader, "MAX_FILE_BYTES", 10)
    # entra.json is read first and is already over the cap
    fails(capsys, tmp_path, "entra.json", "byte limit")


def test_extra_file_is_hashed_even_when_a_later_file_fails(tmp_path):
    write(tmp_path, entra=env([user()]), entra_mfa="{broken")
    with pytest.raises(LoadError, match="entra-mfa.json: invalid JSON"):
        load_dir_with_sources(tmp_path)


def test_directory_named_like_a_page_is_refused(tmp_path, capsys):
    write(tmp_path, entra=env([user()]))
    (tmp_path / "entra-users-3.json").mkdir()
    fails(capsys, tmp_path, "entra-users-3.json", "not a regular file")


def test_dangling_symlink_page_is_refused(tmp_path, capsys):
    write(tmp_path, entra=env([user()]))
    os.symlink(tmp_path / "nowhere.json", tmp_path / "entra-mfa.json")
    fails(capsys, tmp_path, "entra-mfa.json", "broken symlink")


def test_symlink_loop_page_is_refused(tmp_path, capsys):
    write(tmp_path, entra=env([user()]))
    os.symlink("entra-mfa-2.json", tmp_path / "entra-mfa-2.json")
    fails(capsys, tmp_path, "entra-mfa-2.json", "cannot access")


def test_non_utf8_page_is_refused(tmp_path, capsys):
    write(tmp_path, entra=env([user()]))
    (tmp_path / "entra-users-2.json").write_bytes(b'{"value": ["\xff"]}')
    fails(capsys, tmp_path, "entra-users-2.json", "not valid UTF-8")


# ---- which files make Entra present or missing ---------------------------------------------


@pytest.mark.parametrize("name", ["entra", "entra_users_2", "entra_mfa", "entra_mfa_2"])
def test_any_entra_file_makes_entra_present(tmp_path, capsys, name):
    write(tmp_path, **{name: env([])})
    code, out, _ = cli_run(capsys, tmp_path)
    assert code == 0
    assert json.loads(out)["missing_sources"] == []


def test_no_entra_files_is_still_missing(tmp_path, capsys):
    write(tmp_path)
    (tmp_path / "entra.json").unlink(missing_ok=True)
    code, out, err = cli_run(capsys, tmp_path)
    assert code == 0 and json.loads(out)["missing_sources"] == ["entra"]
    assert "incomplete run" in err


def test_page_order_is_entra_json_then_sorted_pages(tmp_path):
    write(tmp_path, entra=env([user(userPrincipalName="a@example.com")]))
    for name, upn in (
        ("entra-users-10.json", "c@example.com"),
        ("entra-users-2.json", "b@example.com"),
    ):
        put(tmp_path, name, env([user(userPrincipalName=upn)]))
    assert [r["userPrincipalName"] for r in records(tmp_path)] == [
        "a@example.com", "b@example.com", "c@example.com"]  # fmt: skip
    # natural order: -2 before -10


# ---- stderr warnings -----------------------------------------------------------------------


def warnings(capsys, directory):
    return cli_run(capsys, directory)[2].splitlines()


def test_warning_no_sign_in_activity_on_any_user(tmp_path, capsys):
    write(tmp_path, entra=env([user(), user(id=ID2, userPrincipalName="b@example.com")]),
          entra_mfa=env([reg(), reg(id=ID2, userPrincipalName="b@example.com")]))  # fmt: skip
    assert warnings(capsys, tmp_path) == [
        "linchpin: warning: no Entra user has signInActivity (2 user(s)): ID003 reports every "
        "user as never signed in; export with $select=signInActivity (needs Entra ID P1 or P2 "
        "and AuditLog.Read.All)"
    ]


def test_null_sign_in_activity_counts_as_present(tmp_path, capsys):
    write(tmp_path, entra=env([user(signInActivity=None)]), entra_mfa=env([reg()]))
    assert warnings(capsys, tmp_path) == []


def test_warning_users_without_any_registration_report(tmp_path, capsys):
    write(tmp_path, entra=env([user(signInActivity=None)]))
    assert warnings(capsys, tmp_path) == [
        "linchpin: warning: no MFA registration report (entra-mfa.json): MFA and admin status "
        "are unknown for all 1 Entra user(s), so ID004 cannot fire"
    ]


def test_warning_users_missing_from_report(tmp_path, capsys):
    users = [user(signInActivity=None), user(id=ID2, userPrincipalName="b@example.com",
                                             signInActivity=None)]  # fmt: skip
    write(tmp_path, entra=env(users), entra_mfa=env([reg()]))
    assert warnings(capsys, tmp_path) == [
        "linchpin: warning: 1 Entra user(s) are missing from the MFA registration report: "
        "their MFA and admin status are unknown, so ID004 cannot evaluate them"
    ]


def test_warning_report_rows_without_a_user(tmp_path, capsys):
    write(tmp_path, entra=env([user(signInActivity=None)]),
          entra_mfa=env([reg(), reg(id=ID2, userPrincipalName="b@example.com")]))  # fmt: skip
    assert warnings(capsys, tmp_path) == [
        "linchpin: warning: 1 MFA registration row(s) match no Entra user: kept as Entra "
        "records with no sign-in data, so ID003 reports them as never signed in"
    ]


def test_warning_users_pages_all_have_next_link(tmp_path, capsys):
    link = "https://graph.microsoft.com/v1.0/users?$skiptoken=x"
    write(tmp_path, entra=env([user(signInActivity=None)], **{"@odata.nextLink": link}),
          entra_mfa=env([reg()]))  # fmt: skip
    assert warnings(capsys, tmp_path) == [
        "linchpin: warning: Entra users export looks incomplete: every page has @odata.nextLink"
    ]


def test_warning_report_pages_all_have_next_link(tmp_path, capsys):
    link = "https://graph.microsoft.com/v1.0/reports/x?$skiptoken=x"
    write(tmp_path, entra=env([user(signInActivity=None)]),
          entra_mfa=env([reg()], **{"@odata.nextLink": link}))  # fmt: skip
    assert warnings(capsys, tmp_path) == [
        "linchpin: warning: Entra MFA registration report looks incomplete: every page has "
        "@odata.nextLink"
    ]


def test_complete_page_chain_has_no_incomplete_warning(tmp_path, capsys):
    link = "https://graph.microsoft.com/v1.0/users?$skiptoken=x"
    write(tmp_path, entra=env([user(signInActivity=None)], **{"@odata.nextLink": link}),
          entra_users_2=env([user(id=ID2, userPrincipalName="b@example.com", signInActivity=None)]),
          entra_mfa=env([reg(), reg(id=ID2, userPrincipalName="b@example.com")]))  # fmt: skip
    assert warnings(capsys, tmp_path) == []


def test_empty_graph_export_has_no_warnings(tmp_path, capsys):
    write(tmp_path, entra=env([]), entra_mfa=env([]))
    assert warnings(capsys, tmp_path) == []


def test_next_link_is_never_followed(tmp_path, monkeypatch, capsys):
    import socket

    def boom(*a, **k):
        raise AssertionError("network used")

    monkeypatch.setattr(socket, "socket", boom)
    monkeypatch.setattr(socket, "create_connection", boom)
    link = "https://graph.microsoft.com/v1.0/users?$skiptoken=x"
    write(tmp_path, entra=env([user(signInActivity=None)], **{"@odata.nextLink": link}),
          entra_mfa=env([reg()]))  # fmt: skip
    assert cli_run(capsys, tmp_path)[0] == 0


# ---- correlation, guests and output safety -------------------------------------------------


GUEST_UPN = "henry_partner.example.com#EXT#@example.onmicrosoft.com"


def test_guest_correlates_on_mail_not_the_ext_upn(tmp_path, capsys):
    guest = user(userPrincipalName=GUEST_UPN, mail="henry@partner.example.com",
                 userType="Guest", signInActivity=None)  # fmt: skip
    write(tmp_path, entra=env([guest]), entra_mfa=env([reg(userPrincipalName=GUEST_UPN)]),
          crowd=[{"email": "henry@partner.example.com", "active": True,
                  "lastAuthenticated": "2026-11-30T00:00:00Z"}])  # fmt: skip
    _, out, _ = cli_run(capsys, tmp_path)
    rules = {(f["rule_id"], f["user"]) for f in json.loads(out)["findings"]}
    assert ("ID001", "henry@partner.example.com") not in rules  # not an orphan in Crowd
    assert ("ID003", "henry@partner.example.com") in rules  # null signInActivity: never


def test_guest_without_mail_is_identified_by_its_upn(tmp_path, capsys):
    guest = user(userPrincipalName=GUEST_UPN, mail=None, signInActivity=None)
    write(tmp_path, entra=env([guest]), entra_mfa=env([reg(userPrincipalName=GUEST_UPN)]),
          crowd=[{"email": "henry@partner.example.com", "active": True,
                  "lastAuthenticated": "2026-11-30T00:00:00Z"}])  # fmt: skip
    _, out, _ = cli_run(capsys, tmp_path)
    found = json.loads(out)["findings"]
    assert ("ID003", GUEST_UPN.lower()) in {(f["rule_id"], f["user"]) for f in found}
    assert ("ID001", "henry@partner.example.com") in {(f["rule_id"], f["user"]) for f in found}


def test_disabled_account_is_reported_by_id002_and_skipped_by_id003(tmp_path, capsys):
    write(tmp_path, entra=env([user(accountEnabled=False, signInActivity=None)]),
          entra_mfa=env([reg()]),
          crowd=[{"email": "ann.example@example.com", "active": True,
                  "lastAuthenticated": "2026-11-30T00:00:00Z"}])  # fmt: skip
    _, out, _ = cli_run(capsys, tmp_path)
    rules = [f["rule_id"] for f in json.loads(out)["findings"]]
    assert rules == ["ID002"]


@pytest.mark.parametrize("prefix", ["=", "+", "-", "@"])
def test_csv_neutralizes_formula_upns(tmp_path, capsys, prefix):
    upn = f"{prefix}cmd@example.com"
    write(tmp_path, entra=env([user(userPrincipalName=upn, mail=None, signInActivity=None)]),
          entra_mfa=env([reg(userPrincipalName=upn)]))  # fmt: skip
    _, out, _ = cli_run(capsys, tmp_path, fmt="csv")
    rows = [ln for ln in out.splitlines() if ln.startswith("ID003")]
    assert rows and all(ln.split(",")[2].startswith("'") for ln in rows)


def test_markdown_escapes_graph_values(tmp_path, capsys):
    upn = "<b>x</b>|[a](http://evil.example)@example.com"
    write(tmp_path, entra=env([user(userPrincipalName=upn, mail=None, signInActivity=None)]),
          entra_mfa=env([reg(userPrincipalName=upn)]))  # fmt: skip
    _, out, _ = cli_run(capsys, tmp_path, fmt="markdown")
    assert "<b>" not in out and "](http" not in out


def test_loader_does_not_mutate_fixture_dir():
    before = {p.name: p.read_bytes() for p in FIXTURES.iterdir()}
    load_dir(FIXTURES)
    assert {p.name: p.read_bytes() for p in FIXTURES.iterdir()} == before


def test_fixture_is_fictional_example_com_only():
    text = "".join(p.read_text(encoding="utf-8") for p in FIXTURES.iterdir())
    domains = set(re.findall(r"[A-Za-z0-9._#-]+@([A-Za-z0-9.-]+\.[a-z]{2,})", text))
    assert domains
    assert domains <= {"example.com", "partner.example.com", "example.onmicrosoft.com"}


def test_unlistable_directory_is_a_load_error(tmp_path, capsys, monkeypatch):
    write(tmp_path, entra=env([user()]))

    def deny(path):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(loader.os, "listdir", deny)
    fails(capsys, tmp_path, "cannot list directory", "Permission denied")


@pytest.mark.parametrize("doc", ["README.md", "SPEC.md", "CHANGELOG.md"])
def test_docs_name_every_entra_file_pattern(doc):
    text = (Path(__file__).resolve().parent.parent / doc).read_text()
    for name in ("entra-users-", "entra-mfa.json", "entra-mfa-", "userRegistrationDetails"):
        assert name in text, (doc, name)
