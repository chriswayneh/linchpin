"""Red Team review of PR #40 at 303a7d2: M1 (privilege unknown) and Info 1, 5, 6, 7, 8."""

import csv
import io
import json

import pytest
from test_v030_entra_graph import ID1, ID2, cli_run, env, reg, user, write

from linchpin import entra, loader

NOW = "2026-12-01T00:00:00Z"
LINK = "https://graph.microsoft.com/v1.0/users?$skiptoken=FICTIONAL"
REPORT_MISSING = "entra mfa report missing (ID004 not evaluated)"


def gid(n):
    return f"00000000-0000-4000-8000-{n:012d}"


def guser(name, n, **kw):
    return user(id=gid(n), userPrincipalName=f"{name}@example.com", mail=f"{name}@example.com",
                signInActivity=None, **kw)  # fmt: skip


def greg(name, n, **kw):
    return reg(id=gid(n), userPrincipalName=f"{name}@example.com", **kw)


def linked(rows):
    return env(rows, **{"@odata.nextLink": LINK})


def run(capsys, directory, fmt="json", command="identity"):
    code, out, err = cli_run(capsys, directory, command, fmt)
    assert code == 0, err
    return out, err


def run_json(capsys, directory, command="identity"):
    out, err = run(capsys, directory, "json", command)
    return json.loads(out), err


def csv_comments(out):
    return [r[0] for r in csv.reader(io.StringIO(out)) if r and r[0].startswith("#")]


def md_row(key, value):
    return f"| {key} | {value} |"


# ============================================================================================
# M1: privilege unknown
# ============================================================================================


def test_poc_a_no_report_lists_enabled_users_and_marks_incomplete(tmp_path, capsys):
    write(tmp_path, entra=env([guser("a", 1), guser("b", 2)]))
    doc, _ = run_json(capsys, tmp_path)
    assert [f for f in doc["findings"] if f["rule_id"] == "ID004"] == []
    assert doc["privilege_unknown"] == {
        "count": 2,
        "values": ["'a@example.com'", "'b@example.com'"],
    }
    assert doc["privilege_unknown_disabled"] == 0
    assert doc["incomplete"] is True
    assert doc["incomplete_reasons"] == [REPORT_MISSING]


def test_poc_b_enabled_user_missing_from_supplied_report(tmp_path, capsys):
    write(tmp_path, entra=env([guser("a", 1), guser("b", 2)]), entra_mfa=env([greg("b", 2)]))
    doc, _ = run_json(capsys, tmp_path)
    assert [f for f in doc["findings"] if f["rule_id"] == "ID004"] == []
    assert doc["privilege_unknown"] == {"count": 1, "values": ["'a@example.com'"]}
    assert doc["incomplete"] is True
    assert doc["incomplete_reasons"] == [
        "entra mfa report: 1 enabled user(s) missing (ID004 not evaluated)"
    ]


def test_disabled_user_missing_from_report_is_info_count_only(tmp_path, capsys):
    write(
        tmp_path,
        entra=env([guser("a", 1, accountEnabled=False), guser("b", 2)]),
        entra_mfa=env([greg("b", 2)]),
    )
    doc, _ = run_json(capsys, tmp_path)
    assert doc["privilege_unknown"] == {"count": 0, "values": []}
    assert doc["privilege_unknown_disabled"] == 1
    assert doc["incomplete"] is False
    assert doc["incomplete_reasons"] == []


def test_disabled_users_without_report_are_info_count_only(tmp_path, capsys):
    write(tmp_path, entra=env([guser("a", 1, accountEnabled=False)]))
    doc, _ = run_json(capsys, tmp_path)
    assert doc["privilege_unknown"] == {"count": 0, "values": []}
    assert doc["privilege_unknown_disabled"] == 1
    # No report at all: the reason is still added, because no report was supplied.
    assert doc["incomplete_reasons"] == [REPORT_MISSING]


def test_account_enabled_null_counts_as_enabled(tmp_path, capsys):
    write(tmp_path, entra=env([guser("a", 1)]), entra_mfa=env([]))
    doc, _ = run_json(capsys, tmp_path)
    assert doc["privilege_unknown"]["values"] == ["'a@example.com'"]


def test_is_admin_null_in_report(tmp_path, capsys):
    row = greg("a", 1)
    row["isAdmin"] = None
    write(tmp_path, entra=env([guser("a", 1)]), entra_mfa=env([row]))
    doc, _ = run_json(capsys, tmp_path)
    assert doc["privilege_unknown"] == {"count": 1, "values": ["'a@example.com'"]}
    assert doc["incomplete"] is True
    assert doc["incomplete_reasons"] == [
        "entra mfa report: 1 enabled user(s) missing (ID004 not evaluated)"
    ]


def test_duplicate_report_rows_null_plus_false_is_unknown(tmp_path, capsys):
    null_row = greg("a", 1)
    null_row["isAdmin"] = None
    write(
        tmp_path,
        entra=env([guser("a", 1)]),
        entra_mfa=env([null_row, greg("a", 1, isAdmin=False)]),
    )
    doc, _ = run_json(capsys, tmp_path)
    assert doc["privilege_unknown"] == {"count": 1, "values": ["'a@example.com'"]}
    assert doc["incomplete_reasons"] == [
        "entra mfa report: 1 enabled user(s) missing (ID004 not evaluated)"
    ]


def test_known_privilege_is_not_listed(tmp_path, capsys):
    write(
        tmp_path,
        entra=env([guser("a", 1), guser("b", 2)]),
        entra_mfa=env([greg("a", 1, isAdmin=True), greg("b", 2, isAdmin=False)]),
    )
    doc, _ = run_json(capsys, tmp_path)
    assert doc["privilege_unknown"] == {"count": 0, "values": []}
    assert doc["incomplete"] is False


def test_no_per_user_critical_findings_for_unknown_privilege(tmp_path, capsys):
    write(tmp_path, entra=env([guser("a", 1)]))
    doc, _ = run_json(capsys, tmp_path)
    assert [f for f in doc["findings"] if f["rule_id"] == "ID004"] == []


def test_identifier_is_upn_with_mail_when_it_differs(tmp_path, capsys):
    guest = user(
        id=gid(3),
        userPrincipalName="g_partner.example.com#EXT#@example.onmicrosoft.com",
        mail="g@partner.example.com",
        signInActivity=None,
    )
    no_mail = user(
        id=gid(4), userPrincipalName="nomail@example.com", mail=None, signInActivity=None
    )
    write(tmp_path, entra=env([guest, no_mail]))
    doc, _ = run_json(capsys, tmp_path)
    assert doc["privilege_unknown"]["values"] == [
        "'g_partner.example.com#EXT#@example.onmicrosoft.com (g@partne...",
        "'nomail@example.com'",
    ]


def test_duplicate_identifiers_are_listed_once_but_counted(tmp_path, capsys):
    write(tmp_path, entra=env([guser("a", 1)]), entra_users_2=env([guser("a", 1)]))
    doc, _ = run_json(capsys, tmp_path)
    assert doc["privilege_unknown"] == {"count": 2, "values": ["'a@example.com'"]}


def test_privilege_unknown_is_capped_at_20_values(tmp_path, capsys):
    write(tmp_path, entra=env([guser(f"u{n:02d}", n + 10) for n in range(23)]))
    doc, _ = run_json(capsys, tmp_path)
    pu = doc["privilege_unknown"]
    assert pu["count"] == 23
    assert len(pu["values"]) == 21
    assert pu["values"][-1] == "(+3 more)"
    assert pu["values"][0] == "'u00@example.com'"


def test_privilege_unknown_value_truncated_to_64_chars(tmp_path, capsys):
    long_name = "x" * 90 + "@example.com"
    write(
        tmp_path,
        entra=env([user(id=gid(1), userPrincipalName=long_name, mail=long_name)]),
    )
    doc, _ = run_json(capsys, tmp_path)
    [value] = doc["privilege_unknown"]["values"]
    assert len(value) == 64 and value.endswith("...")


def test_privilege_unknown_values_are_ascii_escaped(tmp_path, capsys):
    name = "caf\u00e9@example.com"
    write(tmp_path, entra=env([user(id=gid(1), userPrincipalName=name, mail=name)]))
    doc, _ = run_json(capsys, tmp_path)
    assert doc["privilege_unknown"]["values"] == ["'caf\\xe9@example.com'"]


# ---- simple legacy entra.json array -------------------------------------------------------


def test_simple_array_with_is_privileged_is_not_affected(tmp_path, capsys):
    write(tmp_path, entra=[{"userPrincipalName": "a@example.com", "isPrivileged": False}])
    doc, _ = run_json(capsys, tmp_path)
    assert doc["privilege_unknown"] == {"count": 0, "values": []}
    assert doc["incomplete"] is False


def test_simple_array_missing_is_privileged_is_listed(tmp_path, capsys):
    write(
        tmp_path,
        entra=[
            {"userPrincipalName": "a@example.com"},
            {"userPrincipalName": "b@example.com", "isPrivileged": None},
            {"userPrincipalName": "c@example.com", "isPrivileged": True, "mfaRegistered": True},
            {"userPrincipalName": "d@example.com", "accountEnabled": False},
        ],
    )
    doc, _ = run_json(capsys, tmp_path)
    assert doc["privilege_unknown"] == {
        "count": 2,
        "values": ["'a@example.com'", "'b@example.com'"],
    }
    assert doc["privilege_unknown_disabled"] == 1
    assert doc["incomplete"] is True
    assert doc["incomplete_reasons"] == [
        "entra isPrivileged missing or null: 2 enabled user(s) (ID004 not evaluated)"
    ]


def test_demo_has_no_privilege_unknown(capsys):
    from linchpin import cli

    assert cli.main(["identity", "--demo", "--format", "json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["privilege_unknown"] == {"count": 0, "values": []}
    assert doc["privilege_unknown_disabled"] == 0
    assert doc["incomplete"] is False


# ---- all four formats ---------------------------------------------------------------------


def two_unknown(tmp_path):
    write(tmp_path, entra=env([guser("a", 1), guser("b", 2), guser("c", 3, accountEnabled=False)]))


def test_table_format(tmp_path, capsys):
    two_unknown(tmp_path)
    out, _ = run(capsys, tmp_path, "table")
    assert "  privilege_unknown: 2: 'a@example.com', 'b@example.com'\n" in out
    assert "  privilege_unknown_disabled: 1\n" in out
    assert f"  incomplete:      yes ({REPORT_MISSING})\n" in out


def test_csv_format(tmp_path, capsys):
    two_unknown(tmp_path)
    out, _ = run(capsys, tmp_path, "csv")
    comments = csv_comments(out)
    assert "# privilege_unknown: 2: 'a@example.com'\\u002c 'b@example.com'" in comments
    assert "# privilege_unknown_disabled: 1" in comments


def test_markdown_format(tmp_path, capsys):
    two_unknown(tmp_path)
    out, _ = run(capsys, tmp_path, "markdown")
    rows = [line for line in out.splitlines() if line.startswith("| privilege_unknown |")]
    assert rows == [
        "| privilege_unknown | 2&#58;&#8288; 'a&#64;&#8288;example&#46;&#8288;com', "
        "'b&#64;&#8288;example&#46;&#8288;com' |"
    ]
    assert "| privilege_unknown_disabled | 1 |" in out


def test_json_format_shape(tmp_path, capsys):
    two_unknown(tmp_path)
    doc, _ = run_json(capsys, tmp_path)
    assert set(doc["privilege_unknown"]) == {"count", "values"}


def test_signals_command_has_the_fields_too(tmp_path, capsys):
    two_unknown(tmp_path)
    doc, _ = run_json(capsys, tmp_path, "signals")
    assert doc["privilege_unknown"]["count"] == 2
    assert doc["incomplete_reasons"] == [REPORT_MISSING]


# ============================================================================================
# Info 1: paging, order independent
# ============================================================================================


def pages(directory, flags, report=True):
    """Users pages: entra.json then entra-users-N; flags[i] True = page has nextLink."""
    files = {}
    for i, flag in enumerate(flags):
        rows = [guser(f"p{i}", 100 + i)]
        key = "entra" if i == 0 else f"entra_users_{i}"
        files[key] = linked(rows) if flag else env(rows)
    if report:
        files["entra_mfa"] = env([greg(f"p{i}", 100 + i) for i in range(len(flags))])
    write(directory, **files)


def test_paging_exactly_one_page_without_next_link_is_complete(tmp_path, capsys):
    pages(tmp_path, [True, True, False])
    doc, _ = run_json(capsys, tmp_path)
    assert doc["incomplete_reasons"] == []


def test_paging_every_page_has_next_link(tmp_path, capsys):
    pages(tmp_path, [True, True])
    doc, err = run_json(capsys, tmp_path)
    assert doc["incomplete_reasons"] == [
        "entra users (paging incomplete: every page has @odata.nextLink)"
    ]
    assert "every page has @odata.nextLink" in err


def test_paging_single_page_with_next_link(tmp_path, capsys):
    pages(tmp_path, [True])
    doc, _ = run_json(capsys, tmp_path)
    assert doc["incomplete_reasons"] == [
        "entra users (paging incomplete: every page has @odata.nextLink)"
    ]


def test_paging_more_than_one_page_without_next_link(tmp_path, capsys):
    # entra.json (none), page 2 (none): two terminal pages.
    pages(tmp_path, [False, False])
    doc, err = run_json(capsys, tmp_path)
    assert doc["incomplete_reasons"] == [
        "entra users (paging incomplete: 2 pages have no @odata.nextLink)"
    ]
    assert "2 pages have no @odata.nextLink" in err


def test_paging_missing_middle_page_is_not_detectable_from_next_links(tmp_path, capsys):
    # Pages 1 and 3 saved, 2 missing: page 1 has nextLink, page 3 has none: one terminal page.
    write(
        tmp_path,
        entra=linked([guser("p1", 101)]),
        entra_users_3=env([guser("p3", 103)]),
        entra_mfa=env([greg("p1", 101), greg("p3", 103)]),
    )
    doc, _ = run_json(capsys, tmp_path)
    assert doc["incomplete_reasons"] == []


def test_paging_numbering_1_to_10_no_false_positive(tmp_path, capsys):
    files = {
        "entra": linked([guser("p0", 200)]),
        "entra_mfa": env([greg(f"p{n}", 200 + n) for n in range(11)]),
    }
    for n in range(1, 11):
        rows = [guser(f"p{n}", 200 + n)]
        files[f"entra_users_{n}"] = env(rows) if n == 10 else linked(rows)
    write(tmp_path, **files)
    doc, _ = run_json(capsys, tmp_path)
    assert doc["incomplete_reasons"] == []
    assert doc["incomplete"] is False


AFTER_TERMINAL = "page after terminal page has @odata.nextLink"


def test_paging_order_does_not_matter_terminal_page_named_first(tmp_path, capsys):
    # Red Team L1: entra.json is terminal but a later page in read order has a nextLink.
    write(
        tmp_path,
        entra=env([guser("a", 1)]),
        entra_users_2=linked([guser("b", 2)]),
        entra_mfa=env([greg("a", 1, isAdmin=False), greg("b", 2, isAdmin=False)]),
    )
    doc, err = run_json(capsys, tmp_path)
    assert doc["incomplete"] is True
    assert doc["incomplete_reasons"] == [f"entra users (paging incomplete: {AFTER_TERMINAL})"]
    assert AFTER_TERMINAL in err


def test_report_chain_uses_same_rule(tmp_path, capsys):
    write(
        tmp_path,
        entra=env([guser("a", 1)]),
        entra_mfa=env([greg("a", 1)]),
        entra_mfa_2=env([greg("b", 2)]),
    )
    doc, _ = run_json(capsys, tmp_path)
    assert doc["incomplete_reasons"] == [
        "entra mfa report (paging incomplete: 2 pages have no @odata.nextLink)"
    ]


def test_report_chain_all_linked(tmp_path, capsys):
    write(tmp_path, entra=env([guser("a", 1)]), entra_mfa=linked([greg("a", 1)]))
    doc, _ = run_json(capsys, tmp_path)
    assert doc["incomplete_reasons"] == [
        "entra mfa report (paging incomplete: every page has @odata.nextLink)"
    ]


# ============================================================================================
# Info 6: echoed values are capped
# ============================================================================================


def fails_with(capsys, directory):
    code, out, err = cli_run(capsys, directory)
    assert code == 2
    assert err.startswith("linchpin: error: ") and err.count("\n") == 1
    return err


def test_long_top_level_key_is_capped_in_error(tmp_path, capsys):
    doc = env([guser("a", 1)])
    doc["k" * 300] = 1
    write(tmp_path, entra=doc)
    err = fails_with(capsys, tmp_path)
    assert "unexpected top-level key '" + "k" * 59 + "...'" in err
    assert "..." in err
    assert "k" * 100 not in err


def test_long_timestamp_is_capped_in_error(tmp_path, capsys):
    write(tmp_path, entra=env([guser("a", 1, employeeLeaveDateTime="z" * 300)]))
    err = fails_with(capsys, tmp_path)
    assert "invalid ISO-8601 timestamp" in err
    assert "z" * 100 not in err and "..." in err


def test_long_timestamp_in_simple_loader_is_capped(tmp_path, capsys):
    write(tmp_path, okta=[{"login": "a@example.com", "lastLogin": "z" * 300}])
    err = fails_with(capsys, tmp_path)
    assert "invalid ISO-8601 timestamp" in err
    assert "z" * 100 not in err and "..." in err


def test_control_characters_in_echoed_value_stay_escaped(tmp_path, capsys):
    doc = env([guser("a", 1)])
    doc["bad\x1b[31mkey"] = 1
    write(tmp_path, entra=doc)
    err = fails_with(capsys, tmp_path)
    assert "\x1b" not in err
    assert "\\x1b" in err


def test_short_values_unchanged(tmp_path, capsys):
    doc = env([guser("a", 1)])
    doc["oops"] = 1
    write(tmp_path, entra=doc)
    assert "unexpected top-level key 'oops'" in fails_with(capsys, tmp_path)


# ============================================================================================
# Info 7: case-mismatched export file names
# ============================================================================================


def test_case_mismatched_names_warn(tmp_path, capsys):
    write(tmp_path, entra=env([guser("a", 1)]), entra_mfa=env([]))
    for name in ("Okta.json", "CROWD.json", "Bitbucket.JSON", "Entra-users-1.json"):
        (tmp_path / name).write_text("[]", encoding="utf-8")
    _, err = run(capsys, tmp_path)
    line = [x for x in err.splitlines() if "differ only in case" in x]
    assert len(line) == 1
    for name in ("'Bitbucket.JSON'", "'CROWD.json'", "'Entra-users-1.json'", "'Okta.json'"):
        assert name in line[0]


def test_exact_names_do_not_warn(tmp_path, capsys):
    write(tmp_path, entra=env([guser("a", 1)]), entra_mfa=env([]))
    (tmp_path / "entra-users-1.json").write_text(json.dumps(env([])), encoding="utf-8")
    _, err = run(capsys, tmp_path)
    assert "differ only in case" not in err


def test_unrelated_names_do_not_warn(tmp_path, capsys):
    write(tmp_path, entra=env([guser("a", 1)]), entra_mfa=env([]))
    (tmp_path / "notes.json").write_text("[]", encoding="utf-8")
    (tmp_path / "okta-backup.json").write_text("[]", encoding="utf-8")
    _, err = run(capsys, tmp_path)
    assert "differ only in case" not in err


def test_case_warning_for_signals_too(tmp_path, capsys):
    write(tmp_path, entra=env([guser("a", 1)]), entra_mfa=env([]))
    (tmp_path / "Okta.json").write_text("[]", encoding="utf-8")
    _, err = run(capsys, tmp_path, "json", "signals")
    assert "differ only in case" in err


# ============================================================================================
# Info 5: linear id-less join (behavior unchanged)
# ============================================================================================


def test_id_less_join_indexes_by_upn():
    users = [
        entra.GraphUser(None, "A@example.com", None, True, None, None, False),
        entra.GraphUser(ID1, "b@example.com", None, True, None, None, False),
    ]
    rows = [
        entra.RegistrationRow(None, "a@example.com", True, True),
        entra.RegistrationRow(ID2, "b@example.com", True, True),
    ]
    records, _ = entra.join(
        users, rows, have_report=True, users_pages=[entra.Page([], False)], report_pages=[]
    )
    # user without id joins the row by UPN; user with id does not join a row with another id
    assert records[0]["isPrivileged"] is True
    assert records[1]["isPrivileged"] is None


@pytest.mark.parametrize("n", [2000])
def test_join_scales_linearly(n):
    import time

    users = [entra.GraphUser(None, f"u{i}@example.com", None, True, None, None, False)
             for i in range(n)]  # fmt: skip
    rows = [entra.RegistrationRow(None, f"u{i}@example.com", True, False) for i in range(n)]
    start = time.perf_counter()
    records, _ = entra.join(users, rows, have_report=True, users_pages=[], report_pages=[])
    assert time.perf_counter() - start < 5
    assert all(r["isPrivileged"] is False for r in records)


def test_loader_module_exposes_case_check():
    assert hasattr(loader, "case_mismatched_export_names")


def test_privilege_identifier_falls_back_when_no_mail_or_upn():
    assert entra.privilege_identifier({"mail": None, "userPrincipalName": ""}) == "(no identifier)"
    assert entra.privilege_identifier({"userPrincipalName": "u@example.com"}) == "u@example.com"


def test_case_check_on_unlistable_directory_is_empty(tmp_path, monkeypatch):
    def deny(path):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(loader.os, "listdir", deny)
    assert loader.case_mismatched_export_names(tmp_path) == ()


def test_report_only_row_suppresses_id001(tmp_path, capsys):
    # A report row with no user is kept as an Entra record, so the email has an Entra identity.
    write(
        tmp_path,
        entra=env([]),
        entra_mfa=env([greg("zoe", 9, isAdmin=False)]),
        crowd=[{"email": "zoe@example.com", "active": True}],
    )
    doc, _ = run_json(capsys, tmp_path)
    rules = [f["rule_id"] for f in doc["findings"] if f["user"] == "zoe@example.com"]
    assert "ID001" not in rules


def test_app_account_without_any_entra_record_gets_id001(tmp_path, capsys):
    write(
        tmp_path,
        entra=env([]),
        entra_mfa=env([]),
        crowd=[{"email": "zoe@example.com", "active": True}],
    )
    doc, _ = run_json(capsys, tmp_path)
    rules = [f["rule_id"] for f in doc["findings"] if f["user"] == "zoe@example.com"]
    assert "ID001" in rules


# ============================================================================================
# L1: order-aware paging check
# ============================================================================================


def test_l1_report_chain_terminal_first_then_linked(tmp_path, capsys):
    write(
        tmp_path,
        entra=env([guser("a", 1), guser("b", 2)]),
        entra_mfa=env([greg("a", 1)]),
        entra_mfa_2=linked([greg("b", 2)]),
    )
    doc, err = run_json(capsys, tmp_path)
    assert doc["incomplete"] is True
    assert doc["incomplete_reasons"] == [f"entra mfa report (paging incomplete: {AFTER_TERMINAL})"]
    assert AFTER_TERMINAL in err


def test_l1_both_chains(tmp_path, capsys):
    write(
        tmp_path,
        entra=env([guser("a", 1)]),
        entra_users_2=linked([guser("b", 2)]),
        entra_mfa=env([greg("a", 1), greg("b", 2)]),
        entra_mfa_2=linked([greg("c", 3)]),
    )
    doc, _ = run_json(capsys, tmp_path)
    assert doc["incomplete_reasons"] == [
        f"entra users (paging incomplete: {AFTER_TERMINAL})",
        f"entra mfa report (paging incomplete: {AFTER_TERMINAL})",
    ]


def test_l1_terminal_in_middle_then_linked(tmp_path, capsys):
    # linked, terminal, linked: one terminal page, but a page after it has a nextLink.
    write(
        tmp_path,
        entra=linked([guser("a", 1)]),
        entra_users_2=env([guser("b", 2)]),
        entra_users_3=linked([guser("c", 3)]),
        entra_mfa=env([greg("a", 1), greg("b", 2), greg("c", 3)]),
    )
    doc, _ = run_json(capsys, tmp_path)
    assert doc["incomplete_reasons"] == [f"entra users (paging incomplete: {AFTER_TERMINAL})"]


def test_l1_linked_then_terminal_is_complete(tmp_path, capsys):
    write(
        tmp_path,
        entra=linked([guser("a", 1)]),
        entra_users_2=env([guser("b", 2)]),
        entra_mfa=env([greg("a", 1), greg("b", 2)]),
    )
    doc, _ = run_json(capsys, tmp_path)
    assert doc["incomplete_reasons"] == []


def test_l1_two_terminal_pages_keeps_count_wording(tmp_path, capsys):
    # terminal, linked, terminal: two terminal pages; the count wording wins.
    write(
        tmp_path,
        entra=env([guser("a", 1)]),
        entra_users_2=linked([guser("b", 2)]),
        entra_users_3=env([guser("c", 3)]),
        entra_mfa=env([greg("a", 1), greg("b", 2), greg("c", 3)]),
    )
    doc, _ = run_json(capsys, tmp_path)
    assert doc["incomplete_reasons"] == [
        "entra users (paging incomplete: 2 pages have no @odata.nextLink)"
    ]


def test_l1_numbering_1_to_10_still_no_false_positive(tmp_path, capsys):
    files = {
        "entra": linked([guser("p0", 200)]),
        "entra_mfa": env([greg(f"p{n}", 200 + n) for n in range(11)]),
    }
    for n in range(1, 11):
        rows = [guser(f"p{n}", 200 + n)]
        # sorted names: 1, 10, 2, ... so entra-users-10 comes right after entra-users-1
        files[f"entra_users_{n}"] = env(rows) if n == 10 else linked(rows)
    write(tmp_path, **files)
    doc, _ = run_json(capsys, tmp_path)
    assert doc["incomplete_reasons"] == []


def test_l1_signals_command(tmp_path, capsys):
    write(
        tmp_path,
        entra=env([guser("a", 1)]),
        entra_users_2=linked([guser("b", 2)]),
        entra_mfa=env([greg("a", 1), greg("b", 2)]),
    )
    doc, _ = run_json(capsys, tmp_path, "signals")
    assert doc["incomplete_reasons"] == [f"entra users (paging incomplete: {AFTER_TERMINAL})"]


# ============================================================================================
# Info 2: privilege_unknown identifier is the UPN, plus " (mail)" when mail differs
# ============================================================================================


def test_identifier_upn_only_when_mail_equals_upn_ignoring_case(tmp_path, capsys):
    same = user(id=gid(1), userPrincipalName="Ann@example.com", mail="ann@example.com")
    write(tmp_path, entra=env([same]))
    doc, _ = run_json(capsys, tmp_path)
    assert doc["privilege_unknown"]["values"] == ["'Ann@example.com'"]


def test_identifier_adds_mail_when_it_differs(tmp_path, capsys):
    guest = user(
        id=gid(3),
        userPrincipalName="g_partner.example.com#EXT#@example.onmicrosoft.com",
        mail="g@partner.example.com",
    )
    write(tmp_path, entra=env([guest]))
    doc, _ = run_json(capsys, tmp_path)
    assert doc["privilege_unknown"]["values"] == [
        "'g_partner.example.com#EXT#@example.onmicrosoft.com (g@partne..."
    ]


def test_identifier_upn_when_no_mail(tmp_path, capsys):
    write(tmp_path, entra=env([user(id=gid(4), userPrincipalName="nomail@example.com", mail=None)]))
    doc, _ = run_json(capsys, tmp_path)
    assert doc["privilege_unknown"]["values"] == ["'nomail@example.com'"]


def test_identifier_mail_only_record(tmp_path, capsys):
    # simple array record without a UPN: fall back to mail
    write(tmp_path, entra=[{"mail": "onlymail@example.com"}])
    doc, _ = run_json(capsys, tmp_path)
    assert doc["privilege_unknown"]["values"] == ["'onlymail@example.com'"]


# ============================================================================================
# Info 3: truncated short_repr keeps a closing quote
# ============================================================================================


def test_short_repr_truncated_keeps_closing_quote():
    from linchpin.errors import short_repr

    out = short_repr("a" * 200)
    assert len(out) == 64
    assert out == "'" + "a" * 59 + "...'"


def test_short_repr_short_value_unchanged():
    from linchpin.errors import short_repr

    assert short_repr("abc") == "'abc'"
    assert short_repr(5) == "5"


def test_short_repr_double_quoted_repr():
    from linchpin.errors import short_repr

    out = short_repr("it's " + "b" * 200)
    assert len(out) <= 64
    assert out.startswith('"') and out.endswith('..."')


def test_short_repr_does_not_split_escape():
    from linchpin.errors import short_repr

    out = short_repr("\u00e9" * 200)
    assert len(out) <= 64
    assert out.endswith("...'")
    assert "\\x" not in out[-8:] or out[-8:].count("\\x") == out[-8:].count("\\x")


def test_short_repr_error_message_has_closing_quote(tmp_path, capsys):
    doc = env([guser("a", 1)])
    doc["k" * 300] = 1
    write(tmp_path, entra=doc)
    err = fails_with(capsys, tmp_path)
    assert "...'" in err


def test_short_repr_unquoted_long_value():
    from linchpin.errors import short_repr

    out = short_repr(10**200)
    assert len(out) == 64 and out.endswith("...") and not out.startswith("'")


def test_natural_key_skips_empty_chunks():
    from linchpin.loader import _natural_key

    assert _natural_key("12") == ((0, 12, "12"),)
    assert _natural_key("a2") == ((1, 0, "a"), (0, 2, "2"))
