"""v0.3 PR4 follow-up (Q5): an unfinished @odata.nextLink chain marks the run incomplete.

A chain is unfinished unless exactly one of its pages has no @odata.nextLink, whatever the
file order (Red Team Info 1 replaced the earlier last-page-in-read-order rule). The run
details get a new
additive list ``incomplete_reasons`` (schema 2 stays 2), and ``incomplete`` is true when it or
``missing_sources`` is non-empty. The stderr warning stays.
"""

import csv
import io
import json

from test_v030_entra_graph import ID1, ID2, cli_run, env, reg, user, write

LINK = "https://graph.microsoft.com/v1.0/users?$skiptoken=FICTIONAL"
# Red Team Info 1: order-independent. Exactly one page without @odata.nextLink = complete.
ALL_LINKED = "every page has @odata.nextLink"
USERS_REASON = f"entra users (paging incomplete: {ALL_LINKED})"
REPORT_REASON = f"entra mfa report (paging incomplete: {ALL_LINKED})"
USERS_MULTI = "entra users (paging incomplete: 2 pages have no @odata.nextLink)"
USERS_WARNING = f"linchpin: warning: Entra users export looks incomplete: {ALL_LINKED}"
REPORT_WARNING = f"linchpin: warning: Entra MFA registration report looks incomplete: {ALL_LINKED}"


def linked(rows):
    return env(rows, **{"@odata.nextLink": LINK})


def base(directory, **files):
    write(directory, **files)


def run_json(capsys, directory, command="identity"):
    code, out, err = cli_run(capsys, directory, command, "json")
    assert code == 0, err
    return json.loads(out), err


def plain_user(gid=ID1, name="a"):
    return user(id=gid, userPrincipalName=f"{name}@example.com", signInActivity=None)


def plain_reg(gid=ID1, name="a"):
    return reg(id=gid, userPrincipalName=f"{name}@example.com")


# ---- the three cases from the request ---------------------------------------------------


def test_one_page_with_next_link_is_incomplete(tmp_path, capsys):
    base(tmp_path, entra=linked([plain_user()]), entra_mfa=env([plain_reg()]))
    doc, err = run_json(capsys, tmp_path)
    assert doc["incomplete"] is True
    assert doc["incomplete_reasons"] == [USERS_REASON]
    assert doc["missing_sources"] == []
    assert USERS_WARNING in err.splitlines()


def test_several_pages_last_with_next_link_is_incomplete(tmp_path, capsys):
    base(
        tmp_path,
        entra=linked([plain_user()]),
        entra_users_2=linked([plain_user(ID2, "b")]),
        entra_mfa=env([plain_reg(), plain_reg(ID2, "b")]),
    )
    doc, err = run_json(capsys, tmp_path)
    assert doc["incomplete"] is True
    assert doc["incomplete_reasons"] == [USERS_REASON]
    assert USERS_WARNING in err.splitlines()


def test_complete_chain_is_complete(tmp_path, capsys):
    base(
        tmp_path,
        entra=linked([plain_user()]),
        entra_users_2=env([plain_user(ID2, "b")]),
        entra_mfa=env([plain_reg(), plain_reg(ID2, "b")]),
    )
    doc, err = run_json(capsys, tmp_path)
    assert doc["incomplete"] is False
    assert doc["incomplete_reasons"] == []
    assert "paging incomplete" not in err


# ---- report chain, both chains, last page only ------------------------------------------


def test_report_last_page_with_next_link_is_incomplete(tmp_path, capsys):
    base(tmp_path, entra=env([plain_user()]), entra_mfa=linked([plain_reg()]))
    doc, err = run_json(capsys, tmp_path)
    assert doc["incomplete"] is True
    assert doc["incomplete_reasons"] == [REPORT_REASON]
    assert REPORT_WARNING in err.splitlines()


def test_report_several_pages_last_with_next_link(tmp_path, capsys):
    base(
        tmp_path,
        entra=env([plain_user(), plain_user(ID2, "b")]),
        entra_mfa=linked([plain_reg()]),
        entra_mfa_2=linked([plain_reg(ID2, "b")]),
    )
    doc, _ = run_json(capsys, tmp_path)
    assert doc["incomplete_reasons"] == [REPORT_REASON]


def test_report_complete_chain(tmp_path, capsys):
    base(
        tmp_path,
        entra=env([plain_user(), plain_user(ID2, "b")]),
        entra_mfa=linked([plain_reg()]),
        entra_mfa_2=env([plain_reg(ID2, "b")]),
    )
    doc, _ = run_json(capsys, tmp_path)
    assert doc["incomplete"] is False
    assert doc["incomplete_reasons"] == []


def test_both_chains_unfinished_listed_in_order(tmp_path, capsys):
    base(tmp_path, entra=linked([plain_user()]), entra_mfa=linked([plain_reg()]))
    doc, err = run_json(capsys, tmp_path)
    assert doc["incomplete"] is True
    assert doc["incomplete_reasons"] == [USERS_REASON, REPORT_REASON]
    lines = err.splitlines()
    assert USERS_WARNING in lines and REPORT_WARNING in lines


def test_terminal_page_first_and_later_page_linked_is_incomplete(tmp_path, capsys):
    # entra.json has no nextLink, the later page has one: exactly one terminal page.
    base(
        tmp_path,
        entra=env([plain_user()]),
        entra_users_2=linked([plain_user(ID2, "b")]),
        entra_mfa=env([plain_reg(), plain_reg(ID2, "b")]),
    )
    doc, _ = run_json(capsys, tmp_path)
    assert doc["incomplete_reasons"] == [
        "entra users (paging incomplete: page after terminal page has @odata.nextLink)"
    ]


def test_extra_pages_are_sorted_by_name(tmp_path, capsys):
    # entra-users-a (nextLink) then entra-users-b (none): complete.
    base(
        tmp_path,
        entra=linked([plain_user()]),
        entra_users_a=linked([plain_user(ID2, "b")]),
        entra_users_b=env([plain_user("00000000-0000-4000-8000-000000000003", "c")]),
        entra_mfa=env(
            [
                plain_reg(),
                plain_reg(ID2, "b"),
                plain_reg("00000000-0000-4000-8000-000000000003", "c"),
            ]
        ),
    )
    doc, _ = run_json(capsys, tmp_path)
    assert doc["incomplete_reasons"] == []


def test_two_terminal_pages_are_incomplete(tmp_path, capsys):
    base(
        tmp_path,
        entra=linked([plain_user()]),
        entra_users_a=env([plain_user(ID2, "b")]),
        entra_users_b=linked([plain_user("00000000-0000-4000-8000-000000000003", "c")]),
        entra_mfa=env(
            [
                plain_reg(),
                plain_reg(ID2, "b"),
                plain_reg("00000000-0000-4000-8000-000000000003", "c"),
            ]
        ),
    )
    doc, _ = run_json(capsys, tmp_path)
    # entra.json linked, a terminal, b linked: one terminal page, but b follows it with a nextLink
    assert doc["incomplete_reasons"] == [
        "entra users (paging incomplete: page after terminal page has @odata.nextLink)"
    ]


# ---- combined with missing export files, other inputs, other command --------------------


def test_missing_export_file_and_paging_are_both_listed(tmp_path, capsys):
    write(tmp_path, entra=linked([plain_user()]), entra_mfa=env([plain_reg()]))
    (tmp_path / "okta.json").unlink()
    doc, err = run_json(capsys, tmp_path)
    assert doc["incomplete"] is True
    assert doc["missing_sources"] == ["okta"]
    assert doc["incomplete_reasons"] == [USERS_REASON]
    assert "linchpin: warning: incomplete run: missing export file(s): okta.json" in err


def test_paging_only_does_not_print_missing_file_warning(tmp_path, capsys):
    base(tmp_path, entra=linked([plain_user()]), entra_mfa=env([plain_reg()]))
    _, err = run_json(capsys, tmp_path)
    assert "missing export file(s)" not in err


def test_simple_entra_array_is_complete(tmp_path, capsys):
    base(tmp_path, entra=[])
    doc, _ = run_json(capsys, tmp_path)
    assert doc["incomplete"] is False
    assert doc["incomplete_reasons"] == []


def test_report_only_export_last_page_linked(tmp_path, capsys):
    base(tmp_path, entra_mfa=linked([plain_reg()]))
    doc, _ = run_json(capsys, tmp_path)
    assert doc["incomplete_reasons"] == [REPORT_REASON]


def test_signals_command_also_marks_incomplete(tmp_path, capsys):
    base(tmp_path, entra=linked([plain_user()]), entra_mfa=env([plain_reg()]))
    doc, err = run_json(capsys, tmp_path, "signals")
    assert doc["incomplete"] is True
    assert doc["incomplete_reasons"] == [USERS_REASON]
    # The Entra notes stay identity-only, as before.
    assert "paging incomplete" not in err and "looks incomplete" not in err


def test_demo_is_complete_with_no_reasons(capsys):
    from linchpin import cli

    code = cli.main(["identity", "--demo", "--format", "json"])
    doc = json.loads(capsys.readouterr().out)
    assert code == 0
    assert doc["incomplete"] is False
    assert doc["incomplete_reasons"] == []


# ---- every output format ------------------------------------------------------------------


def test_table_shows_reasons(tmp_path, capsys):
    base(tmp_path, entra=linked([plain_user()]), entra_mfa=linked([plain_reg()]))
    code, out, _ = cli_run(capsys, tmp_path, "identity", "table")
    assert code == 0
    assert f"  incomplete:      yes ({USERS_REASON}; {REPORT_REASON})\n" in out


def test_table_complete_shows_no(tmp_path, capsys):
    base(tmp_path, entra=env([plain_user()]), entra_mfa=env([plain_reg()]))
    _, out, _ = cli_run(capsys, tmp_path, "identity", "table")
    assert "  incomplete:      no\n" in out
    assert "incomplete_reasons" not in out  # shown inside the incomplete line, like missing_sources


def test_csv_comment_line(tmp_path, capsys):
    base(tmp_path, entra=linked([plain_user()]), entra_mfa=env([plain_reg()]))
    _, out, _ = cli_run(capsys, tmp_path, "identity", "csv")
    rows = list(csv.reader(io.StringIO(out)))
    comments = [r for r in rows if r and r[0].startswith("#")]
    assert all(len(r) == 1 for r in comments)
    assert [f"# incomplete_reasons: {USERS_REASON}"] in comments
    assert ["# incomplete: yes"] in comments


def test_markdown_reasons_row_is_escaped(tmp_path, capsys):
    base(tmp_path, entra=linked([plain_user()]), entra_mfa=env([plain_reg()]))
    _, out, _ = cli_run(capsys, tmp_path, "identity", "markdown")
    rows = [x for x in out.splitlines() if x.startswith("| incomplete_reasons |")]
    assert rows == [
        "| incomplete_reasons | entra users \\(paging incomplete&#58;&#8288; every page has "
        "&#64;&#8288;odata&#46;&#8288;nextLink\\) |"
    ]
    assert "| incomplete | yes |" in out


def test_markdown_complete_shows_none(tmp_path, capsys):
    base(tmp_path, entra=env([plain_user()]), entra_mfa=env([plain_reg()]))
    _, out, _ = cli_run(capsys, tmp_path, "identity", "markdown")
    assert "| incomplete_reasons | \\(none\\) |" in out


def test_csv_and_markdown_join_two_reasons_with_semicolon(tmp_path, capsys):
    base(tmp_path, entra=linked([plain_user()]), entra_mfa=linked([plain_reg()]))
    both = f"{USERS_REASON}; {REPORT_REASON}"
    _, out, _ = cli_run(capsys, tmp_path, "identity", "csv")
    comments = [r for r in csv.reader(io.StringIO(out)) if r and r[0].startswith("#")]
    assert [f"# incomplete_reasons: {both}"] in comments
    _, out, _ = cli_run(capsys, tmp_path, "identity", "markdown")
    escaped = both.replace("(", r"\(").replace(")", r"\)")
    escaped = escaped.replace(": ", "&#58;&#8288; ").replace("@", "&#64;&#8288;")
    escaped = escaped.replace("odata.", "odata&#46;&#8288;")
    rows = [x for x in out.splitlines() if x.startswith("| incomplete_reasons |")]
    assert rows == [f"| incomplete_reasons | {escaped} |"]


def test_table_missing_file_and_paging_together(tmp_path, capsys):
    write(tmp_path, entra=linked([plain_user()]), entra_mfa=env([plain_reg()]))
    (tmp_path / "okta.json").unlink()
    _, out, _ = cli_run(capsys, tmp_path, "identity", "table")
    assert f"  incomplete:      yes (missing sources: okta; {USERS_REASON})\n" in out
