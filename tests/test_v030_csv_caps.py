"""v0.3 PR 2, Red Team round 2 on ed2df8f.

M2: CSV run-details '#' comment lines were written raw, so a status containing commas or
double quotes split the comment into several CSV cells, and a later cell could start with a
formula character (e.g. '=HYPERLINK(...)').
Info 3: the unrecognized-values list in the run details and the stderr warning is capped.
"""

import csv
import io
import json

import pytest

from linchpin import cli

HYPERLINK = 'x,=HYPERLINK("http://evil.example","click")'
DDE = "=cmd|'/c calc'!A1"
FORMULA_CHARS = ("=", "+", "-", "@")


def write(directory, okta):
    (directory / "okta.json").write_text(json.dumps(okta), encoding="utf-8")
    for name in ("entra", "crowd"):
        (directory / f"{name}.json").write_text("[]", encoding="utf-8")
    (directory / "bitbucket.json").write_text('{"users": [], "events": []}', encoding="utf-8")


def run_cli(capsys, *argv):
    code = cli.main(list(argv))
    cap = capsys.readouterr()
    return code, cap.out, cap.err


def pandas_c_comment_filter(text):
    """Mimic pandas read_csv(comment='#'), C engine: a physical line whose first character is
    '#' is dropped. Verified against pandas 3.1.2 (C engine) outside the test suite."""
    return "".join(ln + "\n" for ln in text.splitlines() if not ln.startswith("#"))


# ---- M2: CSV comment lines are single, safe cells ---------------------------------------


@pytest.fixture
def formula_dir(tmp_path):
    write(
        tmp_path,
        [
            {"email": "a@x.com", "status": HYPERLINK},
            {"email": "b@x.com", "status": DDE},
            {"email": "c@x.com", "status": "+1,2"},
            {"email": "d@x.com", "status": "-2+3"},
            {"email": "e@x.com", "status": "@SUM(A1)"},
        ],
    )
    return tmp_path


def test_csv_comment_lines_have_no_formula_cells(formula_dir, capsys):
    code, out, _ = run_cli(capsys, "identity", "--data", str(formula_dir), "--format", "csv")
    assert code == 0
    rows = list(csv.reader(io.StringIO(out)))
    comments = [r for r in rows if r and r[0].startswith("#")]
    assert (
        len(comments) == 11 + 4
    )  # run fields (incl. unknown_okta_statuses, mfa_unknown, never_signed_in,
    # incomplete_reasons, privilege_unknown, privilege_unknown_disabled)
    # plus 4 sources
    for row in comments:
        assert len(row) == 1, row  # one cell per comment line
        for cell in row:
            assert cell.lstrip()[:1] not in FORMULA_CHARS, cell
            assert cell[2:].lstrip()[:1] not in FORMULA_CHARS, cell  # text after '# '
    # every cell of the whole file
    for row in rows:
        for cell in row:
            assert cell.lstrip()[:1] not in FORMULA_CHARS, cell


def test_csv_every_physical_comment_line_starts_with_hash(formula_dir, capsys):
    _, out, _ = run_cli(capsys, "identity", "--data", str(formula_dir), "--format", "csv")
    lines = out.splitlines()
    header = lines.index("rule_id,severity,user,source,reason,evidence")
    for ln in lines[:header]:
        assert ln.startswith("# "), repr(ln)
    # pandas C engine comment='#' therefore drops all of them and sees the header next
    kept = list(csv.reader(io.StringIO(pandas_c_comment_filter(out))))
    assert kept[0] == ["rule_id", "severity", "user", "source", "reason", "evidence"]


def test_csv_comment_escapes_csv_special_characters(formula_dir, capsys):
    _, out, _ = run_cli(capsys, "identity", "--data", str(formula_dir), "--format", "csv")
    line = next(ln for ln in out.splitlines() if ln.startswith("# unknown_okta_statuses"))
    assert '"' not in line and "," not in line
    assert "\\u002c=HYPERLINK(\\u0022http://evil.example\\u0022" in line
    assert "\\u0022=cmd|" in line


def test_csv_missing_sources_comment_is_one_cell(tmp_path, capsys):
    (tmp_path / "okta.json").write_text("[]", encoding="utf-8")
    _, out, _ = run_cli(capsys, "identity", "--data", str(tmp_path), "--format", "csv")
    rows = list(csv.reader(io.StringIO(out)))
    [row] = [r for r in rows if r and r[0].startswith("# missing_sources")]
    assert row == ["# missing_sources: entra\\u002c crowd\\u002c bitbucket"]


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("# =HYPERLINK(1)", "# '=HYPERLINK(1)"),
        ("# +1", "# '+1"),
        ("# -1", "# '-1"),
        ("# @SUM(A1)", "# '@SUM(A1)"),
        ("#   =1", "#   '=1"),
        ("# schema_version: 2", "# schema_version: 2"),
        ("#no-space", "#no-space"),
        # QE Low (1b03e8d): pin CR/LF escaping too.
        ("# a\r\nb", "# a\\u000d\\u000ab"),
        ('# a\nb,c"d', "# a\\u000ab\\u002cc\\u0022d"),
        ("# a\rb", "# a\\u000db"),
    ],
)
def test_csv_comment_formula_guard_after_hash(line, expected):
    from linchpin.output import _csv_comment_line

    assert _csv_comment_line(line) == expected


def test_csv_findings_cells_still_guarded(tmp_path, capsys):
    write(tmp_path, [])
    (tmp_path / "crowd.json").write_text(
        json.dumps([{"email": "=evil@x.com", "active": True}]), encoding="utf-8"
    )
    _, out, _ = run_cli(capsys, "identity", "--data", str(tmp_path), "--format", "csv")
    rows = list(csv.reader(io.StringIO(pandas_c_comment_filter(out))))
    users = [r[2] for r in rows[1:] if r]
    assert users and all(u.startswith("'=") for u in users)


# ---- Info 3: cap the unrecognized-values list ------------------------------------------


def many_unknown(n):
    return [{"email": f"u{i}@x.com", "status": f"UNK{i:05d}"} for i in range(n)]


def test_cap_5000_distinct_values_in_all_formats_and_warning(tmp_path, capsys):
    write(tmp_path, many_unknown(5000))
    results = {}
    for fmt in ("table", "json", "csv", "markdown"):
        code, out, err = run_cli(capsys, "identity", "--data", str(tmp_path), "--format", fmt)
        assert code == 0
        results[fmt] = out
        warnings = [ln for ln in err.splitlines() if "unrecognized Okta status" in ln]
        assert len(warnings) == 1
        assert "(+4980 more)" in warnings[0]
        assert "'UNK00019'" in warnings[0]
        assert "'UNK00020'" not in warnings[0]
        assert len(warnings[0]) < 3000
    doc = json.loads(results["json"])["unknown_okta_statuses"]
    assert doc["count"] == 5000
    assert len(doc["values"]) == 21
    assert doc["values"][:20] == [f"'UNK{i:05d}'" for i in range(20)]
    assert doc["values"][20] == "(+4980 more)"
    for fmt in ("table", "csv", "markdown"):
        line = next(ln for ln in results[fmt].splitlines() if "unknown_okta_statuses" in ln)
        # Markdown escapes '(' and ')' with a backslash.
        # Markdown also writes ':' as a character reference plus a word joiner.
        plain = line.replace("\\(", "(").replace("\\)", ")").replace("&#58;&#8288;", ":")
        assert "5000: 'UNK00000'" in plain
        assert "(+4980 more)" in plain
        assert "UNK00020" not in plain


def test_cap_exactly_20_values_has_no_more_marker(tmp_path, capsys):
    write(tmp_path, many_unknown(20))
    _, out, err = run_cli(capsys, "identity", "--data", str(tmp_path), "--format", "json")
    doc = json.loads(out)["unknown_okta_statuses"]
    assert doc["count"] == 20 and len(doc["values"]) == 20
    assert "more)" not in err


def test_cap_truncates_long_values_to_64_chars(tmp_path, capsys):
    big = "Z" * 2_000_000
    write(tmp_path, [{"email": "big@x.com", "status": big}, {"email": "s@x.com", "status": "DEL"}])
    outputs = {}
    for fmt in ("table", "json", "csv", "markdown"):
        code, out, err = run_cli(capsys, "signals", "--data", str(tmp_path), "--format", fmt)
        assert code == 0
        outputs[fmt] = out
        warning = next(ln for ln in err.splitlines() if "unrecognized Okta status" in ln)
        assert len(warning) < 500
        assert "'ZZZ" in warning and "..." in warning
    doc = json.loads(outputs["json"])["unknown_okta_statuses"]
    assert doc["count"] == 2
    # sorted: "'DEL'" < "'ZZZ..."
    assert doc["values"][0] == "'DEL'"
    shown = doc["values"][1]
    assert len(shown) == 64 and shown.startswith("'ZZZ") and shown.endswith("...")
    for fmt in ("table", "csv", "markdown"):
        assert len(outputs[fmt]) < 5000


def test_truncation_does_not_split_escape_sequences():
    from linchpin.runinfo import truncate_display

    # 30 Cyrillic letters: ascii() is "'" + 30 x "\\u0405" (6 chars) + "'" = 182 chars
    shown = ascii("\u0405" * 30)
    cut = truncate_display(shown)
    assert len(cut) <= 64 and cut.endswith("...")
    body = cut[:-3]
    # every escape is complete: the tail after the last backslash is a full \\uXXXX
    tail = body[body.rfind("\\") :]
    assert len(tail) == 6 and tail.startswith("\\u")


def test_short_values_unchanged_by_truncation():
    from linchpin.runinfo import truncate_display

    assert truncate_display("'DELETED'") == "'DELETED'"
    assert truncate_display("x" * 64) == "x" * 64


@pytest.mark.parametrize(
    ("pad", "escape"),
    [(51, "\\U0001f600"), (53, "\\U0001f600"), (56, "\\u0405"), (58, "\\x85"), (59, "\\\\")],
)
def test_truncation_drops_an_escape_that_would_be_split(pad, escape):
    from linchpin.runinfo import truncate_display

    shown = "'" + "a" * pad + escape + "b" * 30 + "'"
    cut = truncate_display(shown)
    assert len(cut) <= 64 and cut.endswith("...")
    assert cut[:-3] == "'" + "a" * pad  # the straddling escape is dropped whole
