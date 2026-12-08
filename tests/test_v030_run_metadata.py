"""v0.3 PR 1: run details in every output format, and incomplete-run warnings."""

import csv
import hashlib
import io
import json
from datetime import datetime, timezone

import pytest

from linchpin import __version__, cli
from linchpin.demo import DEMO_NOW, generate

PROVIDERS = ("entra", "okta", "crowd", "bitbucket")
DEMO_RUN_TIME = "2026-10-01T15:00:00Z"


def write_exports(directory, providers=PROVIDERS, data=None):
    data = data or generate()
    for k in providers:
        (directory / f"{k}.json").write_text(json.dumps(data[k]))
    return data


def run(capsys, *argv):
    code = cli.main(list(argv))
    cap = capsys.readouterr()
    return code, cap.out, cap.err


def sha256_of(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


# ---- JSON: schema 2 envelope ----------------------------------------------------------


def test_json_is_envelope_with_run_details(capsys):
    code, out, err = run(capsys, "identity", "--demo", "--format", "json")
    assert code == 0 and err == ""
    doc = json.loads(out)
    assert isinstance(doc, dict)
    assert doc["schema_version"] == 2
    assert doc["tool_version"] == __version__
    assert doc["run_time"] == DEMO_RUN_TIME
    assert doc["incomplete"] is False
    assert doc["missing_sources"] == []
    assert [s["provider"] for s in doc["sources"]] == list(PROVIDERS)
    assert [s["file"] for s in doc["sources"]] == [f"{p}.json" for p in PROVIDERS]
    assert all(len(s["sha256"]) == 64 for s in doc["sources"])
    # v0.3 Okta status mapping: the STAGED duplicate no longer fires ID002 (13 -> 11).
    assert len(doc["findings"]) == 11


def test_json_findings_keep_their_fields(capsys):
    _, out, _ = run(capsys, "signals", "--demo", "--format", "json")
    doc = json.loads(out)
    assert {f["rule_id"] for f in doc["findings"]} == {"SIG001", "SIG002"}
    for f in doc["findings"]:
        assert set(f) == {"rule_id", "severity", "user", "source", "reason", "evidence"}


def test_json_empty_run_still_has_envelope(tmp_path, capsys):
    _, out, _ = run(capsys, "identity", "--data", str(tmp_path), "--format", "json")
    doc = json.loads(out)
    assert doc["findings"] == []
    assert doc["incomplete"] is True


# ---- source hashes --------------------------------------------------------------------


def test_data_source_hashes_are_sha256_of_file_bytes(tmp_path, capsys):
    write_exports(tmp_path)
    (tmp_path / "okta.json").write_text(json.dumps(generate()["okta"], indent=3))
    _, out, _ = run(capsys, "identity", "--data", str(tmp_path), "--format", "json")
    got = {s["provider"]: s for s in json.loads(out)["sources"]}
    for p in PROVIDERS:
        assert got[p]["sha256"] == sha256_of(tmp_path / f"{p}.json")
        assert got[p]["file"] == f"{p}.json"
    assert str(tmp_path) not in out  # file names, never absolute paths


def test_demo_source_hashes_are_canonical_json_of_generated_data(capsys):
    _, out, _ = run(capsys, "identity", "--demo", "--format", "json")
    data = generate()
    got = {s["provider"]: s["sha256"] for s in json.loads(out)["sources"]}
    for p in PROVIDERS:
        canonical = json.dumps(data[p], sort_keys=True, separators=(",", ":")).encode()
        assert got[p] == hashlib.sha256(canonical).hexdigest()


def test_demo_hashes_change_with_seed(capsys):
    _, a, _ = run(capsys, "identity", "--demo", "--format", "json")
    _, b, _ = run(capsys, "identity", "--demo", "--seed", "7", "--format", "json")
    assert json.loads(a)["sources"] != json.loads(b)["sources"]


# ---- run time -------------------------------------------------------------------------


def test_run_time_honors_now_in_utc(tmp_path, capsys):
    write_exports(tmp_path)
    _, out, _ = run(
        capsys,
        "identity",
        "--data",
        str(tmp_path),
        "--now",
        "2026-11-02T09:30:00+05:00",
        "--format",
        "json",
    )
    assert json.loads(out)["run_time"] == "2026-11-02T04:30:00Z"


def test_run_time_data_without_now_is_wall_clock_utc(tmp_path, capsys, monkeypatch):
    fixed = datetime(2026, 12, 7, 23, 15, 4, 987654, tzinfo=timezone.utc)

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return fixed.astimezone(tz) if tz else fixed.replace(tzinfo=None)

    monkeypatch.setattr(cli, "datetime", Clock)
    write_exports(tmp_path)
    _, out, _ = run(capsys, "signals", "--data", str(tmp_path), "--format", "json")
    assert json.loads(out)["run_time"] == "2026-12-07T23:15:04Z"


def test_run_time_demo_now_override(capsys):
    _, out, _ = run(
        capsys, "identity", "--demo", "--now", "2026-05-01T00:00:00Z", "--format", "json"
    )
    assert json.loads(out)["run_time"] == "2026-05-01T00:00:00Z"


def test_demo_output_is_deterministic(capsys):
    for fmt in ("table", "json", "csv", "markdown"):
        _, a, _ = run(capsys, "identity", "--demo", "--format", fmt)
        _, b, _ = run(capsys, "identity", "--demo", "--format", fmt)
        assert a == b


# ---- missing sources: warning + incomplete flag, exit 0 -------------------------------


def test_empty_folder_warns_and_flags_incomplete(tmp_path, capsys):
    code, out, err = run(capsys, "identity", "--data", str(tmp_path))
    assert code == 0
    assert "No findings." in out
    assert "linchpin: warning: incomplete run" in err
    for p in PROVIDERS:
        assert f"{p}.json" in err
    assert any(ln.strip().startswith("incomplete:") and "yes" in ln for ln in out.splitlines())


def test_some_missing_sources_listed_in_json(tmp_path, capsys):
    write_exports(tmp_path, providers=("entra", "bitbucket"))
    code, out, err = run(capsys, "signals", "--data", str(tmp_path), "--format", "json")
    assert code == 0
    doc = json.loads(out)
    assert doc["incomplete"] is True
    assert doc["missing_sources"] == ["okta", "crowd"]
    assert [s["provider"] for s in doc["sources"]] == ["entra", "bitbucket"]
    assert err.count("warning") == 1
    assert "okta.json" in err and "crowd.json" in err and "entra.json" not in err


def test_all_sources_present_no_warning(tmp_path, capsys):
    write_exports(tmp_path)
    code, out, err = run(capsys, "identity", "--data", str(tmp_path), "--format", "json")
    assert code == 0 and err == ""
    assert json.loads(out)["incomplete"] is False


def test_demo_is_complete(capsys):
    _, out, err = run(capsys, "identity", "--demo", "--format", "json")
    assert err == ""
    assert json.loads(out)["incomplete"] is False


def test_dangling_symlink_export_is_an_error_not_missing(tmp_path, capsys):
    # Review follow-up: a dangling symlink is present but broken, so it is a load error
    # (exit 2), not a missing source. See tests/test_v030_loader_presence.py.
    write_exports(tmp_path, providers=("entra", "okta", "bitbucket"))
    (tmp_path / "crowd.json").symlink_to(tmp_path / "nowhere.json")
    code, out, err = run(capsys, "identity", "--data", str(tmp_path), "--format", "json")
    assert code == 2
    assert out == ""
    assert "crowd.json: broken symlink" in err


# ---- table ----------------------------------------------------------------------------


def test_table_starts_with_run_details(tmp_path, capsys):
    write_exports(tmp_path, providers=("entra", "okta", "crowd"))
    _, out, _ = run(capsys, "identity", "--data", str(tmp_path))
    lines = out.splitlines()
    assert lines[0] == "Run details"
    assert "  schema_version:  2" in lines
    assert f"  tool_version:    {__version__}" in lines
    header = lines.index(next(ln for ln in lines if ln.startswith("RULE_ID")))
    block = lines[:header]
    assert any(ln.startswith("  run_time:        ") and ln.endswith("Z") for ln in block)
    assert "  incomplete:      yes (missing sources: bitbucket)" in block
    src_lines = [ln for ln in block if ln.strip().split()[:1] in ([p] for p in PROVIDERS)]
    assert len(src_lines) == 3
    assert sha256_of(tmp_path / "entra.json") in out
    assert "bitbucket.json" not in "\n".join(src_lines)
    assert lines[-1] == "13 finding(s)." or lines[-1].endswith("finding(s).")


def test_table_demo_run_details(capsys):
    _, out, _ = run(capsys, "signals", "--demo")
    assert out.startswith("Run details\n")
    assert "  incomplete:      no" in out.splitlines()
    assert f"  run_time:        {DEMO_RUN_TIME}" in out.splitlines()


# ---- CSV ------------------------------------------------------------------------------


def test_csv_run_details_are_comment_lines_before_header(tmp_path, capsys):
    write_exports(tmp_path, providers=("okta",))
    _, out, _ = run(capsys, "identity", "--data", str(tmp_path), "--format", "csv")
    lines = out.splitlines()
    comments = [ln for ln in lines if ln.startswith("#")]
    rest = [ln for ln in lines if not ln.startswith("#")]
    assert lines[: len(comments)] == comments  # all comments come first
    assert rest[0] == "rule_id,severity,user,source,reason,evidence"
    assert "# schema_version: 2" in comments
    assert f"# tool_version: {__version__}" in comments
    assert "# incomplete: yes" in comments
    assert "# missing_sources: entra\\u002c crowd\\u002c bitbucket" in comments
    assert any(
        ln.startswith("# source: okta okta.json sha256=")
        and ln.endswith(sha256_of(tmp_path / "okta.json"))
        for ln in comments
    )
    rows = list(csv.reader(io.StringIO("\n".join(rest))))
    assert rows[0][0] == "rule_id"


# ---- markdown -------------------------------------------------------------------------


def test_markdown_has_run_details_section(tmp_path, capsys):
    write_exports(tmp_path, providers=("entra", "crowd", "bitbucket"))
    _, out, _ = run(capsys, "identity", "--data", str(tmp_path), "--format", "markdown")
    assert out.startswith("# linchpin report\n")
    assert out.index("## Run details") < out.index("## Summary")
    assert "| schema_version | 2 |" in out
    assert f"| tool_version | {__version__.replace('.', '&#46;&#8288;')} |" in out
    assert "| incomplete | yes |" in out
    assert "| missing_sources | okta |" in out
    assert "| Provider | File | SHA-256 |" in out
    assert f"| entra | entra&#46;&#8288;json | {sha256_of(tmp_path / 'entra.json')} |" in out


def test_markdown_empty_incomplete_run(tmp_path, capsys):
    _, out, _ = run(capsys, "identity", "--data", str(tmp_path), "--format", "markdown")
    assert "## Run details" in out and "No findings." in out
    assert "| incomplete | yes |" in out
    assert "| missing_sources | entra, okta, crowd, bitbucket |" in out


def test_demo_now_constant_unchanged():
    assert datetime(2026, 10, 1, 15, 0, tzinfo=timezone.utc) == DEMO_NOW


@pytest.mark.parametrize("fmt", ["table", "json", "csv", "markdown"])
def test_every_format_reports_schema_version(capsys, fmt):
    _, out, _ = run(capsys, "identity", "--demo", "--format", fmt)
    assert "schema_version" in out and "tool_version" in out and "run_time" in out
