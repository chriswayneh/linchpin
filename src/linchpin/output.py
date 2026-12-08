"""Render findings as table, JSON, or CSV."""

from __future__ import annotations

import csv
import io
import json

from .models import Finding, strip_control
from .runinfo import RunInfo, capped_unknown_okta_displays

# Table columns pad to at most this many characters; longer values overflow (never truncated).
TABLE_MAX_WIDTH = 60

COLUMNS = ["rule_id", "severity", "user", "source", "reason", "evidence"]


def _evidence_str(f: Finding) -> str:
    return json.dumps(f.evidence, sort_keys=True, separators=(",", ":"))


def _incomplete_text(run: RunInfo) -> str:
    if not run.incomplete:
        return "no"
    parts = []
    if run.missing_sources:
        parts.append("missing sources: " + ", ".join(run.missing_sources))
    parts.extend(run.incomplete_reasons)
    return "yes (" + "; ".join(parts) + ")"


def _run_fields(run: RunInfo) -> list[tuple[str, str]]:
    return [
        ("schema_version", str(run.schema_version)),
        ("tool_version", run.tool_version),
        ("run_time", run.run_time_iso()),
        ("incomplete", "yes" if run.incomplete else "no"),
        ("missing_sources", ", ".join(run.missing_sources) or "(none)"),
        ("incomplete_reasons", run.incomplete_reasons_text()),
        ("unknown_okta_statuses", run.unknown_okta_statuses_text()),
        ("mfa_unknown", str(run.mfa_unknown)),
        ("never_signed_in", str(run.never_signed_in)),
        ("privilege_unknown", run.privilege_unknown_text()),
        ("privilege_unknown_disabled", str(run.privilege_unknown_disabled)),
    ]


def to_json(findings: list[Finding], run: RunInfo) -> str:
    doc = {
        "schema_version": run.schema_version,
        "tool_version": run.tool_version,
        "run_time": run.run_time_iso(),
        "incomplete": run.incomplete,
        "missing_sources": list(run.missing_sources),
        "incomplete_reasons": list(run.incomplete_reasons),
        "sources": [
            {"provider": s.provider, "file": s.file, "sha256": s.sha256} for s in run.sources
        ],
        "unknown_okta_statuses": {
            "count": len(run.unknown_okta_statuses),
            "values": capped_unknown_okta_displays(run.unknown_okta_statuses),
        },
        "mfa_unknown": run.mfa_unknown,
        "never_signed_in": run.never_signed_in,
        "privilege_unknown": {
            "count": run.privilege_unknown[0],
            "values": capped_unknown_okta_displays(run.privilege_unknown[1]),
        },
        "privilege_unknown_disabled": run.privilege_unknown_disabled,
        "findings": [f.to_dict() for f in findings],
    }
    return json.dumps(doc, indent=2, sort_keys=True)


def _safe_cell(value: str) -> str:
    """Strip control characters (incl. NUL, which crashes csv on 3.10) and neutralise
    spreadsheet formula injection in CSV cells."""
    value = strip_control(value)
    # Spreadsheets ignore leading whitespace, so check the first non-space character.
    return "'" + value if value.lstrip()[:1] in ("=", "+", "-", "@") else value


# Characters that make csv.writer quote a field. A quoted comment line would start with '"'
# instead of '#', and pandas read_csv(comment='#') (C engine) would not skip it.
_CSV_SPECIAL = {",": "\\u002c", '"': "\\u0022", "\r": "\\u000d", "\n": "\\u000a"}
_FORMULA_PREFIXES = ("=", "+", "-", "@")


def _csv_comment_line(line: str) -> str:
    """Make one run-details comment line safe as a single CSV cell that starts with '#'.

    1. Formula guard: if the text after '# ' starts (ignoring whitespace) with = + - or @,
       prefix that text with an apostrophe, as for findings cells.
    2. Escape ',', '"', CR and LF as \\u002c, \\u0022, \\u000d and \\u000a, so csv.writer
       does not wrap the line in quotes and no comma splits it into more cells.
    """
    if line.startswith("# "):
        rest = line[2:]
        body = rest.lstrip()
        if body[:1] in _FORMULA_PREFIXES:
            line = "# " + rest[: len(rest) - len(body)] + "'" + body
    return "".join(_CSV_SPECIAL.get(c, c) for c in line)


def to_csv(findings: list[Finding], run: RunInfo) -> str:
    # Run details are '#' comment lines before the header. '#' cannot start a data row:
    # every finding row starts with a rule id (ID.../SIG...). Each comment line is written as
    # one CSV cell through csv.writer (see _csv_comment_line).
    lines = [f"# {k}: {v}" for k, v in _run_fields(run)]
    lines += [f"# source: {s.provider} {s.file} sha256={s.sha256}" for s in run.sources]
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    for line in lines:
        w.writerow([_csv_comment_line(line)])
    w.writerow(COLUMNS)
    for f in findings:
        w.writerow(
            [
                _safe_cell(str(x))
                for x in (f.rule_id, f.severity, f.user, f.source, f.reason, _evidence_str(f))
            ]
        )
    return buf.getvalue()


def _run_block_table(run: RunInfo) -> list[str]:
    out = ["Run details"]
    for key, value in _run_fields(run):
        if key in ("missing_sources", "incomplete_reasons"):
            continue  # shown inside the incomplete line
        if key == "incomplete":
            value = _incomplete_text(run)
        out.append(f"  {key + ':':<16} {value}")
    out.append("  sources:")
    if not run.sources:
        out.append("    (none read)")
    for s in run.sources:
        out.append(f"    {s.provider:<9}  {s.file:<14}  {s.sha256}")
    out.append("")
    return out


def to_table(findings: list[Finding], run: RunInfo) -> str:
    head_block = _run_block_table(run)
    if not findings:
        return "\n".join([*head_block, "No findings."])
    # Defense in depth: never write raw control chars (terminal escape injection).
    rows = [
        [strip_control(str(c)) for c in (f.rule_id, f.severity, f.user, f.source, f.reason)]
        for f in findings
    ]
    head = COLUMNS[:5]
    widths = [max(len(head[i]), *(min(len(r[i]), TABLE_MAX_WIDTH) for r in rows)) for i in range(5)]
    line = "  ".join(h.upper().ljust(w) for h, w in zip(head, widths, strict=True))
    out = [line, "  ".join("-" * w for w in widths)]
    for f, r in zip(findings, rows, strict=True):
        out.append("  ".join(c.ljust(w) for c, w in zip(r, widths, strict=True)).rstrip())
        out.append(f"    evidence: {strip_control(_evidence_str(f))}")
    out.append(f"\n{len(findings)} finding(s).")
    return "\n".join([*head_block, *out])


_SEVERITIES = ("critical", "high", "medium", "low")
_MD_ESCAPE = {c: "\\" + c for c in "\\`*_[]|~!()"}
# Defeat GFM / linkify autolinks (URLs, www., emails): ':', '.', '/' and '@' become numeric
# character references, and a WORD JOINER reference follows ':', '.' and '@' so renderers that
# decode references before autolinking still see a broken scheme, domain or address.
_WJ = "&#8288;"
_MD_ENTITIES = {":": "&#58;" + _WJ, ".": "&#46;" + _WJ, "/": "&#47;", "@": "&#64;" + _WJ}


def _md_cell(value: object) -> str:
    """Make text safe inside a Markdown table cell.

    Control characters and line separators are stripped, HTML is entity-escaped (no raw tags),
    Markdown syntax characters (including the ``|`` cell separator) are backslash-escaped, and
    URL/email characters are written as references so nothing is autolinked.
    """
    text = strip_control(str(value))
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return "".join(_MD_ENTITIES.get(c) or _MD_ESCAPE.get(c, c) for c in text)


def _run_block_markdown(run: RunInfo) -> list[str]:
    out = ["## Run details", "", "| Field | Value |", "|---|---|"]
    for key, value in _run_fields(run):
        out.append(f"| {key} | {_md_cell(value)} |")
    out += ["", "| Provider | File | SHA-256 |", "|---|---|---|"]
    for s in run.sources:
        out.append(f"| {_md_cell(s.provider)} | {_md_cell(s.file)} | {_md_cell(s.sha256)} |")
    if not run.sources:
        out.append("| (none read) | | |")
    return [*out, ""]


def to_markdown(findings: list[Finding], run: RunInfo) -> str:
    out = ["# linchpin report", "", *_run_block_markdown(run), "## Summary", ""]
    if not findings:
        out.append("No findings.")
        return "\n".join(out) + "\n"
    out.append(f"{len(findings)} finding(s).")
    out += ["", "| Severity | Count |", "|---|---|"]
    for sev in _SEVERITIES:
        if n := sum(1 for f in findings if f.severity == sev):
            out.append(f"| {sev} | {n} |")
    out += ["", "| Rule | Count |", "|---|---|"]
    for rule in sorted({f.rule_id for f in findings}):
        out.append(f"| {_md_cell(rule)} | {sum(1 for f in findings if f.rule_id == rule)} |")
    out += [
        "",
        "## Findings",
        "",
        "| Rule | Severity | User | Source | Reason | Evidence |",
        "|---|---|---|---|---|---|",
    ]
    for f in findings:
        cells = (f.rule_id, f.severity, f.user, f.source, f.reason, _evidence_str(f))
        out.append("| " + " | ".join(_md_cell(c) for c in cells) + " |")
    return "\n".join(out) + "\n"


RENDERERS = {"table": to_table, "json": to_json, "csv": to_csv, "markdown": to_markdown}
