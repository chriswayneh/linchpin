"""The README samples must match real demo output (no drift, no invented rows).

Two samples: the v0.2.1 release sample under the ``@v0.2.1`` install pin (findings table only)
and the unreleased v0.3.0 (main) sample, which also shows the v0.3 Run details block.
"""

import re
from pathlib import Path

import pytest

from linchpin import cli

ROOT = Path(__file__).resolve().parents[1]
COMMANDS = ["linchpin identity --demo", "linchpin signals --demo"]


def trimmed(output: str) -> list[str]:
    """Real table output without evidence lines, cut before the REASON column.

    Includes the run-details block that precedes the findings table (v0.3).
    """
    lines = output.splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith("RULE_ID"))
    run_block = lines[:start]
    table = findings_only(lines[start:])
    return run_block + table


def findings_only(lines: list[str]) -> list[str]:
    cut = lines[0].index("REASON")
    keep = [
        line[:cut].rstrip()
        for line in lines
        if line.strip() and not line.startswith("    evidence:")
    ]
    return keep[:-1] + [lines[-1]]  # total line is short; keep it whole


def section(heading: str) -> str:
    text = (ROOT / "README.md").read_text()
    start = text.index(heading + "\n")
    m = re.search(r"^#{2,3} ", text[start + len(heading) :], re.M)
    end = start + len(heading) + m.start() if m else len(text)
    return text[start:end]


def sample_block(text: str, command: str) -> list[str]:
    # The sample ends at the next command line or the closing fence (run details are
    # separated from the findings table by a blank line).
    m = re.search(rf"^\$ {re.escape(command)}\n(.*?)(?:\n\$ |\n```)", text, re.M | re.S)
    assert m, f"README has no sample for {command!r}"
    return m.group(1).splitlines()


def real_output(command: str, capsys) -> str:
    assert cli.main(command.split()[1:]) == 0
    return capsys.readouterr().out


@pytest.mark.parametrize("command", COMMANDS)
def test_v030_readme_sample_matches_real_output(command, capsys):
    block = sample_block(section("### Unreleased v0.3.0 (main)"), command)
    assert block[0] == "Run details"
    assert block == trimmed(real_output(command, capsys))


V021_SAMPLES = {
    "linchpin identity --demo": [
        "RULE_ID  SEVERITY  USER                          SOURCE",
        "-------  --------  ----------------------------  ---------",
        "ID004    critical  hugo.evans@example.com        okta",
        "ID004    critical  isla.hughes@example.com       entra",
        "ID001    high      contractor.old@example.com    bitbucket",
        "ID001    high      svc.legacy-build@example.com  crowd",
        "ID002    high      ben.adams@example.com         bitbucket",
        "ID002    high      ben.adams@example.com         crowd",
        "ID002    high      dev.adams@example.com         bitbucket",
        "ID002    high      dev.adams@example.com         crowd",
        "ID002    high      hugo.adams@example.com        bitbucket",
        "ID002    high      hugo.adams@example.com        crowd",
        "ID003    medium    dev.chen@example.com          crowd",
        "ID003    medium    sam.nguyen@example.com        okta",
        "ID005    medium    hugo.adams@example.com        okta",
        "13 finding(s).",
    ],
    "linchpin signals --demo": [
        "RULE_ID  SEVERITY  USER                      SOURCE",
        "-------  --------  ------------------------  ---------",
        "SIG002   critical  ben.adams@example.com     bitbucket",
        "SIG001   high      chloe.garcia@example.com  bitbucket",
        "2 finding(s).",
    ],
}


@pytest.mark.parametrize("command", COMMANDS)
def test_v021_readme_sample_is_the_released_v021_output(command):
    # The v0.2.1 sample under the @v0.2.1 install pin is a historical record of the released
    # v0.2.1 output (copied from the v0.2.1 tag). Later v0.3 rule changes alter the current
    # demo output, so it is pinned here rather than compared with the current CLI.
    block = sample_block(section("### Try it"), command)
    assert "Run details" not in block
    assert block == V021_SAMPLES[command]
