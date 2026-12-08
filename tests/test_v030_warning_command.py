"""v0.3 PR 2, QE Low (1b03e8d): the unrecognized-Okta-status stderr warning must be accurate
for each command. `signals` never runs ID002, so only `identity` names ID002."""

import json

import pytest

from linchpin import cli

PREFIX = (
    "linchpin: warning: unrecognized Okta status value(s): 'bogus'; not one of Okta's 8 "
    "documented statuses after normalizing (NFKC, strip, uppercase)"
)
IDENTITY_WARNING = PREFIX + "; ID002 treats them as possibly disabled\n"
SIGNALS_WARNING = PREFIX + "\n"


def write(directory):
    (directory / "okta.json").write_text(
        json.dumps([{"email": "a@x.com", "status": "bogus"}]), encoding="utf-8"
    )
    for name in ("entra", "crowd"):
        (directory / f"{name}.json").write_text("[]", encoding="utf-8")
    (directory / "bitbucket.json").write_text('{"users": [], "events": []}', encoding="utf-8")


@pytest.mark.parametrize(
    ("command", "expected"),
    [("identity", IDENTITY_WARNING), ("signals", SIGNALS_WARNING)],
)
def test_unknown_okta_status_warning_exact_text_per_command(command, expected, tmp_path, capsys):
    write(tmp_path)
    code = cli.main([command, "--data", str(tmp_path)])
    err = capsys.readouterr().err
    assert code == 0
    assert err == expected
