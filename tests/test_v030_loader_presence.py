"""v0.3 PR 1 review (Red Team info 2): only a truly absent export counts as missing.

An export that is present but cannot be reached (permission denied, dangling symlink, symlink
loop) is a load error (exit 2), not a silent "missing" with exit 0.
"""

import errno
import json
import os

import pytest

from linchpin import cli
from linchpin.loader import LoadError, load_dir_with_sources

not_root = pytest.mark.skipif(
    hasattr(os, "geteuid") and os.geteuid() == 0, reason="root ignores file permission bits"
)


def write(directory, name, content="[]"):
    (directory / name).write_text(content)


def run_cli(capsys, directory):
    code = cli.main(["identity", "--data", str(directory), "--format", "json"])
    cap = capsys.readouterr()
    return code, cap.out, cap.err


def test_absent_export_is_missing(tmp_path, capsys):
    write(tmp_path, "entra.json")
    code, out, err = run_cli(capsys, tmp_path)
    assert code == 0
    assert json.loads(out)["missing_sources"] == ["okta", "crowd", "bitbucket"]
    assert "incomplete run" in err


def test_dangling_symlink_export_is_load_error(tmp_path, capsys):
    write(tmp_path, "entra.json")
    (tmp_path / "okta.json").symlink_to(tmp_path / "nowhere.json")
    with pytest.raises(LoadError, match=r"okta\.json: broken symlink"):
        load_dir_with_sources(tmp_path)
    code, out, err = run_cli(capsys, tmp_path)
    assert code == 2
    assert out == ""
    assert "linchpin: error:" in err and "broken symlink" in err
    assert "incomplete run" not in err


def test_symlink_loop_export_is_load_error(tmp_path, capsys):
    (tmp_path / "crowd.json").symlink_to("crowd.json")
    with pytest.raises(LoadError, match=r"crowd\.json: cannot access"):
        load_dir_with_sources(tmp_path)
    code, _, err = run_cli(capsys, tmp_path)
    assert code == 2
    assert "Too many levels of symbolic links" in err


def test_two_symlink_loop_export_is_load_error(tmp_path):
    (tmp_path / "okta.json").symlink_to(tmp_path / "other.json")
    (tmp_path / "other.json").symlink_to(tmp_path / "okta.json")
    with pytest.raises(LoadError, match=r"okta\.json: cannot access"):
        load_dir_with_sources(tmp_path)


@not_root
def test_unsearchable_directory_makes_symlink_target_unreachable(tmp_path, capsys):
    sub = tmp_path / "sub"
    sub.mkdir()
    write(sub, "okta.json")
    (tmp_path / "okta.json").symlink_to(sub / "okta.json")
    sub.chmod(0)
    try:
        with pytest.raises(LoadError, match=r"okta\.json: cannot access \(Permission denied\)"):
            load_dir_with_sources(tmp_path)
        code, out, err = run_cli(capsys, tmp_path)
    finally:
        sub.chmod(0o755)
    assert code == 2
    assert out == ""
    assert "Permission denied" in err and "Traceback" not in err


@not_root
def test_unsearchable_data_directory_is_load_error(tmp_path, capsys):
    write(tmp_path, "entra.json")
    tmp_path.chmod(0o600)  # readable and writable, but not searchable: children can't be stat'ed
    try:
        with pytest.raises(LoadError, match=r"entra\.json: cannot access \(Permission denied\)"):
            load_dir_with_sources(tmp_path)
        code, _, err = run_cli(capsys, tmp_path)
    finally:
        tmp_path.chmod(0o755)
    assert code == 2
    assert "Permission denied" in err


def test_symlink_to_regular_file_is_read(tmp_path):
    write(tmp_path, "real.json", '[{"email": "a@x.com"}]')
    (tmp_path / "okta.json").symlink_to(tmp_path / "real.json")
    data, sources = load_dir_with_sources(tmp_path)
    assert data["okta"] == [{"email": "a@x.com"}]
    assert [s[0] for s in sources.read] == ["okta"]
    assert sources.missing == ("entra", "crowd", "bitbucket")


def test_other_lstat_errors_are_load_errors(tmp_path, monkeypatch):
    def fail(path):
        raise OSError(errno.EIO, "Input/output error")

    monkeypatch.setattr(os, "lstat", fail)
    with pytest.raises(LoadError, match=r"entra\.json: cannot access \(Input/output error\)"):
        load_dir_with_sources(tmp_path)
