from __future__ import annotations

from pathlib import Path

import scripts.check_systemd_unit_sync as sync_mod


def test_compare_unit_files_reports_match(tmp_path: Path):
    expected = tmp_path / "expected.service"
    installed = tmp_path / "installed.service"
    content = "[Unit]\nDescription=Demo\n"
    expected.write_text(content, encoding="utf-8")
    installed.write_text(content, encoding="utf-8")

    result = sync_mod.compare_unit_files(expected, installed)

    assert result["in_sync"] is True
    assert result["reason"] == "match"


def test_compare_unit_files_reports_diff(tmp_path: Path):
    expected = tmp_path / "expected.service"
    installed = tmp_path / "installed.service"
    expected.write_text("[Unit]\nDescription=New\n", encoding="utf-8")
    installed.write_text("[Unit]\nDescription=Old\n", encoding="utf-8")

    result = sync_mod.compare_unit_files(expected, installed)

    assert result["in_sync"] is False
    assert result["reason"] == "content_differs"


def test_compare_unit_files_reports_missing_installed(tmp_path: Path):
    expected = tmp_path / "expected.service"
    installed = tmp_path / "installed.service"
    expected.write_text("[Unit]\nDescription=Demo\n", encoding="utf-8")

    result = sync_mod.compare_unit_files(expected, installed)

    assert result["in_sync"] is False
    assert result["reason"] == "installed_missing"
