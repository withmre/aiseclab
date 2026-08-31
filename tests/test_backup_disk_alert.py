"""Tests for disk usage alert in backup_sqlite.py."""
from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch


from scripts.backup_sqlite import _check_log_disk_usage


class TestDiskAlert:
    def test_no_alert_below_threshold(self, tmp_path):
        # Create a small file (1 MB)
        small = tmp_path / "small.log"
        small.write_bytes(b"x" * 1024 * 1024)

        webhook_calls = []

        def fake_urlopen(req, timeout):
            webhook_calls.append(req)
            return MagicMock().__enter__.return_value

        with patch("scripts.backup_sqlite._discord_webhook_url", return_value="https://discord.test/webhook"), \
             patch("scripts.backup_sqlite.urllib_request.urlopen", side_effect=fake_urlopen), \
             patch("scripts.backup_sqlite._LOG_DISK_WARN_BYTES", 15 * 1024 ** 3):
            _check_log_disk_usage(tmp_path)

        assert len(webhook_calls) == 0

    def test_alert_above_threshold(self, tmp_path):
        # Create a real large-ish file by faking the rglob result
        large_file = tmp_path / "session_sequences.ndjson"
        large_file.write_bytes(b"x" * 100)

        webhook_calls = []

        def fake_urlopen(req, timeout):
            webhook_calls.append(req)
            cm = MagicMock()
            cm.__enter__ = MagicMock(return_value=None)
            cm.__exit__ = MagicMock(return_value=False)
            return cm

        # Patch rglob to return a fake file whose stat().st_size is 16 GB
        fake_file = MagicMock()
        fake_file.is_file.return_value = True
        fake_stat_result = MagicMock()
        fake_stat_result.st_size = 16 * 1024 ** 3
        fake_file.stat.return_value = fake_stat_result

        with patch("scripts.backup_sqlite._discord_webhook_url", return_value="https://discord.test/webhook"), \
             patch("scripts.backup_sqlite.urllib_request.urlopen", side_effect=fake_urlopen), \
             patch("scripts.backup_sqlite._LOG_DISK_WARN_BYTES", 15 * 1024 ** 3), \
             patch.object(Path, "rglob", return_value=[fake_file]):
            _check_log_disk_usage(tmp_path)

        assert len(webhook_calls) == 1
        body = webhook_calls[0].data.decode()
        assert "DISK_WARNING" in body

    def test_no_webhook_url_no_error(self, tmp_path):
        with patch("scripts.backup_sqlite._discord_webhook_url", return_value=""):
            _check_log_disk_usage(tmp_path)  # Should not raise

    def test_missing_logs_dir_no_error(self, tmp_path):
        missing = tmp_path / "nonexistent_logs"
        _check_log_disk_usage(missing)  # Should not raise
