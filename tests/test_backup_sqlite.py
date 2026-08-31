from __future__ import annotations

import gzip
import sqlite3
import sys

import pytest

from scripts import backup_sqlite
from scripts.verify_backup import VerificationReport


# Every webhook env var this module's code path can read, cleared for every
# test in the file.
#
# This is not belt-and-braces, it is load-bearing: the pre-deploy gate runs
# pytest ON THE VPS, `defensestack/app.py` calls load_dotenv() at import time,
# and other tests in the suite import app.py — so the production
# DISCORD_WEBHOOK_URL really is in os.environ during a gate run. Without this,
# any test here that exercises a failure path would POST a real alert to the
# production Discord channel on every single deploy.
_WEBHOOK_ENV_VARS = (
    "DISCORD_WEBHOOK_URL",
    "DISCORD_WEBHOOK_URL_CRITICAL",
    "DISCORD_WEBHOOK_URL_WARNING",
    "DISCORD_WEBHOOK_URL_INFO",
    "SLACK_WEBHOOK_URL",
    "SLACK_WEBHOOK_URL_CRITICAL",
    "SLACK_WEBHOOK_URL_WARNING",
    "SLACK_WEBHOOK_URL_INFO",
)


@pytest.fixture(autouse=True)
def _no_real_webhooks(monkeypatch):
    for name in _WEBHOOK_ENV_VARS:
        monkeypatch.delenv(name, raising=False)


def _make_db(path, rows=1):
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE items(id INTEGER PRIMARY KEY, value TEXT)")
    if rows == 1:
        # Preserves the exact value the original single-row tests assert on.
        conn.execute("INSERT INTO items(value) VALUES ('ok')")
    else:
        for i in range(rows):
            conn.execute("INSERT INTO items(value) VALUES (?)", (f"row{i}",))
    conn.commit()
    conn.close()


def test_create_backup_uses_consistent_sqlite_snapshot(tmp_path):
    db_path = tmp_path / "defensestack.db"
    backup_dir = tmp_path / "backups"
    _make_db(db_path)

    result = backup_sqlite.create_backup(db_path=db_path, backup_dir=backup_dir)

    assert result.archive.exists()
    assert result.archive.suffix == ".gz"
    restored = tmp_path / "restored.db"
    with gzip.open(result.archive, "rb") as src:
        restored.write_bytes(src.read())
    conn = sqlite3.connect(restored)
    try:
        assert conn.execute("SELECT value FROM items").fetchone()[0] == "ok"
    finally:
        conn.close()


def test_prune_backups_keeps_newest_archives(tmp_path):
    backup_dir = tmp_path / "backups"
    backup_dir.mkdir()
    paths = []
    for idx in range(4):
        p = backup_dir / f"defensestack-2026010{idx}T000000Z.db.gz"
        p.write_text(str(idx), encoding="utf-8")
        paths.append(p)

    removed = backup_sqlite.prune_backups(backup_dir, keep=2)

    assert len(removed) == 2
    assert len(list(backup_dir.glob("defensestack-*"))) == 2


def test_main_writes_a_verified_local_backup(tmp_path):
    db_path = tmp_path / "defensestack.db"
    backup_dir = tmp_path / "backups"
    _make_db(db_path)

    exit_code = backup_sqlite.main(
        ["--db", str(db_path), "--backup-dir", str(backup_dir), "--prune", "14"]
    )

    assert exit_code == 0
    archives = list(backup_dir.glob("defensestack-*.db.gz"))
    assert archives, "the local backup archive was not written"


def test_the_database_is_never_uploaded_off_host():
    """The whole database-upload-to-Discord path was removed on governance
    grounds: a chunked copy of a database of real attack traffic left the host
    to a third party with no retention or erasure control. This keeps it gone.

    The module must expose no upload entry point, and the CLI must not accept an
    upload flag. Text alerts (a sha256 and row counts, no data) are a separate
    surface and are allowed to stay.
    """
    for name in (
        "upload_backup_to_discord",
        "reassemble_chunks",
        "_post_discord_file",
        "_write_chunk",
    ):
        assert not hasattr(backup_sqlite, name), (
            f"{name} reintroduces the off-host database upload"
        )
    with pytest.raises(SystemExit):
        backup_sqlite.parse_args(["--upload-discord"])


class TestVerificationGate:
    """create_backup() must never gzip or prune a snapshot that failed its own
    integrity check."""

    def test_create_backup_raises_on_failed_verification(self, tmp_path, monkeypatch):
        db_path = tmp_path / "defensestack.db"
        backup_dir = tmp_path / "backups"
        _make_db(db_path)

        bad_report = VerificationReport(
            ok=False, integrity_check="corruption detected", quick_check="corruption detected",
            foreign_key_violations=-1, checked_at="2026-08-08T00:00:00+00:00",
        )
        monkeypatch.setattr(backup_sqlite, "verify_sqlite_file", lambda path: bad_report)

        with pytest.raises(backup_sqlite.BackupVerificationError) as excinfo:
            backup_sqlite.create_backup(db_path=db_path, backup_dir=backup_dir)

        assert excinfo.value.report is bad_report
        # The raw uncompressed snapshot must survive for forensics, and no
        # .gz was ever produced from data nobody vouched for.
        assert excinfo.value.db_backup.exists()
        assert not list(backup_dir.glob("*.db.gz"))

    def test_create_backup_verification_is_real_not_a_rubber_stamp(self, tmp_path):
        # No monkeypatching here: verify a genuinely corrupted source is
        # actually caught end to end, not just when the check is mocked out.
        # Truncating mid-copy can be rejected either by sqlite3's own
        # .backup() API (a malformed source is often unreadable before a
        # snapshot even completes) or by our verify_sqlite_file step on the
        # snapshot it does produce — both are "correctly refused", and main()
        # alerts and exits 1 either way (see TestFailureAlerting). This test
        # asserts the outcome that actually matters: never silently succeed.
        db_path = tmp_path / "defensestack.db"
        backup_dir = tmp_path / "backups"
        _make_db(db_path, rows=200)
        original = db_path.read_bytes()
        db_path.write_bytes(original[: len(original) // 2])

        with pytest.raises((backup_sqlite.BackupVerificationError, sqlite3.Error)):
            backup_sqlite.create_backup(db_path=db_path, backup_dir=backup_dir)


class TestFailureAlerting:
    """Every failure path must call the alert helper before returning
    non-zero — before this, a broken backup pipeline failed silently."""

    def test_verification_failure_alerts_critical(self, tmp_path, monkeypatch):
        db_path = tmp_path / "defensestack.db"
        backup_dir = tmp_path / "backups"
        _make_db(db_path)
        bad_report = VerificationReport(
            ok=False, integrity_check="malformed", quick_check="malformed",
            foreign_key_violations=-1, checked_at="2026-08-08T00:00:00+00:00",
        )
        monkeypatch.setattr(backup_sqlite, "verify_sqlite_file", lambda path: bad_report)
        calls = []
        monkeypatch.setattr(backup_sqlite, "_send_backup_alert", lambda msg, sev: calls.append((msg, sev)))

        exit_code = backup_sqlite.main(["--db", str(db_path), "--backup-dir", str(backup_dir)])

        assert exit_code == 1
        assert len(calls) == 1
        message, severity = calls[0]
        assert severity == "critical"
        assert "verify" in message
        assert "malformed" in message

    def test_snapshot_failure_alerts_critical(self, tmp_path, monkeypatch):
        # db does not exist -> create_sqlite_snapshot raises FileNotFoundError
        # before verification is ever reached.
        calls = []
        monkeypatch.setattr(backup_sqlite, "_send_backup_alert", lambda msg, sev: calls.append((msg, sev)))

        exit_code = backup_sqlite.main(
            ["--db", str(tmp_path / "nope.db"), "--backup-dir", str(tmp_path / "backups")]
        )

        assert exit_code == 1
        assert len(calls) == 1
        message, severity = calls[0]
        assert severity == "critical"
        assert "snapshot" in message

    def test_success_path_sends_no_alert(self, tmp_path, monkeypatch):
        db_path = tmp_path / "defensestack.db"
        backup_dir = tmp_path / "backups"
        _make_db(db_path)
        calls = []
        monkeypatch.setattr(backup_sqlite, "_send_backup_alert", lambda msg, sev: calls.append((msg, sev)))

        exit_code = backup_sqlite.main(["--db", str(db_path), "--backup-dir", str(backup_dir)])

        assert exit_code == 0
        assert calls == []


class TestArgvEmptyListTrap:
    def test_main_empty_list_never_reads_real_sys_argv(self, monkeypatch, tmp_path):
        # The exact trap this project has hit before: `argv or sys.argv[1:]`
        # silently substitutes sys.argv on an explicit empty list because []
        # is falsy. Point sys.argv at something backup_sqlite's parser would
        # choke on (no positionals of its own, but an unrecognized flag would
        # raise SystemExit) and confirm main([]) ignores it entirely.
        monkeypatch.setattr(sys, "argv", ["pytest", "-q", "--not-a-real-backup-flag"])
        monkeypatch.chdir(tmp_path)  # DEFAULT_DB_PATH won't exist here -> clean FileNotFoundError, not a crash

        exit_code = backup_sqlite.main([])

        assert exit_code == 1  # missing DB, not a SystemExit from misparsed argv
