from __future__ import annotations

import gzip
import sqlite3

import pytest

from scripts import verify_backup


def _make_db(path, rows=1):
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE items(id INTEGER PRIMARY KEY, value TEXT)")
    for i in range(rows):
        conn.execute("INSERT INTO items(value) VALUES (?)", (f"row{i}",))
    conn.commit()
    conn.close()


class TestVerifySqliteFile:
    def test_valid_db_passes(self, tmp_path):
        db_path = tmp_path / "good.db"
        _make_db(db_path, rows=3)

        report = verify_backup.verify_sqlite_file(db_path)

        assert report.ok is True
        assert report.integrity_check == "ok"
        assert report.quick_check == "ok"
        assert report.table_counts == {"items": 3}
        assert report.foreign_key_violations == 0
        assert report.error is None

    def test_truncated_file_fails(self, tmp_path):
        # A truncated SQLite file is the realistic corruption shape (an
        # interrupted write, a disk-full mid-copy): the header may still parse
        # but the b-tree pages past the cut are gone.
        db_path = tmp_path / "good.db"
        _make_db(db_path, rows=50)
        truncated = tmp_path / "truncated.db"
        original = db_path.read_bytes()
        truncated.write_bytes(original[: len(original) // 2])

        report = verify_backup.verify_sqlite_file(truncated)

        assert report.ok is False

    def test_not_a_sqlite_file_fails(self, tmp_path):
        bogus = tmp_path / "bogus.db"
        bogus.write_bytes(b"this is not a sqlite database at all, just text")

        report = verify_backup.verify_sqlite_file(bogus)

        assert report.ok is False

    def test_foreign_key_violations_are_reported_but_do_not_gate_ok(self, tmp_path):
        # Mirrors the real production finding (2026-08-08): 150 pre-existing
        # orphaned experiment_metrics rows are a data-lineage question, not
        # corruption, and must not fail every future verification.
        db_path = tmp_path / "fk.db"
        conn = sqlite3.connect(db_path)
        conn.execute("CREATE TABLE parent(id INTEGER PRIMARY KEY)")
        conn.execute(
            "CREATE TABLE child(id INTEGER PRIMARY KEY, parent_id INTEGER REFERENCES parent(id))"
        )
        conn.execute("INSERT INTO child(parent_id) VALUES (999)")  # orphan, no parent 999
        conn.commit()
        conn.close()

        report = verify_backup.verify_sqlite_file(db_path)

        assert report.ok is True
        assert report.foreign_key_violations == 1

    def test_unreadable_table_fails_ok(self, tmp_path, monkeypatch):
        # A table that raises on SELECT COUNT(*) is recorded as -1, not
        # silently dropped, and that -1 must fail the overall ok verdict.
        # Patches the module's own connection seam (_open_readonly) rather
        # than sqlite3.connect globally, so nothing else in the process is
        # affected.
        db_path = tmp_path / "good.db"
        _make_db(db_path, rows=1)
        real_conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=30)

        class FlakyCursorConn:
            def __init__(self, wrapped):
                self._wrapped = wrapped

            def execute(self, sql, *args):
                if "COUNT(*)" in sql and "items" in sql:
                    raise sqlite3.OperationalError("simulated corruption")
                return self._wrapped.execute(sql, *args)

            def close(self):
                self._wrapped.close()

        monkeypatch.setattr(
            verify_backup, "_open_readonly", lambda _path: FlakyCursorConn(real_conn)
        )

        report = verify_backup.verify_sqlite_file(db_path)

        assert report.table_counts["items"] == -1
        assert report.ok is False


class TestVerifyBackupArchive:
    def test_gzipped_archive_is_decompressed_and_verified(self, tmp_path):
        db_path = tmp_path / "good.db"
        _make_db(db_path, rows=2)
        archive = tmp_path / "good.db.gz"
        with db_path.open("rb") as src, gzip.open(archive, "wb") as dst:
            dst.write(src.read())

        report = verify_backup.verify_backup_archive(archive)

        assert report.ok is True
        assert report.table_counts == {"items": 2}

    def test_raw_db_file_is_verified_directly(self, tmp_path):
        db_path = tmp_path / "good.db"
        _make_db(db_path, rows=1)

        report = verify_backup.verify_backup_archive(db_path)

        assert report.ok is True

    def test_missing_file_fails_without_raising(self, tmp_path):
        report = verify_backup.verify_backup_archive(tmp_path / "nope.db.gz")

        assert report.ok is False
        assert report.integrity_check == "missing"

    def test_corrupt_gzip_stream_fails_without_raising(self, tmp_path):
        archive = tmp_path / "bad.db.gz"
        archive.write_bytes(b"not actually gzip data")

        report = verify_backup.verify_backup_archive(archive)

        assert report.ok is False

    def test_temp_extraction_dir_is_cleaned_up(self, tmp_path, monkeypatch):
        db_path = tmp_path / "good.db"
        _make_db(db_path, rows=1)
        archive = tmp_path / "good.db.gz"
        with db_path.open("rb") as src, gzip.open(archive, "wb") as dst:
            dst.write(src.read())

        captured_dirs = []
        real_tmp_dir_cls = verify_backup.tempfile.TemporaryDirectory

        class TrackedTemporaryDirectory(real_tmp_dir_cls):
            def __enter__(self):
                path = super().__enter__()
                captured_dirs.append(path)
                return path

        monkeypatch.setattr(verify_backup.tempfile, "TemporaryDirectory", TrackedTemporaryDirectory)

        verify_backup.verify_backup_archive(archive)

        assert captured_dirs, "expected a temp dir to have been used"
        assert not verify_backup.Path(captured_dirs[0]).exists(), "temp extraction dir must not survive"


class TestMainCli:
    def test_main_exits_zero_on_a_good_archive(self, tmp_path, capsys):
        db_path = tmp_path / "good.db"
        _make_db(db_path, rows=1)

        exit_code = verify_backup.main([str(db_path)])

        assert exit_code == 0
        out = capsys.readouterr().out
        assert '"ok": true' in out

    def test_main_exits_one_on_a_bad_archive(self, tmp_path, capsys):
        bogus = tmp_path / "bogus.db"
        bogus.write_bytes(b"not sqlite")

        exit_code = verify_backup.main([str(bogus)])

        assert exit_code == 1
        out = capsys.readouterr().out
        assert '"ok": false' in out

    def test_main_with_explicit_empty_argv_does_not_fall_back_to_sys_argv(self):
        # main([]) must be treated as "no positional archive given" (argparse
        # error / SystemExit), never silently substitute sys.argv — the exact
        # `argv or sys.argv[1:]` trap this project has hit before.
        with pytest.raises(SystemExit):
            verify_backup.main([])
