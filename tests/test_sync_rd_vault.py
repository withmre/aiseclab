from __future__ import annotations

from pathlib import Path

import scripts.sync_rd_vault as sync_mod


def test_sync_vault_creates_and_updates_markdown_files(tmp_path: Path):
    source = tmp_path / "source"
    dest = tmp_path / "dest"
    (source / "08_Journal_Operations").mkdir(parents=True)
    (dest / "08_Journal_Operations").mkdir(parents=True)

    src_doc = source / "08_Journal_Operations" / "note.md"
    dst_doc = dest / "08_Journal_Operations" / "note.md"
    src_doc.write_text("# Updated\n", encoding="utf-8")
    dst_doc.write_text("# Old\n", encoding="utf-8")
    (source / "Welcome.md").write_text("# Welcome\n", encoding="utf-8")

    stats = sync_mod.sync_vault(source, dest)

    assert stats == {"scanned": 2, "created": 1, "updated": 1, "unchanged": 0}
    assert dst_doc.read_text(encoding="utf-8") == "# Updated\n"
    assert (dest / "Welcome.md").read_text(encoding="utf-8") == "# Welcome\n"


def test_sync_vault_leaves_identical_files_unchanged(tmp_path: Path):
    source = tmp_path / "source"
    dest = tmp_path / "dest"
    source.mkdir()
    dest.mkdir()
    (source / "Welcome.md").write_text("# Same\n", encoding="utf-8")
    (dest / "Welcome.md").write_text("# Same\n", encoding="utf-8")

    stats = sync_mod.sync_vault(source, dest)

    assert stats == {"scanned": 1, "created": 0, "updated": 0, "unchanged": 1}


def test_run_rag_index_calls_root_agent(monkeypatch, tmp_path: Path):
    calls: list[tuple[list[str], str, bool]] = []

    def _fake_run(cmd, check, cwd):
        calls.append((cmd, cwd, check))
        assert check is True

    rag_agent = tmp_path / "rag_agent.py"
    rag_agent.write_text("print('ok')\n", encoding="utf-8")
    monkeypatch.setattr(sync_mod.subprocess, "run", _fake_run)

    sync_mod.run_rag_index(tmp_path / "vault", rag_agent)

    assert calls == [
        (
            [sync_mod.sys.executable, str(rag_agent), "--index", "--vault", str(tmp_path / "vault")],
            str(tmp_path),
            True,
        )
    ]
