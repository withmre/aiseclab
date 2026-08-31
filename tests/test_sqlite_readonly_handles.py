"""A read-only SQLite handle must never be asked to run a writing pragma.

On 2026-08-14 the nightly backup was found to be failing in production because
`create_sqlite_snapshot` ran `PRAGMA wal_checkpoint(FULL)` on a connection
opened with `mode=ro`. A checkpoint writes the main database file, which a
read-only handle cannot do, so SQLite raised `OperationalError("disk I/O
error")` whenever the WAL held pending frames. Confirmed against production
itself: five of five attempts that genuinely had frames to move raised.

That was fixed at the call site. This file exists so the *class* of defect
cannot come back anywhere else, which is the lesson from the firewall guard:
the durable fix is the test, not the edit.

Deliberately AST-based rather than a text search. `backup_sqlite.py` still
mentions `wal_checkpoint` in the comment explaining why it is gone, and a
grep-shaped guard would flag the very prose that documents it, which teaches
people to delete the guard.
"""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent

# Pragmas that must write the database file to do anything at all. A read-only
# handle can never satisfy them. `journal_mode` is absent on purpose: bare
# `PRAGMA journal_mode` is a read, and only the assigning form writes.
WRITING_PRAGMAS = (
    "wal_checkpoint",
    "vacuum",
    "incremental_vacuum",
    "optimize",
)

SKIPPED_DIRS = {
    ".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache",
    ".mypy_cache", ".ruff_cache", "site-packages", "vendor", ".chroma_db",
    "htmlcov", "logs", "data", "backups",
}


def _python_files():
    for path in PROJECT_ROOT.rglob("*.py"):
        if SKIPPED_DIRS.intersection(path.relative_to(PROJECT_ROOT).parts):
            continue
        yield path


def _literal_of(node: ast.AST) -> str:
    """Best-effort source text of a string, f-string included.

    An f-string is an ast.JoinedStr whose constant parts carry the fixed text.
    `mode=ro` and `PRAGMA ...` are always in the fixed part, never in the
    interpolation, so joining the constants is enough and avoids evaluating
    anything.
    """
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(
            v.value for v in node.values
            if isinstance(v, ast.Constant) and isinstance(v.value, str)
        )
    return ""


def _is_readonly_connect(node: ast.AST) -> bool:
    """True for `sqlite3.connect(f"file:{x}?mode=ro", uri=True, ...)`."""
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
    if name != "connect":
        return False
    return any("mode=ro" in _literal_of(arg) for arg in node.args)


def _readonly_names(tree: ast.AST) -> set[str]:
    """Names bound to a read-only connection anywhere in this module.

    Module-wide rather than per-scope on purpose. Scope tracking would be more
    precise and much easier to get subtly wrong, and the cost of the coarse
    version is a false positive on a file that reuses one identifier for both a
    read-only and a read-write handle. No file in this repo does, and if one
    ever does, that is worth a look of its own.
    """
    names: set[str] = set()
    for node in ast.walk(tree):
        targets = []
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets, value = [node.target], node.value
        else:
            continue
        if not _is_readonly_connect(value):
            continue
        for target in targets:
            if isinstance(target, ast.Name):
                names.add(target.id)
    return names


def _writing_pragma_calls(tree: ast.AST, names: set[str]):
    """Yield (name, pragma_text) for `<ro handle>.execute("PRAGMA <write>")`."""
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
            continue
        if node.func.attr not in ("execute", "executescript"):
            continue
        receiver = node.func.value
        if not isinstance(receiver, ast.Name) or receiver.id not in names:
            continue
        for arg in node.args:
            text = _literal_of(arg).lower()
            if "pragma" not in text:
                continue
            for pragma in WRITING_PRAGMAS:
                if pragma in text:
                    yield receiver.id, text.strip()


def test_no_writing_pragma_on_a_readonly_connection():
    offenders = []
    for path in _python_files():
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (SyntaxError, UnicodeDecodeError):
            continue
        names = _readonly_names(tree)
        if not names:
            continue
        for name, pragma in _writing_pragma_calls(tree, names):
            rel = path.relative_to(PROJECT_ROOT).as_posix()
            offenders.append(f"{rel}: {name} is a mode=ro handle but runs {pragma!r}")

    assert not offenders, (
        "A writing pragma on a read-only SQLite handle raises "
        "OperationalError('disk I/O error') as soon as there is real work to "
        "do, and succeeds silently when there is none, so it fails as a race "
        "rather than consistently:\n  " + "\n  ".join(offenders)
    )


class TestTheGuardActuallyDetects:
    """The guard is worthless if it cannot see the defect it was written for.

    Both directions are checked here so a future refactor of the AST walk
    cannot quietly turn it into a function that always passes.
    """

    def _offenders(self, source: str):
        tree = ast.parse(source)
        return list(_writing_pragma_calls(tree, _readonly_names(tree)))

    def test_it_flags_the_original_defect(self):
        source = (
            'import sqlite3\n'
            'def snap(db_path):\n'
            '    src = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)\n'
            '    src.execute("PRAGMA wal_checkpoint(FULL)")\n'
        )
        assert self._offenders(source), "the guard missed the exact shipped defect"

    def test_it_allows_a_read_pragma_on_the_same_handle(self):
        source = (
            'import sqlite3\n'
            'def check(db_path):\n'
            '    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)\n'
            '    con.execute("PRAGMA query_only=ON")\n'
            '    con.execute("PRAGMA integrity_check")\n'
        )
        assert not self._offenders(source)

    def test_it_allows_a_checkpoint_on_a_read_write_handle(self):
        source = (
            'import sqlite3\n'
            'def prune(db_path):\n'
            '    conn = sqlite3.connect(str(db_path))\n'
            '    conn.execute("PRAGMA wal_checkpoint(PASSIVE)")\n'
        )
        assert not self._offenders(source), (
            "prune_response_decisions.py and vacuum_sqlite.py legitimately "
            "checkpoint from a writable handle"
        )


@pytest.mark.parametrize(
    "script", ["scripts/prune_response_decisions.py", "scripts/vacuum_sqlite.py"]
)
def test_the_legitimate_checkpoints_are_still_there(script):
    """Guard against over-correcting.

    Both of these check-point on purpose, from writable handles. Someone
    reading only the incident could delete them too.
    """
    text = (PROJECT_ROOT / script).read_text(encoding="utf-8")
    assert "wal_checkpoint" in text, f"{script} lost its legitimate checkpoint"
