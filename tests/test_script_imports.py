"""Cheap guards on `scripts/`, which the suite otherwise barely touches.

Most of these scripts are research runners: they are invoked by hand, months
apart, and a broken import surfaces at the worst moment. Two of them had been
unimportable since `DATA_DIR` moved out of `scripts/rd_runner_core`, and nothing
noticed because nothing imports them.

Neither check executes a script. One compiles them, which catches a syntax error
without running anything; the other pins the specific wrong import that has
already bitten more than once.
"""
from __future__ import annotations

import ast
import py_compile
from pathlib import Path

from project_paths import PROJECT_ROOT

SCRIPTS_DIR = PROJECT_ROOT / "scripts"


def _script_files() -> list[Path]:
    return sorted(p for p in SCRIPTS_DIR.glob("*.py") if p.name != "__init__.py")


def test_every_script_compiles():
    """A syntax error in a script that nobody imports is invisible until the day
    it is needed."""
    broken = []
    for path in _script_files():
        try:
            py_compile.compile(str(path), doraise=True, cfile=str(path) + "c")
        except py_compile.PyCompileError as exc:
            broken.append(f"{path.name}: {exc.msg.splitlines()[0]}")
        finally:
            Path(str(path) + "c").unlink(missing_ok=True)
    assert not broken, "scripts that do not compile: " + "; ".join(broken)


def test_nothing_imports_data_dir_from_rd_runner_core():
    """The documented trap, pinned.

    `DATA_DIR` lives in `project_paths`. `rd_runner_core` re-exports
    `SESSIONS_DIR` only as a side effect of its own imports and has never
    carried `DATA_DIR`, so asking it for one raises ImportError at import time
    and the script cannot run at all.
    """
    offenders = []
    for path in _script_files():
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except SyntaxError:
            continue  # reported by the compile check above
        for node in ast.walk(tree):
            if not isinstance(node, ast.ImportFrom) or not node.module:
                continue
            if not node.module.endswith("rd_runner_core"):
                continue
            names = {alias.name for alias in node.names}
            if "DATA_DIR" in names:
                offenders.append(f"{path.name}:{node.lineno}")
    assert not offenders, (
        "import DATA_DIR from project_paths, not from rd_runner_core, which "
        "does not define it: " + ", ".join(offenders)
    )
