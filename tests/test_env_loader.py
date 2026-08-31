"""The .env loader, and the byte-order mark that silently ate a secret.

`python-dotenv` reads with plain UTF-8. A `.env` written by a Windows editor
carries a BOM, and the first key then arrives as `\\ufeffNAME`: the variable the
first line meant to set is absent, no error is raised anywhere, and the process
quietly falls back to that setting's default. This repository's own `.env` had
it, and the first line was `DS_SECRET_KEY`.

`project_paths.load_env` exists to make that impossible, and these tests exist so
it stays that way.
"""
from __future__ import annotations

import os
import re
from pathlib import Path

import pytest

from project_paths import PROJECT_ROOT, load_env

PROBE = "AISEC_BOM_PROBE"


def test_a_bom_prefixed_env_file_still_sets_its_first_variable(tmp_path):
    path = tmp_path / "bom.env"
    path.write_bytes(b"\xef\xbb\xbf" + f"{PROBE}=ok\nAISEC_BOM_SECOND=2\n".encode())
    try:
        load_env(dotenv_path=path, override=True)
        assert os.environ.get(PROBE) == "ok", (
            "the first variable of a BOM-prefixed .env was lost, which is the "
            "defect this loader exists to prevent"
        )
        assert os.environ.get("AISEC_BOM_SECOND") == "2"
    finally:
        for key in list(os.environ):
            if key.lstrip("﻿").startswith("AISEC_BOM_"):
                os.environ.pop(key, None)


def test_no_environment_key_carries_a_byte_order_mark(tmp_path):
    path = tmp_path / "bom.env"
    path.write_bytes(b"\xef\xbb\xbf" + f"{PROBE}=ok\n".encode())
    try:
        load_env(dotenv_path=path, override=True)
        marked = [key for key in os.environ if "﻿" in key]
        assert not marked, (
            f"a malformed environment name reached os.environ: {marked}. It "
            "travels into every child process, and a shell that cannot name it "
            "fails to parse its own environment."
        )
    finally:
        for key in list(os.environ):
            if key.lstrip("﻿").startswith("AISEC_BOM_"):
                os.environ.pop(key, None)


def test_a_plain_utf8_env_file_is_unaffected(tmp_path):
    """utf-8-sig is identical to utf-8 when no mark is present, and this asserts
    the loader did not trade one platform for another."""
    path = tmp_path / "plain.env"
    path.write_text(f"{PROBE}=plain\n", encoding="utf-8")
    try:
        load_env(dotenv_path=path, override=True)
        assert os.environ.get(PROBE) == "plain"
    finally:
        os.environ.pop(PROBE, None)


def test_nothing_calls_load_dotenv_directly():
    """The pin. One loader, or the defect returns in the next module that needs
    the environment. Comments may name the rejected call to explain the rule.
    """
    call = re.compile(r"^[^#]*\bload_dotenv\s*\(")
    offenders = []
    skip_dirs = {".git", "__pycache__", ".venv", "venv", "node_modules", "build"}
    for path in PROJECT_ROOT.rglob("*.py"):
        if set(path.parts) & skip_dirs:
            continue
        if path.name == "project_paths.py":
            continue  # the one legitimate call, inside load_env itself
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if call.match(line):
                offenders.append(f"{path.relative_to(PROJECT_ROOT)}:{number}")
    assert not offenders, (
        "call project_paths.load_env instead of load_dotenv: " + ", ".join(offenders)
    )


def test_the_loader_defaults_to_the_bom_tolerant_encoding():
    source = (PROJECT_ROOT / "project_paths.py").read_text(encoding="utf-8")
    assert 'setdefault("encoding", "utf-8-sig")' in source, (
        "load_env no longer defaults to utf-8-sig, so a BOM would come back"
    )
