"""The bash resolver the shell tests depend on.

An invariant with no test is an intention, and this one hid for a while: the
deploy shell tests failed under one developer shell and passed under another,
because PATH order decided whether `bash` meant Git Bash or the WSL launcher in
System32, and only the first carries `env=` into the child.
"""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from tests import shell_probe
from tests.shell_probe import find_env_passing_bash


def test_whatever_is_returned_actually_passes_its_environment():
    """The round trip. This is the property the callers need, and the only one
    worth asserting: a name-based check accepts a binary that fails it."""
    binary = find_env_passing_bash()
    if binary is None:
        pytest.skip(shell_probe.SKIP_REASON)
    token = "round-trip-token"
    proc = subprocess.run(
        [binary, "-c", 'printf %s "$AISEC_PROBE_ASSERT"'],
        capture_output=True,
        text=True,
        timeout=30,
        env={**os.environ, "AISEC_PROBE_ASSERT": token},
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == token, (
        "the resolved bash dropped a variable passed through env=; the shell "
        "tests would fail with a confusing parse error rather than a skip"
    )


def test_the_wsl_launcher_is_never_returned():
    """The specific trap, pinned by name.

    C:\\Windows\\System32\\bash.exe is a real bash and answers -c, so it survives
    every check except the one above. Asserting it is not chosen keeps the
    regression legible even on a host where both binaries are installed.
    """
    binary = find_env_passing_bash()
    if binary is None:
        pytest.skip(shell_probe.SKIP_REASON)
    resolved = Path(binary).resolve()
    parts = [p.casefold() for p in resolved.parts]
    assert not (
        "system32" in parts and resolved.name.casefold().startswith("bash")
    ), f"the WSL launcher was chosen: {resolved}"


def test_a_shell_that_drops_the_environment_is_rejected():
    """The negative case, without needing WSL installed.

    A stand-in that ignores the environment it is given must not be accepted.
    Python is used as the fake because it takes -c like a shell does, and here
    it prints nothing whatever the environment holds.
    """
    import sys

    assert shell_probe._inherits_environment(sys.executable) is False


def test_the_probe_is_cached_so_it_spawns_once_per_session():
    """Each shell test calls the resolver; without the cache that is one extra
    process per test on a suite that already runs thousands."""
    assert hasattr(find_env_passing_bash, "cache_info")
    find_env_passing_bash()
    before = find_env_passing_bash.cache_info().misses
    for _ in range(5):
        find_env_passing_bash()
    assert find_env_passing_bash.cache_info().misses == before


def test_the_deploy_shell_tests_use_the_resolver():
    """A source pin, because the defect returns the moment someone reaches for
    shutil.which('bash') again in one of these two modules."""
    root = Path(__file__).resolve().parent
    for name in ("test_deploy_rollback.py", "test_deploy_scripts.py"):
        text = (root / name).read_text(encoding="utf-8")
        assert "find_env_passing_bash" in text, f"{name} no longer uses the resolver"
        # Comments in both modules name the rejected call to explain why it is
        # rejected, so the pin reads code only.
        code = "\n".join(
            line for line in text.splitlines() if not line.lstrip().startswith("#")
        )
        assert 'shutil.which("bash")' not in code, (
            f"{name} resolves bash by name again; that accepts the WSL launcher"
        )
