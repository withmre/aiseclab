"""Identity of the code the running process actually loaded.

Resolved once at import, not per request: the answer must describe the running
process, which can differ from what `git rev-parse HEAD` reports on disk after a
pull that has not been followed by a service restart. That exact ambiguity cost
two manual diagnoses ("which code is live?") during the July 2026 cycles.

Deliberately NOT exposed on the unauthenticated `/health` probe, whose body is
kept free of identifying strings so Shodan has nothing to index. It goes to the
startup log and to the authenticated `/api/health-full`.
"""
from __future__ import annotations

import os
import subprocess

from project_paths import PROJECT_ROOT

_UNKNOWN = "unknown"


def _git(*args: str) -> str:
    """Run a git command in the project root, returning '' on any failure."""
    try:
        out = subprocess.run(
            ("git", *args),
            cwd=str(PROJECT_ROOT),
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    if out.returncode != 0:
        return ""
    return out.stdout.strip()


def _resolve() -> dict[str, str]:
    # An explicit env var wins: a container built from an export has no .git,
    # and the deploy pipeline can stamp the value it actually shipped.
    stamped = (os.getenv("AISEC_BUILD_COMMIT", "") or "").strip()
    commit = stamped or _git("rev-parse", "--short=7", "HEAD") or _UNKNOWN
    branch = _git("rev-parse", "--abbrev-ref", "HEAD") or _UNKNOWN
    committed_at = _git("log", "-1", "--format=%cI") or _UNKNOWN
    return {"commit": commit, "branch": branch, "committed_at": committed_at}


BUILD_INFO: dict[str, str] = _resolve()


def build_commit() -> str:
    """Short commit hash of the loaded code ('unknown' when unresolvable)."""
    return BUILD_INFO["commit"]


def build_summary() -> str:
    """One-line human form for the startup log."""
    return f"{BUILD_INFO['commit']} ({BUILD_INFO['branch']}) committed {BUILD_INFO['committed_at']}"
