"""Control-flow tests for the deploy rollback path (backlog item #8).

The post-deploy health-failure branch of deploy.sh cannot be reached by the
application test suite, so the rollback logic is factored into
deploy/rollback_lib.sh and exercised here with every external command stubbed.
This is the automated half of item #8; the other half is a one-off manual
exercise on the VPS, which a unit test cannot stand in for.

Each scenario sources the library into a bash harness that shadows git, chown,
sleep, restart_siem, siem_health_ok, deploy_alert and ts, then asserts the
return code and, for the guard cases, that git was never invoked (so a skip is
truly a skip and not a silent reset).
"""
from __future__ import annotations

import os
import subprocess
import textwrap
from pathlib import Path

import pytest

from tests.shell_probe import SKIP_REASON, find_env_passing_bash

REPO_ROOT = Path(__file__).resolve().parents[1]
LIB = REPO_ROOT / "deploy" / "rollback_lib.sh"

# Not shutil.which("bash"): on a Windows host with WSL installed that can resolve
# to the System32 launcher, which does not carry env= into the child, and every
# stub this harness passes would arrive empty. See tests/shell_probe.py.
_BASH = find_env_passing_bash()
# deploy/ is excluded from the public release, so skip in a clone that has no
# rollback_lib.sh instead of failing (it runs normally where deploy/ is present).
pytestmark = pytest.mark.skipif(
    _BASH is None or not LIB.exists(),
    reason=SKIP_REASON if _BASH is None else "deploy/ is absent (a public clone)",
)

_HARNESS = textwrap.dedent(
    """
    set -Eeuo pipefail
    ts() { printf 'T'; }
    deploy_alert() { return 0; }
    chown() { return 0; }
    sleep() { return 0; }
    git() { echo called >> "$GIT_MARKER"; return "$GIT_RC"; }
    restart_siem() { return "$RESTART_RC"; }
    siem_health_ok() { return "$HEALTH_RC"; }
    source "$LIB"
    # Match production, where rollback_deploy is called in an `if` (so set -e is
    # suppressed inside it). Capture the code without letting -e abort first.
    if rollback_deploy; then RET=0; else RET=$?; fi
    echo "RET=$RET"
    """
)


def _run(
    tmp_path,
    *,
    rollback="1",
    current="aaaaaaa",
    target="bbbbbbb",
    git_rc=0,
    restart_rc=0,
    health_rc=0,
    retries=2,
):
    marker = tmp_path / "git_called"
    repo = tmp_path / "repo"
    repo.mkdir()  # no requirements.lock here, so the pip reinstall step is skipped
    env = {
        **os.environ,
        # Ensure standard Unix tool dirs are on PATH for `seq` regardless of host.
        "PATH": os.environ.get("PATH", "") + os.pathsep + "/usr/bin:/bin",
        "LIB": str(LIB),
        "GIT_MARKER": str(marker),
        "GIT_RC": str(git_rc),
        "RESTART_RC": str(restart_rc),
        "HEALTH_RC": str(health_rc),
        "AISEC_DEPLOY_ROLLBACK": rollback,
        "CURRENT_SHA": current,
        "TARGET_SHA": target,
        "HEALTHCHECK_RETRIES": str(retries),
        "HEALTHCHECK_SLEEP": "0",
        "SIEM_USER": "nobody",
        "SIEM_GROUP": "nobody",
        "REPO_DIR": str(repo),
    }
    proc = subprocess.run(
        [_BASH, "-c", _HARNESS],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )
    ret = None
    for line in proc.stdout.splitlines():
        if line.startswith("RET="):
            ret = int(line.split("=", 1)[1])
    assert ret is not None, (
        f"harness did not report a return code.\nstdout={proc.stdout!r}\n"
        f"stderr={proc.stderr!r}"
    )
    return ret, marker.exists()


def test_skips_when_disabled(tmp_path):
    ret, git_called = _run(tmp_path, rollback="0")
    assert ret == 1
    assert not git_called  # a disabled rollback must not touch the working tree


def test_skips_when_no_previous_commit(tmp_path):
    ret, git_called = _run(tmp_path, current="")
    assert ret == 1
    assert not git_called


def test_skips_when_current_equals_target(tmp_path):
    # Guards against a reset-to-self no-op loop.
    ret, git_called = _run(tmp_path, current="deadbee", target="deadbee")
    assert ret == 1
    assert not git_called


def test_recovers_when_previous_commit_is_healthy(tmp_path):
    ret, git_called = _run(tmp_path, git_rc=0, restart_rc=0, health_rc=0)
    assert ret == 0
    assert git_called  # the working tree was actually reset


def test_fails_when_git_reset_fails(tmp_path):
    ret, git_called = _run(tmp_path, git_rc=1)
    assert ret == 1
    assert git_called


def test_fails_when_restart_fails(tmp_path):
    ret, _ = _run(tmp_path, git_rc=0, restart_rc=1)
    assert ret == 1


def test_fails_when_health_stays_down(tmp_path):
    ret, _ = _run(tmp_path, git_rc=0, restart_rc=0, health_rc=1)
    assert ret == 1
