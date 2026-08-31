from __future__ import annotations

from pathlib import Path

import pytest


DEPLOY_SH = Path("deploy/deploy.sh")

# deploy/ is excluded from the public release; skip in a clone that lacks it.
pytestmark = pytest.mark.skipif(
    not DEPLOY_SH.exists(), reason="deploy/ is absent (a public clone)"
)


def test_rag_rebuild_is_detached_from_deploy_shell():
    source = DEPLOY_SH.read_text(encoding="utf-8")

    assert "start_detached_rag_rebuild()" in source
    assert 'pgrep -f "[r]ebuild_rag"' in source
    assert "timeout 900s" in source
    assert "setsid bash -lc" in source
    assert "disown \"$pid\"" in source
    assert "</dev/null" in source
    assert "os._exit(0)" in source


def test_pre_deploy_gate_drops_privileges():
    """DEPLOY-01: the pre-deploy gate must execute repository-controlled code
    (pip build backends, pytest conftest + tests) as the unprivileged service
    user, not root, whenever runuser is available."""
    source = DEPLOY_SH.read_text(encoding="utf-8")
    # Privilege drop is armed only after a self-check so a missing runuser
    # cannot break the deploy.
    assert 'runuser -u "$SIEM_USER" -- true' in source
    assert 'drop=(runuser -u "$SIEM_USER" --)' in source
    # Both the candidate install and the test run go through the drop.
    assert source.count('"${drop[@]}" env') >= 2
    # timeout stays inside the drop so a hung gate is still killed.
    assert '"${timeout_cmd[@]}" bash -lc "$test_cmd"' in source


def test_docker_build_uses_no_cache():
    """The Docker build must use --no-cache so COPY layers (e.g. honeypot
    app.py baked into the image) always pick up new source. Without it,
    BuildKit serves a stale cached layer and the running container stays on
    old code despite a successful git pull."""
    source = DEPLOY_SH.read_text(encoding="utf-8")
    # The build command must include --no-cache to invalidate stale COPY layers.
    assert "build --no-cache --parallel" in source
