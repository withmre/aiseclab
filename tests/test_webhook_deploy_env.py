"""The environment handed to deploy.sh must carry no secrets.

deploy.sh runs as root and its pytest gate imports repository code that must be
treated as untrusted; leaking the webhook signing secret there would let anyone
who reads it re-trigger a root deploy from a forged webhook.
"""
from __future__ import annotations

import importlib
import sys
from pathlib import Path

import pytest

_DEPLOY_DIR = str(Path(__file__).resolve().parent.parent / "deploy")


def _load_webhook_server(monkeypatch):
    # deploy/ is excluded from the public release, so a bare clone has no
    # webhook_server to test; skip rather than error on the import below.
    if not Path(_DEPLOY_DIR).is_dir():
        pytest.skip("deploy/ absent (public clone); webhook_server is not part of the release")
    # The module refuses to import without the secret (module-level guard), so
    # set it first, then import from deploy/ (not a package on sys.path).
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "unit-test-secret")
    if _DEPLOY_DIR not in sys.path:
        sys.path.insert(0, _DEPLOY_DIR)
    import webhook_server  # noqa: WPS433

    return importlib.reload(webhook_server)


def _deploy_account_home(ws):
    """The service account and its home directory the deploy is configured for.

    Read from webhook_server.REPO_DIR (the recording-host repo path) rather than
    hardcoded, so the published tests/ carries no lab account literal. _deploy_env
    sets USER/HOME with its own separate literals, so checking them against
    REPO_DIR proves the two agree instead of restating one of them.
    """
    repo_dir = ws.REPO_DIR.rstrip("/")
    home = repo_dir.rsplit("/", 1)[0]
    account = home.rsplit("/", 1)[-1]
    return account, home


def test_deploy_env_strips_every_secret(monkeypatch):
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "supersecret")
    monkeypatch.setenv("DISCORD_WEBHOOK_URL_CRITICAL", "https://discord/x")
    monkeypatch.setenv("DS_ADMIN_HASH", "bcrypt-hash")
    monkeypatch.setenv("OPENROUTER_API_KEY", "k-123")
    monkeypatch.setenv("DS_SESSION_TOKEN", "tok")

    ws = _load_webhook_server(monkeypatch)
    env = ws._deploy_env()

    assert "GITHUB_WEBHOOK_SECRET" not in env
    assert "DISCORD_WEBHOOK_URL_CRITICAL" not in env
    assert "DS_ADMIN_HASH" not in env
    assert "OPENROUTER_API_KEY" not in env
    assert "DS_SESSION_TOKEN" not in env


def test_deploy_env_keeps_benign_vars(monkeypatch):
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "supersecret")
    monkeypatch.setenv("AISEC_HONEYPOT_PUBLIC_PORT", "18080")

    ws = _load_webhook_server(monkeypatch)
    env = ws._deploy_env()

    account, home = _deploy_account_home(ws)
    assert env["USER"] == account
    assert env["HOME"] == home
    assert env.get("AISEC_HONEYPOT_PUBLIC_PORT") == "18080"
    assert "PATH" in env
