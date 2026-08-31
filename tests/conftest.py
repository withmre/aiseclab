"""pytest configuration — shared test setup."""
import asyncio
import os

import pytest

from project_paths import PROJECT_ROOT

# Point the suite at a throwaway database BEFORE any defensestack module is
# imported: `DB_PATH` is resolved at import time. The suite writes, corrupts
# and restores this file on purpose, which must never happen to the live
# database — a pytest run on the VPS or a pre-deploy gate reaching
# `data/defensestack.db` is exactly how a production DB gets wrecked.
# AISEC_ALLOW_PROD_DB=1 is the deliberate escape hatch.
_ISOLATED_DB_DIR = PROJECT_ROOT / ".pytest-data"

if not os.environ.get("AISEC_DB_PATH") and os.environ.get("AISEC_ALLOW_PROD_DB") != "1":
    _ISOLATED_DB_DIR.mkdir(parents=True, exist_ok=True)
    # Start from a clean file so a local run reproduces the gate, which always
    # builds its database from scratch in a fresh worktree.
    for stale in _ISOLATED_DB_DIR.glob("defensestack.*"):
        try:
            stale.unlink()
        except OSError:
            pass
    os.environ["AISEC_DB_PATH"] = str(_ISOLATED_DB_DIR / "defensestack.db")

# Same reasoning for the honeypot log directory, resolved at import time by
# `docker/honeypot-wordpress/app.py` (LOG_FILE, SEQ_LOG_FILE) and by
# `honeypot/adaptive_engine.py` (TRAP_LOG). The pre-deploy gate runs on the
# production host as the user that owns /var/log/honeypot, so without this every
# gate run appends test traffic to a directory production code reads. That is
# not hypothetical: an 88-line `src_ip: testclient` wordpress.ndjson written
# there on 2026-08-05 redirected CTI, the R&D correlator and the scan-storm
# watchdog away from the real 88,556-line log for hours. Redirecting per test
# file was the old convention and it missed a whole file once and SEQ_LOG_FILE
# repeatedly; one env var read at import needs no discipline.
if not os.environ.get("HP_LOG_DIR"):
    _ISOLATED_HP_LOG_DIR = _ISOLATED_DB_DIR / "honeypot-logs"
    _ISOLATED_HP_LOG_DIR.mkdir(parents=True, exist_ok=True)
    os.environ["HP_LOG_DIR"] = str(_ISOLATED_HP_LOG_DIR)

# Point the settings store at a throwaway .env before any module reads it, so a
# test that exercises the Settings write path can never edit the real .env (it
# holds the live API keys and the admin hash). Tests that need a specific file
# override AISEC_ENV_FILE themselves; this is the safe default.
if not os.environ.get("AISEC_ENV_FILE"):
    _ISOLATED_ENV = PROJECT_ROOT / ".pytest-data" / "test.env"
    _ISOLATED_ENV.parent.mkdir(parents=True, exist_ok=True)
    os.environ["AISEC_ENV_FILE"] = str(_ISOLATED_ENV)

os.environ.setdefault("DS_SECRET_KEY", "pytest-secret-key-0123456789abcdef")
os.environ.setdefault("HONEYPOT_SESSION_SECRET", os.environ["DS_SECRET_KEY"])
os.environ.setdefault("TARPIT_DISABLED", "1")
# Silence the module-level background refresh loops (soc-bg, cti-bg,
# ai-calib-bg) during the suite. They hit the shared DB_PATH on a timer, and
# when a recovery test has repointed DB_PATH at a deliberately-malformed file,
# a loop's _get_connection triggers a restore that races the test — the
# VPS-only flake behind the two xfails in test_database.py. Production leaves
# this unset so the loops run normally.
os.environ.setdefault("AISEC_DISABLE_BG_REFRESH", "1")

from defensestack.database import init_db  # noqa: E402  (must follow AISEC_DB_PATH)

if hasattr(asyncio, "WindowsSelectorEventLoopPolicy"):
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

_TEST_DEFAULT_LOOP = asyncio.new_event_loop()
asyncio.set_event_loop(_TEST_DEFAULT_LOOP)


def pytest_configure(config):
    config.addinivalue_line(
        "markers", "asyncio: mark test as async (handled by pytest-asyncio)"
    )


@pytest.fixture(scope="session", autouse=True)
def setup_db():
    """Ensure SQLite tables exist before any test runs."""
    init_db()


def pytest_sessionfinish(session, exitstatus):
    """Close the default loop pytest-asyncio leaves allocated on Windows."""
    if not _TEST_DEFAULT_LOOP.is_closed():
        _TEST_DEFAULT_LOOP.close()
    policy = asyncio.get_event_loop_policy()
    try:
        policy.set_event_loop(None)
    except RuntimeError:
        pass
