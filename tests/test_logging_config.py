"""Logging setup invariants.

Two defects motivated these checks, both found on 2026-08-20 on the production
box, whose ``defensestack.log`` had grown to 15.5 MB dominated by third-party
noise:

* ``httpcore`` and ``hpack`` traced every HTTP frame at DEBUG through the stdlib
  logging bridge (~19k lines per restart), and ``httpx`` logged every request.
* ``LOG_LEVEL`` was exposed as an operator setting but nothing read it, so the
  loguru sinks defaulted to DEBUG and the knob was inert.

These are guarded here so neither can silently come back.
"""
import logging
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP_SOURCE = ROOT / "defensestack" / "app.py"


def test_noisy_third_party_loggers_are_floored_at_warning() -> None:
    """Importing the app must silence HTTP wire-trace loggers.

    Behavioural: after import, each named third-party logger rejects records
    below WARNING at source, so the InterceptHandler never forwards them.
    """
    import defensestack.app as app_module

    assert app_module._NOISY_LOGGERS, "the noisy-logger list must not be empty"
    # The two heaviest offenders on the box must be covered explicitly.
    for required in ("httpcore", "hpack", "httpx"):
        assert required in app_module._NOISY_LOGGERS

    for name in app_module._NOISY_LOGGERS:
        lg = logging.getLogger(name)
        assert lg.level >= logging.WARNING, (
            f"{name} should be floored at WARNING (got level {lg.level}); "
            "third-party HTTP tracing would flood the log again"
        )


def test_log_level_setting_is_wired_to_the_sinks() -> None:
    """Guard against LOG_LEVEL going inert again.

    The loguru sink level is not introspectable after the fact, so this pins the
    wiring at the source: the module must read ``LOG_LEVEL`` and pass the
    resolved value as the ``level`` of a sink. Without this the operator control
    silently does nothing, which is exactly the bug this file records.
    """
    src = APP_SOURCE.read_text(encoding="utf-8")
    assert re.search(r"os\.getenv\(\s*['\"]LOG_LEVEL['\"]", src), (
        "LOG_LEVEL must be read from the environment"
    )
    assert "level=_LOG_LEVEL" in src, (
        "the resolved LOG_LEVEL must be applied to a sink via level="
    )
