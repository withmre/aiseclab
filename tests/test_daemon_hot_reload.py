"""Tests for the attacker daemon config hot-reload + pause path."""

import json

from scripts.run_background_rd import BackgroundRunner, DEFAULT_CONFIG, _load_config


def _state():
    return {
        "total_runs": 0, "runs_today": 0, "last_run_at": None,
        "estimated_cost_usd": 0.0, "provider_stats": {},
        "provider_cooldowns": {}, "disabled_models": {},
        "runs_since_calibration": 0,
    }


def _write(path, **overrides):
    cfg = {
        "providers": DEFAULT_CONFIG["providers"],
        "cooldown_seconds": 300,
        "daily_run_limit": 100,
        "target": "honeypot-wordpress:8080",
    }
    cfg.update(overrides)
    path.write_text(json.dumps(cfg), encoding="utf-8")


def test_reload_applies_safe_subset(tmp_path):
    cfgp = tmp_path / "rd_config.json"
    _write(cfgp)
    runner = BackgroundRunner(_load_config(cfgp), _state(), config_path=cfgp)

    _write(cfgp, cooldown_seconds=999, daily_run_limit=7, paused=True)
    runner._config_mtime = 0.0  # force the mtime guard open
    runner._maybe_reload_config()

    # Env-overridable keys (target) are intentionally not asserted: the VPS gate
    # sets LAB_TARGET_HOST, which would rewrite the target and flake the test.
    assert runner.config["cooldown_seconds"] == 999
    assert runner.config["daily_run_limit"] == 7
    assert runner.config["paused"] is True


def test_reload_rebuilds_rotator(tmp_path):
    cfgp = tmp_path / "rd_config.json"
    _write(cfgp)
    runner = BackgroundRunner(_load_config(cfgp), _state(), config_path=cfgp)
    first_rotator = runner.rotator

    _write(cfgp, cooldown_seconds=450)
    runner._config_mtime = 0.0
    runner._maybe_reload_config()
    assert runner.rotator is not first_rotator  # rotator rebuilt from new providers


def test_reload_bad_json_keeps_old_config(tmp_path):
    cfgp = tmp_path / "rd_config.json"
    _write(cfgp)
    runner = BackgroundRunner(_load_config(cfgp), _state(), config_path=cfgp)

    cfgp.write_text("{ this is : not valid json", encoding="utf-8")
    runner._config_mtime = 0.0
    runner._maybe_reload_config()  # must not raise
    assert runner.config["cooldown_seconds"] == 300  # unchanged


def test_reload_noop_when_no_path(tmp_path):
    cfgp = tmp_path / "rd_config.json"
    _write(cfgp)
    runner = BackgroundRunner(_load_config(cfgp), _state(), config_path=None)
    runner._maybe_reload_config()  # no path -> no-op, no raise
    assert runner.config["cooldown_seconds"] == 300
