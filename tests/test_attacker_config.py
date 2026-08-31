"""Unit tests for the safe attacker-config read/write layer."""

import json

import pytest

import defensestack.attacker_config as ac


@pytest.fixture
def cfgfile(tmp_path, monkeypatch):
    p = tmp_path / "rd_config.json"
    p.write_text(
        json.dumps({
            "providers": [{
                "name": "deepseek",
                "models": ["deepseek-chat"],
                "weight": 8,
                "cost_per_1k_input": 0.00027,
                "cost_per_1k_output": 0.0011,
            }],
            "cooldown_seconds": 300,
            "target": "honeypot-wordpress:8080",
        }),
        encoding="utf-8",
    )
    monkeypatch.setattr(ac, "RD_CONFIG_PATH", p)
    return p


def test_numeric_clamps(cfgfile):
    res = ac.write_config({
        "cooldown_seconds": 5,
        "daily_run_limit": 999999,
        "max_budget_usd": -2,
        "temperature": 9,
        "max_tokens": 10,
    })
    c = res["config"]
    assert c["cooldown_seconds"] == 30
    assert c["daily_run_limit"] == 1000
    assert c["max_budget_usd"] == 0.0
    assert c["temperature"] == 2.0
    assert c["max_tokens"] == 256


def test_unknown_key_rejected(cfgfile):
    res = ac.write_config({"totally_unknown": 1})
    assert any(r["key"] == "totally_unknown" for r in res["rejected"])
    assert "totally_unknown" not in res["config"]


def test_unknown_provider_rejected_keeps_existing(cfgfile):
    res = ac.write_config({"providers": [{"name": "evil", "models": ["x"]}]})
    assert any(r["key"] == "providers" for r in res["rejected"])
    # Existing valid providers must survive a rejected full-replace.
    assert res["config"]["providers"][0]["name"] == "deepseek"


def test_bool_coercion(cfgfile):
    res = ac.write_config({"paused": "true", "dry_run": 0})
    assert res["config"]["paused"] is True
    assert res["config"]["dry_run"] is False


def test_target_regex(cfgfile):
    ok = ac.write_config({"target": "93.184.216.34:80"})
    assert ok["config"]["target"] == "93.184.216.34:80"
    bad = ac.write_config({"target": "has space!"})
    assert any(r["key"] == "target" for r in bad["rejected"])


def test_ipv4_8080_target_warns(cfgfile):
    res = ac.write_config({"target": "203.0.113.5:8080"})
    assert res["config"]["target"] == "203.0.113.5:8080"
    assert any("8080" in w for w in res["warnings"])


def test_provider_weight_clamp_full_replace(cfgfile):
    res = ac.write_config({"providers": [{"name": "openrouter", "models": ["a/b"], "weight": 500}]})
    provs = res["config"]["providers"]
    assert len(provs) == 1
    assert provs[0]["name"] == "openrouter"
    assert provs[0]["weight"] == 100


def test_provider_empty_models_rejected(cfgfile):
    res = ac.write_config({"providers": [{"name": "groq", "models": []}]})
    assert res["config"]["providers"][0]["name"] == "deepseek"


def test_atomic_roundtrip_preserves_costs(cfgfile):
    ac.write_config({"cooldown_seconds": 600})
    data = json.loads(cfgfile.read_text(encoding="utf-8"))
    assert data["cooldown_seconds"] == 600
    # Untouched keys and provider cost fields are preserved.
    assert data["providers"][0]["cost_per_1k_input"] == 0.00027


def test_set_paused_toggles(cfgfile):
    ac.set_paused(True)
    assert json.loads(cfgfile.read_text(encoding="utf-8"))["paused"] is True
    ac.set_paused(False)
    assert json.loads(cfgfile.read_text(encoding="utf-8"))["paused"] is False
