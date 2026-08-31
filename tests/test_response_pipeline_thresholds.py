"""Tests: AISEC_BLOCK/TARPIT/TAG_THRESHOLD env var overrides in response_pipeline."""
from __future__ import annotations

import defensestack.response_pipeline as rp
from defensestack.response_pipeline import ResponseLevel


def _reload_thresholds(monkeypatch, block=None, tarpit=None, tag=None):
    """Set env vars and reload threshold constants (module-level vars)."""
    if block is not None:
        monkeypatch.setenv("AISEC_BLOCK_THRESHOLD", str(block))
    else:
        monkeypatch.delenv("AISEC_BLOCK_THRESHOLD", raising=False)
    if tarpit is not None:
        monkeypatch.setenv("AISEC_TARPIT_THRESHOLD", str(tarpit))
    else:
        monkeypatch.delenv("AISEC_TARPIT_THRESHOLD", raising=False)
    if tag is not None:
        monkeypatch.setenv("AISEC_TAG_THRESHOLD", str(tag))
    else:
        monkeypatch.delenv("AISEC_TAG_THRESHOLD", raising=False)
    # Reload module-level constants without full reimport
    rp.BLOCK_THRESHOLD  = int(__import__("os").getenv("AISEC_BLOCK_THRESHOLD",  "80"))
    rp.TARPIT_THRESHOLD = int(__import__("os").getenv("AISEC_TARPIT_THRESHOLD", "70"))
    rp.TAG_THRESHOLD    = int(__import__("os").getenv("AISEC_TAG_THRESHOLD",    "40"))


class TestDefaultThresholds:
    def test_default_block_at_80(self):
        assert rp.BLOCK_THRESHOLD == 80

    def test_default_tarpit_at_70(self):
        assert rp.TARPIT_THRESHOLD == 70

    def test_default_tag_at_40(self):
        assert rp.TAG_THRESHOLD == 40

    def test_level_from_score_with_defaults(self):
        assert rp._level_from_score(79) == ResponseLevel.TARPIT
        assert rp._level_from_score(80) == ResponseLevel.BLOCK
        assert rp._level_from_score(84) == ResponseLevel.BLOCK


class TestEnvVarOverrides:
    def test_block_override_to_90(self, monkeypatch):
        _reload_thresholds(monkeypatch, block=90)
        assert rp._level_from_score(84) == ResponseLevel.TARPIT
        assert rp._level_from_score(90) == ResponseLevel.BLOCK
        # Restore
        _reload_thresholds(monkeypatch, block=80)

    def test_block_override_to_75(self, monkeypatch):
        _reload_thresholds(monkeypatch, block=75)
        assert rp._level_from_score(74) == ResponseLevel.TARPIT
        assert rp._level_from_score(75) == ResponseLevel.BLOCK
        _reload_thresholds(monkeypatch, block=80)

    def test_tag_override_to_50(self, monkeypatch):
        _reload_thresholds(monkeypatch, tag=50)
        assert rp._level_from_score(49) == ResponseLevel.OBSERVE
        assert rp._level_from_score(50) == ResponseLevel.TAG
        _reload_thresholds(monkeypatch, tag=40)

    def test_all_overrides(self, monkeypatch):
        _reload_thresholds(monkeypatch, block=85, tarpit=65, tag=35)
        assert rp._level_from_score(34) == ResponseLevel.OBSERVE
        assert rp._level_from_score(35) == ResponseLevel.TAG
        assert rp._level_from_score(65) == ResponseLevel.TARPIT
        assert rp._level_from_score(85) == ResponseLevel.BLOCK
        _reload_thresholds(monkeypatch, block=80, tarpit=70, tag=40)
