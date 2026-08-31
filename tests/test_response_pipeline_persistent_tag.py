"""Tests for persistent TAG → SOC escalation in response_pipeline."""
from __future__ import annotations

from unittest.mock import patch


from defensestack import response_pipeline as rp


def _make_response_history(count: int, score: int = 51):
    return {
        "ip": "198.51.100.23",
        "level": "TAG",
        "count": count,
        "last_score": score,
        "last_triggered": "2026-06-05T14:00:00+00:00",
    }


class TestPersistentTagEscalation:
    """TAG hits >= TAG_SOC_HITS_THRESHOLD and score >= TAG_SOC_SCORE_THRESHOLD → SOC alert."""

    @patch("defensestack.response_pipeline._record_hit", return_value=10)
    @patch("defensestack.response_pipeline.is_whitelisted", return_value=(False, None))
    @patch("defensestack.response_pipeline._log_decision")
    @patch("defensestack.database.push_alert_to_db")
    def test_tag_hits_at_threshold_triggers_soc_alert(
        self, mock_push, mock_log_decision, mock_whitelist, mock_hit
    ):
        with patch("defensestack.response_pipeline.TAG_SOC_HITS_THRESHOLD", 10), \
             patch("defensestack.response_pipeline.TAG_SOC_SCORE_THRESHOLD", 45):
            result = rp.apply_response("198.51.100.23", score=51)
        assert result["action"] == "tagged"
        assert mock_push.called
        call_kwargs = mock_push.call_args
        assert call_kwargs.kwargs.get("alert_type") == "persistent_tag_escalation" or \
               (call_kwargs.args and "persistent_tag_escalation" in str(call_kwargs))

    @patch("defensestack.response_pipeline._record_hit", return_value=5)
    @patch("defensestack.response_pipeline.is_whitelisted", return_value=(False, None))
    @patch("defensestack.response_pipeline._log_decision")
    @patch("defensestack.database.push_alert_to_db")
    def test_tag_below_hits_threshold_no_soc_alert(
        self, mock_push, mock_log_decision, mock_whitelist, mock_hit
    ):
        with patch("defensestack.response_pipeline.TAG_SOC_HITS_THRESHOLD", 10), \
             patch("defensestack.response_pipeline.TAG_SOC_SCORE_THRESHOLD", 45):
            result = rp.apply_response("198.51.100.23", score=51)
        assert result["action"] == "tagged"
        assert not mock_push.called

    @patch("defensestack.response_pipeline._record_hit", return_value=10)
    @patch("defensestack.response_pipeline.is_whitelisted", return_value=(False, None))
    @patch("defensestack.response_pipeline._log_decision")
    @patch("defensestack.database.push_alert_to_db")
    def test_tag_below_score_threshold_no_soc_alert(
        self, mock_push, mock_log_decision, mock_whitelist, mock_hit
    ):
        with patch("defensestack.response_pipeline.TAG_SOC_HITS_THRESHOLD", 10), \
             patch("defensestack.response_pipeline.TAG_SOC_SCORE_THRESHOLD", 45):
            result = rp.apply_response("198.51.100.23", score=41)
        assert result["action"] == "tagged"
        assert not mock_push.called

    @patch("defensestack.response_pipeline._record_hit", return_value=10)
    @patch("defensestack.response_pipeline.is_whitelisted", return_value=(False, None))
    @patch("defensestack.response_pipeline._log_decision")
    @patch("defensestack.database.push_alert_to_db")
    def test_lab_internal_never_triggers_soc_alert(
        self, mock_push, mock_log_decision, mock_whitelist, mock_hit
    ):
        # 172.18.0.3 is lab_internal → score halved, no SOC escalation
        with patch("defensestack.response_pipeline.TAG_SOC_HITS_THRESHOLD", 10), \
             patch("defensestack.response_pipeline.TAG_SOC_SCORE_THRESHOLD", 45):
            result = rp.apply_response("172.18.0.3", score=100)
        assert result["lab_internal"] is True
        assert not mock_push.called

    @patch("defensestack.response_pipeline._record_hit", return_value=20)
    @patch("defensestack.response_pipeline.is_whitelisted", return_value=(False, None))
    @patch("defensestack.response_pipeline._log_decision")
    @patch("defensestack.database.push_alert_to_db")
    def test_soc_alert_fires_every_n_hits(
        self, mock_push, mock_log_decision, mock_whitelist, mock_hit
    ):
        # count=20 with threshold=10 → 20 % 10 == 0 → should fire
        with patch("defensestack.response_pipeline.TAG_SOC_HITS_THRESHOLD", 10), \
             patch("defensestack.response_pipeline.TAG_SOC_SCORE_THRESHOLD", 45):
            result = rp.apply_response("198.51.100.23", score=51)
        assert mock_push.called


class TestLabInternalScoreHalved:
    @patch("defensestack.response_pipeline._record_hit", return_value=1)
    @patch("defensestack.response_pipeline.is_whitelisted", return_value=(False, None))
    @patch("defensestack.response_pipeline._log_decision")
    def test_lab_internal_score_halved(self, mock_log, mock_wl, mock_hit):
        result = rp.apply_response("172.18.0.3", score=80)
        # 80 // 2 = 40 → TAG level
        assert result["score"] == 40
        assert result["level"] == "TAG"
        assert result["lab_internal"] is True

    @patch("defensestack.response_pipeline._record_hit", return_value=1)
    @patch("defensestack.response_pipeline.is_whitelisted", return_value=(False, None))
    @patch("defensestack.response_pipeline._log_decision")
    def test_lab_internal_capped_at_tag(self, mock_log, mock_wl, mock_hit):
        # Even with score=200, lab internal cannot exceed TAG
        result = rp.apply_response("172.18.0.3", score=200)
        assert result["level"] == "TAG"
