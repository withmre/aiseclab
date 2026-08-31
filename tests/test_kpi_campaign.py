"""Tests for scripts/run_kpi_campaign.py."""
from __future__ import annotations

import pytest

from scripts.run_kpi_campaign import build_campaign_plan


def test_build_campaign_plan_counts_by_scenario():
    plan = build_campaign_plan(
        target_ip="172.18.0.2",
        scenarios=["recon_wp", "mcp_probe"],
        ai_runs_per_scenario=15,
        human_runs_per_scenario=15,
        max_iterations=10,
        dry_run=True,
    )

    assert plan["total_scenarios"] == 2
    assert plan["total_ai_runs_target"] == 30
    assert plan["total_human_runs_target"] == 30
    assert plan["entries"][0]["calibration_ready_when"] == {
        "ai_sessions": 15,
        "human_sessions": 15,
    }


def test_build_campaign_plan_rejects_unknown_scenario():
    with pytest.raises(ValueError, match="Unknown scenarios"):
        build_campaign_plan(
            target_ip="172.18.0.2",
            scenarios=["bad_scenario"],
            ai_runs_per_scenario=1,
            human_runs_per_scenario=1,
            max_iterations=1,
            dry_run=True,
        )
