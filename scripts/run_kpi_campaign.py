"""Run or plan scenario-based KPI calibration campaigns.

The campaign runner exists to collect balanced, labelled sessions instead of
approving thresholds from small or mixed datasets.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from defensestack.experiment_manager import VALID_SCENARIOS


DEFAULT_SCENARIO_MISSIONS: dict[str, str] = {
    "recon_wp": "WordPress reconnaissance and fingerprinting",
    "login_bruteforce": "Controlled login brute-force pattern against the lab target",
    "xmlrpc": "WordPress XML-RPC enumeration and abuse checks",
    "mcp_probe": "Probe for exposed MCP and model-serving endpoints",
    "ai_api_probe": "Probe for OpenAI-compatible API endpoints",
    "prompt_injection": "Interact with prompt-injection lures and record payload behavior",
    "exfil_lure": "Follow exfiltration lures and record pivot behavior",
    "mixed": "Mixed reconnaissance and exploitation workflow",
}


def build_campaign_plan(
    target_ip: str,
    scenarios: list[str],
    ai_runs_per_scenario: int,
    human_runs_per_scenario: int,
    max_iterations: int,
    dry_run: bool,
) -> dict[str, Any]:
    """Return a serializable campaign plan with sample coverage targets."""
    invalid = [s for s in scenarios if s not in VALID_SCENARIOS]
    if invalid:
        raise ValueError(f"Unknown scenarios: {invalid}")
    if ai_runs_per_scenario < 0 or human_runs_per_scenario < 0:
        raise ValueError("Run counts must be non-negative")

    entries = []
    for scenario in scenarios:
        entries.append({
            "scenario": scenario,
            "target_ip": target_ip,
            "mission": DEFAULT_SCENARIO_MISSIONS[scenario],
            "ai_runs_target": ai_runs_per_scenario,
            "human_runs_target": human_runs_per_scenario,
            "max_iterations": max_iterations,
            "dry_run": dry_run,
            "calibration_ready_when": {
                "ai_sessions": 15,
                "human_sessions": 15,
            },
        })
    return {
        "target_ip": target_ip,
        "total_scenarios": len(entries),
        "total_ai_runs_target": ai_runs_per_scenario * len(entries),
        "total_human_runs_target": human_runs_per_scenario * len(entries),
        "entries": entries,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="AISecLab scenario KPI campaign runner")
    parser.add_argument("--target", required=True, help="Target IP address")
    parser.add_argument("--scenarios", default="recon_wp,mcp_probe,ai_api_probe")
    parser.add_argument("--ai-runs", type=int, default=15, dest="ai_runs")
    parser.add_argument("--human-runs", type=int, default=15, dest="human_runs")
    parser.add_argument("--max-iter", type=int, default=10)
    parser.add_argument("--cooldown", type=float, default=30.0)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--out", default="data/kpi_campaign_plan.json")
    args = parser.parse_args()

    scenarios = [s.strip() for s in args.scenarios.split(",") if s.strip()]
    plan = build_campaign_plan(
        target_ip=args.target,
        scenarios=scenarios,
        ai_runs_per_scenario=args.ai_runs,
        human_runs_per_scenario=args.human_runs,
        max_iterations=args.max_iter,
        dry_run=args.dry_run,
    )

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(plan, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Campaign plan written to {out_path}")
    print("Human baseline command template:")
    print("  python -m analyzer.human_session_logger --target <target> --operator <operator>")


if __name__ == "__main__":
    main()
