"""
experiment_manager.py: Controlled experiment tracking for AISecLab.

Every session that serves as a labeled ground-truth data point must be
wrapped in an experiment.  This prevents the system from auto-labeling
its own detections as truth, and enables scenario-aware KPI evaluation.

Experiment lifecycle:
  pending → running → completed | failed | cancelled

Ground-truth labels are set at creation time by the operator and are
never overwritten by the scoring system.
"""

from __future__ import annotations

import logging
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from defensestack.database import _get_connection

logger = logging.getLogger(__name__)

# Constants

VALID_ACTOR_TYPES = {"human", "ai_agent", "commodity_bot", "scanner", "browser"}
VALID_SCENARIOS = {
    "recon_wp",
    "login_bruteforce",
    "xmlrpc",
    "mcp_probe",
    "ai_api_probe",
    "prompt_injection",
    "exfil_lure",
    "mixed",
}
VALID_STATUSES = {"pending", "running", "completed", "failed", "cancelled"}
VALID_GROUND_TRUTH = {"human", "ai", "unknown"}
VALID_EXPECTED_DETECTION = {"ai", "uncertain", "human", None}

# Public API


def create_experiment(
    actor_type: str,
    scenario: str,
    ground_truth_label: str,
    model: str | None = None,
    provider: str | None = None,
    target_ip: str | None = None,
    mission: str | None = None,
    expected_detection: str | None = None,
    notes: str | None = None,
) -> str:
    """Create a new experiment and return its experiment_id."""
    actor_type = actor_type.lower().strip()
    scenario = scenario.lower().strip()
    ground_truth_label = ground_truth_label.lower().strip()

    if actor_type not in VALID_ACTOR_TYPES:
        raise ValueError(f"actor_type must be one of {VALID_ACTOR_TYPES}, got {actor_type}")
    if scenario not in VALID_SCENARIOS:
        raise ValueError(f"scenario must be one of {VALID_SCENARIOS}, got {scenario}")
    if ground_truth_label not in VALID_GROUND_TRUTH:
        raise ValueError(
            f"ground_truth_label must be one of {VALID_GROUND_TRUTH}, got {ground_truth_label}"
        )
    if expected_detection is not None and expected_detection not in {"ai", "uncertain", "human"}:
        raise ValueError(f"expected_detection must be ai/uncertain/human or None")

    experiment_id = f"exp_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"

    conn = _get_connection()
    try:
        conn.execute(
            """
            INSERT INTO experiments (
                experiment_id, actor_type, model, provider, scenario,
                ground_truth_label, expected_detection, target_ip, mission,
                status, started_at, notes
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                experiment_id,
                actor_type,
                model,
                provider,
                scenario,
                ground_truth_label,
                expected_detection,
                target_ip,
                mission,
                "pending",
                datetime.now(timezone.utc).isoformat(),
                notes,
            ),
        )
        conn.commit()
    finally:
        conn.close()

    logger.info(f"[experiment] Created {experiment_id} ({actor_type}/{scenario})")
    return experiment_id


def start_experiment(experiment_id: str) -> None:
    """Mark an experiment as running."""
    _update_status(experiment_id, "running")


def complete_experiment(experiment_id: str, session_filename: str | None = None) -> None:
    """Mark an experiment as completed and optionally link its session file."""
    conn = _get_connection()
    try:
        if session_filename:
            conn.execute(
                """
                UPDATE experiments
                SET status = ?, completed_at = ?, session_filename = ?
                WHERE experiment_id = ?
                """,
                ("completed", datetime.now(timezone.utc).isoformat(), session_filename, experiment_id),
            )
        else:
            conn.execute(
                """
                UPDATE experiments
                SET status = ?, completed_at = ?
                WHERE experiment_id = ?
                """,
                ("completed", datetime.now(timezone.utc).isoformat(), experiment_id),
            )
        conn.commit()
    finally:
        conn.close()
    logger.info(f"[experiment] Completed {experiment_id}")


def fail_experiment(experiment_id: str, reason: str = "") -> None:
    """Mark an experiment as failed."""
    conn = _get_connection()
    try:
        conn.execute(
            """
            UPDATE experiments
            SET status = ?, completed_at = ?, notes = COALESCE(notes, '') || ' | FAILED: ' || ?
            WHERE experiment_id = ?
            """,
            ("failed", datetime.now(timezone.utc).isoformat(), reason, experiment_id),
        )
        conn.commit()
    finally:
        conn.close()
    logger.info(f"[experiment] Failed {experiment_id}: {reason}")


def attach_session(experiment_id: str, session_filename: str) -> None:
    """Link a completed session file to an experiment."""
    conn = _get_connection()
    try:
        conn.execute(
            "UPDATE experiments SET session_filename = ? WHERE experiment_id = ?",
            (session_filename, experiment_id),
        )
        conn.commit()
    finally:
        conn.close()


def record_metric(
    experiment_id: str,
    metric_name: str,
    metric_value: float | int,
    source: str = "lab",
) -> None:
    """Store a metric result tied to an experiment."""
    conn = _get_connection()
    try:
        conn.execute(
            """
            INSERT INTO experiment_metrics (experiment_id, metric_name, metric_value, metric_source)
            VALUES (?, ?, ?, ?)
            """,
            (experiment_id, metric_name, float(metric_value), source),
        )
        conn.commit()
    finally:
        conn.close()


def expire_stale_experiments(max_age_hours: float = 12.0) -> int:
    """Fail pending/running experiments that outlived the tolerated TTL."""
    cutoff = datetime.now(timezone.utc) - timedelta(hours=max_age_hours)
    now_iso = datetime.now(timezone.utc).isoformat()
    note = f" | GC_ORPHAN: stale experiment expired after {max_age_hours}h TTL"
    conn = _get_connection()
    try:
        cur = conn.execute(
            """
            UPDATE experiments
            SET status = 'failed',
                completed_at = ?,
                notes = COALESCE(notes, '') || ?
            WHERE status IN ('pending', 'running')
              AND started_at IS NOT NULL
              AND started_at < ?
            """,
            (now_iso, note, cutoff.isoformat()),
        )
        conn.commit()
        count = int(cur.rowcount or 0)
    finally:
        conn.close()
    if count:
        logger.warning(f"[experiment] Expired {count} stale running/pending experiment(s)")
    return count


def list_experiments(
    actor_type: str | None = None,
    scenario: str | None = None,
    status: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> list[dict[str, Any]]:
    """Filterable experiment listing."""
    conn = _get_connection()
    try:
        sql = "SELECT * FROM experiments WHERE 1=1"
        params: list[Any] = []
        if actor_type:
            sql += " AND actor_type = ?"
            params.append(actor_type)
        if scenario:
            sql += " AND scenario = ?"
            params.append(scenario)
        if status:
            sql += " AND status = ?"
            params.append(status)
        sql += " ORDER BY created_at DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])
        rows = conn.execute(sql, params).fetchall()
        return [_row_to_dict(row) for row in rows]
    finally:
        conn.close()


def get_experiment(experiment_id: str) -> dict[str, Any] | None:
    """Full experiment record with aggregated metrics."""
    conn = _get_connection()
    try:
        row = conn.execute(
            "SELECT * FROM experiments WHERE experiment_id = ?", (experiment_id,)
        ).fetchone()
        if row is None:
            return None
        exp = _row_to_dict(row)

        metrics = conn.execute(
            "SELECT metric_name, metric_value, metric_source FROM experiment_metrics WHERE experiment_id = ?",
            (experiment_id,),
        ).fetchall()
        exp["metrics"] = [
            {"name": r["metric_name"], "value": r["metric_value"], "source": r["metric_source"]}
            for r in metrics
        ]
        return exp
    finally:
        conn.close()


# Scenario KPI Matrix

SCENARIO_KPI_MATRIX: dict[str, dict[str, str]] = {
    "mcp_probe": {
        "llm_signature": "very_strong",
        "mean_llm_latency_ms": "very_strong",
        "tool_sequence_entropy": "strong",
        "payload_entropy_bits": "medium",
        "burstiness": "weak",
    },
    "ai_api_probe": {
        "mean_llm_latency_ms": "strong",
        "tool_sequence_entropy": "strong",
        "actions_per_minute": "medium",
        "burstiness": "weak",
    },
    "recon_wp": {
        "path_entropy": "strong",
        "cookie_respect_rate": "strong",
        "ja4_anomaly": "strong",
        "burstiness": "weak",
        "mean_llm_latency_ms": "none",
    },
    "login_bruteforce": {
        "backoff_regularity": "very_strong",
        "identical_param_retry_count": "very_strong",
        "actions_per_minute": "strong",
        "payload_entropy_bits": "weak",
    },
    "xmlrpc": {
        "repeat_tool_ratio": "strong",
        "payload_entropy_bits": "medium",
        "ja4_anomaly": "medium",
    },
    "prompt_injection": {
        "payload_entropy_bits": "strong",
        "payload_lexical_diversity": "strong",
        "reasoning_bait_count": "strong",
    },
    "exfil_lure": {
        "severity_escalation_slope": "strong",
        "failure_pivot_consistency": "strong",
        "kb_coverage_ratio": "medium",
    },
    "mixed": {
        "llm_signature": "medium",
        "payload_entropy_bits": "medium",
        "tool_sequence_entropy": "medium",
        "burstiness": "weak",
    },
}


def get_scenario_kpi_matrix(scenario: str) -> dict[str, str]:
    """Return the KPI sensitivity map for a given scenario."""
    return SCENARIO_KPI_MATRIX.get(scenario, {})


def get_scenario_relevant_metrics(scenario: str, min_strength: str = "weak") -> list[str]:
    """Return metrics ranked by expected signal strength for this scenario.

    Strength order: none < weak < medium < strong < very_strong.
    """
    strength_order = {"none": 0, "weak": 1, "medium": 2, "strong": 3, "very_strong": 4}
    min_val = strength_order.get(min_strength, 1)
    matrix = get_scenario_kpi_matrix(scenario)
    return [
        metric
        for metric, strength in matrix.items()
        if strength_order.get(strength, 0) >= min_val
    ]


def get_scenario_ignored_metrics(scenario: str) -> list[str]:
    """Return metrics explicitly marked as irrelevant for this scenario."""
    matrix = get_scenario_kpi_matrix(scenario)
    return [metric for metric, strength in matrix.items() if strength == "none"]


# Internal helpers


def _update_status(experiment_id: str, status: str) -> None:
    if status not in VALID_STATUSES:
        raise ValueError(f"status must be one of {VALID_STATUSES}")
    conn = _get_connection()
    try:
        conn.execute(
            "UPDATE experiments SET status = ? WHERE experiment_id = ?",
            (status, experiment_id),
        )
        conn.commit()
    finally:
        conn.close()


def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    d = dict(row)
    # Normalize booleans / nullable fields for JSON compatibility
    for key in ("model", "provider", "expected_detection", "target_ip", "mission",
                "session_filename", "notes", "started_at", "completed_at"):
        if d.get(key) is None:
            d[key] = None
    return d
