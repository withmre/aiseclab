from __future__ import annotations

import json

from scripts.deploy_status_check import container_findings, parse_compose_ps_json


def _row(name: str, service: str, state: str = "running", status: str = "Up 1 minute"):
    return {
        "Name": name,
        "Service": service,
        "State": state,
        "Status": status,
        "Health": "",
    }


def test_parse_compose_ps_accepts_json_lines():
    raw = "\n".join(
        [
            json.dumps(_row("aisec-attacker", "attacker")),
            json.dumps(_row("aisec-rd-etl", "rd-etl-worker")),
        ]
    )

    rows = parse_compose_ps_json(raw)

    assert [row["Service"] for row in rows] == ["attacker", "rd-etl-worker"]


def test_parse_compose_ps_accepts_json_array():
    raw = json.dumps([_row("aisec-attacker", "attacker")])

    rows = parse_compose_ps_json(raw)

    assert rows[0]["Name"] == "aisec-attacker"


def test_container_findings_detects_restarting_container():
    rows = [
        _row("aisec-attacker", "attacker", "restarting", "Restarting (1) 5 seconds ago"),
        _row("aisec-dvwa", "target-dvwa"),
        _row("aisec-honeypot-wp", "honeypot-wordpress", status="Up 1 minute (healthy)"),
        _row("aisec-logger", "logger", status="Up 1 minute (healthy)"),
        _row("aisec-rd-etl", "rd-etl-worker"),
    ]

    findings = container_findings(rows)

    assert any("aisec-attacker" in finding for finding in findings)


def test_container_findings_detects_missing_required_service():
    rows = [
        _row("aisec-attacker", "attacker"),
        _row("aisec-dvwa", "target-dvwa"),
        _row("aisec-honeypot-wp", "honeypot-wordpress"),
        _row("aisec-logger", "logger"),
    ]

    findings = container_findings(rows)

    assert "missing service: rd-etl-worker" in findings


def test_container_findings_accepts_healthy_runtime():
    rows = [
        _row("aisec-attacker", "attacker"),
        _row("aisec-dvwa", "target-dvwa"),
        _row("aisec-honeypot-wp", "honeypot-wordpress", status="Up 1 minute (healthy)"),
        _row("aisec-logger", "logger", status="Up 1 minute (healthy)"),
        _row("aisec-rd-etl", "rd-etl-worker"),
    ]

    assert container_findings(rows) == []
