from __future__ import annotations

import json

from defensestack import ops_monitor


def _row(name: str, service: str, state: str = "running", status: str = "Up 1 minute", health: str = "") -> dict[str, str]:
    return {
        "Name": name,
        "Service": service,
        "State": state,
        "Status": status,
        "Health": health,
    }


def test_parse_compose_ps_json_accepts_json_lines():
    raw = "\n".join(
        [
            json.dumps(_row("aisec-honeypot-wp", "honeypot-wordpress")),
            json.dumps(_row("aisec-logger", "logger")),
        ]
    )

    rows = ops_monitor.parse_compose_ps_json(raw)

    assert [row["Service"] for row in rows] == ["honeypot-wordpress", "logger"]


def test_parse_compose_ps_json_accepts_json_array():
    raw = json.dumps([_row("aisec-honeypot-wp", "honeypot-wordpress")])

    rows = ops_monitor.parse_compose_ps_json(raw)

    assert rows[0]["Name"] == "aisec-honeypot-wp"


def test_get_service_health_snapshot_handles_missing_compose(monkeypatch, tmp_path):
    hp = tmp_path / "wordpress.ndjson"
    hp.write_text("{}\n", encoding="utf-8")
    monkeypatch.setattr(ops_monitor, "_HONEYPOT_LOG_PATHS", (hp,))
    monkeypatch.setattr(ops_monitor, "_detect_compose_command", lambda: None)

    snapshot = ops_monitor.get_service_health_snapshot()

    assert snapshot["available"] is False
    assert "docker compose unavailable" in snapshot["issues"]
    assert all(service["state"] == "unavailable" for service in snapshot["services"])


def test_get_service_health_snapshot_detects_missing_service(monkeypatch, tmp_path):
    hp = tmp_path / "wordpress.ndjson"
    hp.write_text("{}\n", encoding="utf-8")
    monkeypatch.setattr(ops_monitor, "_HONEYPOT_LOG_PATHS", (hp,))
    monkeypatch.setattr(ops_monitor, "_detect_compose_command", lambda: ["docker", "compose"])
    rows = [
        _row("aisec-honeypot-wp", "honeypot-wordpress", status="Up 1 minute (healthy)"),
        _row("aisec-attacker", "attacker"),
        _row("aisec-rd-etl", "rd-etl-worker"),
        _row("aisec-dvwa", "target-dvwa"),
    ]
    monkeypatch.setattr(ops_monitor, "_run_compose_command", lambda base, *args: "\n".join(json.dumps(r) for r in rows))

    snapshot = ops_monitor.get_service_health_snapshot()

    assert snapshot["available"] is True
    assert any("logger" in issue for issue in snapshot["issues"])
    logger_row = next(service for service in snapshot["services"] if service["service"] == "logger")
    assert logger_row["status"] in {"critical", "warning"}


def test_get_runtime_log_feed_filters_and_tails(monkeypatch, tmp_path):
    siem_log = tmp_path / "defensestack.log"
    siem_log.write_text(
        "\n".join(
            [
                "2026-06-10 00:35:17.421 | DEBUG | mod:file:1 - background ok",
                "2026-06-10 00:35:28.232 | ERROR | mod:file:2 - wp-login failed",
            ]
        ),
        encoding="utf-8",
    )
    frontend_log = tmp_path / "frontend.err.log"
    frontend_log.write_text("2026-06-10 00:40:00.000 | INFO | ui:file:1 - render ok\n", encoding="utf-8")
    monkeypatch.setattr(
        ops_monitor,
        "_RUNTIME_LOG_SOURCES",
        {
            "siem": (siem_log,),
            "frontend": (frontend_log,),
        },
    )

    feed = ops_monitor.get_runtime_log_feed(limit=10, q="wp-login", source="siem")

    assert feed["count"] == 1
    assert feed["events"][0]["level"] == "ERROR"
    assert "wp-login failed" in feed["events"][0]["message"]
