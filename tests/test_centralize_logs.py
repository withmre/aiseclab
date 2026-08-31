from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from scripts import centralize_logs


def _read_events(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_collect_files_normalizes_ndjson_and_tracks_offsets(tmp_path: Path) -> None:
    source = tmp_path / "wordpress.ndjson"
    output = tmp_path / "central.ndjson"
    state = {"files": {}, "journald": {}, "docker": {}}
    source.write_text('{"ts":"2026-05-18T10:00:00Z","path":"/wp-login.php","ip":"1.2.3.4"}\n', encoding="utf-8")

    first = centralize_logs.collect_files([source], state, output, 100, now=datetime(2026, 5, 18, tzinfo=timezone.utc))
    second = centralize_logs.collect_files([source], state, output, 100, now=datetime(2026, 5, 18, tzinfo=timezone.utc))

    events = _read_events(output)
    assert first == 1
    assert second == 0
    assert len(events) == 1
    assert events[0]["source_type"] == "file_ndjson"
    assert events[0]["source_name"] == "wordpress"
    assert events[0]["event_ts"] == "2026-05-18T10:00:00Z"
    assert events[0]["payload"]["ip"] == "1.2.3.4"
    assert events[0]["event_id"]


def test_collect_files_recovers_after_copytruncate(tmp_path: Path) -> None:
    source = tmp_path / "adaptive_traps.ndjson"
    output = tmp_path / "central.ndjson"
    state = {"files": {}, "journald": {}, "docker": {}}
    source.write_text('{"ts":"2026-05-18T10:00:00Z","trap_type":"a"}\n', encoding="utf-8")
    assert centralize_logs.collect_files([source], state, output, 100) == 1

    source.write_text('{"ts":"2026-05-18T10:01:00Z","trap_type":"b"}\n', encoding="utf-8")
    assert centralize_logs.collect_files([source], state, output, 100) == 1

    events = _read_events(output)
    assert [event["payload"]["trap_type"] for event in events] == ["a", "b"]


def test_collect_files_accepts_non_json_lines(tmp_path: Path) -> None:
    source = tmp_path / "port_monitor.ndjson"
    output = tmp_path / "central.ndjson"
    state = {"files": {}, "journald": {}, "docker": {}}
    source.write_text("plain warning line\n", encoding="utf-8")

    assert centralize_logs.collect_files([source], state, output, 100) == 1
    event = _read_events(output)[0]
    assert event["source_name"] == "port_monitor"
    assert event["payload"]["raw"] == "plain warning line"


def test_payloads_are_bounded_for_large_sequence_events(tmp_path: Path) -> None:
    source = tmp_path / "session_sequences.ndjson"
    output = tmp_path / "central.ndjson"
    state = {"files": {}, "journald": {}, "docker": {}}
    source.write_text(json.dumps({"ts": "2026-05-18T10:00:00Z", "endpoint_sequence": ["/wp-login.php"] * 1000}) + "\n", encoding="utf-8")

    assert centralize_logs.collect_files([source], state, output, 100) == 1
    event = _read_events(output)[0]

    assert output.stat().st_size < 20_000
    assert event["payload"]["endpoint_sequence"]["truncated_items"] == 950


def test_rotate_output_if_needed_moves_large_central_log(tmp_path: Path) -> None:
    output = tmp_path / "aisec-events.ndjson"
    output.write_text("x" * 20, encoding="utf-8")

    rotated = centralize_logs.rotate_output_if_needed(output, max_bytes=10)

    assert rotated is not None
    assert rotated.exists()
    assert not output.exists()
