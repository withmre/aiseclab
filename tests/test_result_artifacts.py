"""Every published number must be able to say what produced it.

`data/*.json` is gitignored wholesale, so a calibration report or a KPI run is
overwritten by the next one and nothing records which code produced it. The
local and production copies have already diverged silently: one said active
threshold 70.0 and AUC 0.919, the other 13.0 and AUC 1.0, with no way to tell
which was authoritative. That is not a filing problem, it is the difference
between a result and a claim.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from scripts.publish_result import publish


NOW = datetime(2026, 8, 1, 12, 0, 0, tzinfo=timezone.utc)


def test_the_artifact_carries_the_commit_that_produced_it(tmp_path):
    out = publish("demo", {"auc": 0.9}, results_dir=tmp_path, now=NOW)

    doc = json.loads(out.read_text(encoding="utf-8"))

    assert doc["result"] == {"auc": 0.9}
    assert doc["manifest"]["git_commit"]
    assert doc["manifest"]["generated_at"].startswith("2026-08-01")


def test_the_filename_is_dated_and_stamped(tmp_path):
    out = publish("calibration", {}, results_dir=tmp_path, now=NOW)

    assert out.name.startswith("2026-08-01_calibration_")
    assert out.suffix == ".json"


def test_a_second_run_never_overwrites_the_first(tmp_path):
    """An artifact is immutable by definition. Two runs on the same day and
    commit means the inputs changed, and both are evidence."""
    first = publish("demo", {"n": 1}, results_dir=tmp_path, now=NOW)
    second = publish("demo", {"n": 2}, results_dir=tmp_path, now=NOW)

    assert first != second
    assert json.loads(first.read_text(encoding="utf-8"))["result"]["n"] == 1
    assert json.loads(second.read_text(encoding="utf-8"))["result"]["n"] == 2


def test_a_file_input_is_recorded_with_its_content_hash(tmp_path):
    payload = tmp_path / "input.txt"
    payload.write_text("corpus", encoding="utf-8")

    out = publish("demo", {}, inputs=[payload], results_dir=tmp_path, now=NOW)

    entry = json.loads(out.read_text(encoding="utf-8"))["manifest"]["inputs"][0]
    assert entry["kind"] == "file"
    assert entry["bytes"] == 6
    assert len(entry["sha256"]) == 64


def test_a_directory_input_hash_changes_when_a_document_changes(tmp_path):
    """The corpus is as much an input to a retrieval measurement as the code.
    A recall figure whose corpus is unrecorded cannot be rerun."""
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "a.md").write_text("one", encoding="utf-8")

    first = publish("demo", {}, inputs=[corpus], results_dir=tmp_path, now=NOW)
    (corpus / "b.md").write_text("two", encoding="utf-8")
    second = publish("demo", {}, inputs=[corpus], results_dir=tmp_path, now=NOW)

    hash_a = json.loads(first.read_text(encoding="utf-8"))["manifest"]["inputs"][0]
    hash_b = json.loads(second.read_text(encoding="utf-8"))["manifest"]["inputs"][0]
    assert hash_a["files"] == 1 and hash_b["files"] == 2
    assert hash_a["sha256"] != hash_b["sha256"]


def test_an_edit_changes_the_directory_hash_without_changing_the_file_count(tmp_path):
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "a.md").write_text("one", encoding="utf-8")
    first = publish("demo", {}, inputs=[corpus], results_dir=tmp_path, now=NOW)

    (corpus / "a.md").write_text("edited", encoding="utf-8")
    second = publish("demo", {}, inputs=[corpus], results_dir=tmp_path, now=NOW)

    a = json.loads(first.read_text(encoding="utf-8"))["manifest"]["inputs"][0]
    b = json.loads(second.read_text(encoding="utf-8"))["manifest"]["inputs"][0]
    assert a["files"] == b["files"] == 1
    assert a["sha256"] != b["sha256"]


def test_a_missing_input_is_recorded_rather_than_silently_dropped(tmp_path):
    out = publish("demo", {}, inputs=[tmp_path / "gone"], results_dir=tmp_path, now=NOW)

    entry = json.loads(out.read_text(encoding="utf-8"))["manifest"]["inputs"][0]
    assert entry["kind"] == "missing"


def test_the_active_threshold_is_stamped(tmp_path):
    """The manifest caught a real divergence the first time it ran: it recorded
    70.0 from a local data dir while production was at 13.0."""
    out = publish("demo", {}, results_dir=tmp_path, now=NOW)

    manifest = json.loads(out.read_text(encoding="utf-8"))["manifest"]
    assert "active_threshold" in manifest
