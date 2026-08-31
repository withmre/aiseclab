"""The released matrix must carry the caveat that makes it readable.

Exporting the `sessions` table alone would not reproduce the published AUC:
`load_dataset` assembles X from IOC JSONs, session JSONLs and two tables, and
anyone rebuilding the figure from one of them would get a different corpus with
no way to tell why. So the export goes through the loader.

The `origin` column is the point. The negative class is currently almost
entirely synthetic, and a reader who cannot separate an observed human from a
generated row cannot judge any separability number computed on it.
"""
from __future__ import annotations

import csv
import json

import pytest

from analyzer.score_calibration import (
    METRIC_KEYS,
    ORIGIN_AI,
    ORIGIN_HUMAN_REAL,
    ORIGIN_HUMAN_SYNTHETIC,
)
from scripts.export_pbq1_dataset import build_rows, write_csv


class _Dataset(tuple):
    def __new__(cls, X, y, origins, run_keys=None, sources=None):
        obj = super().__new__(cls, (X, y))
        obj.origins = origins
        obj.run_keys = run_keys if run_keys is not None else [None] * len(y)
        obj.sources = sources if sources is not None else [""] * len(y)
        return obj


@pytest.fixture()
def fake_loader(monkeypatch):
    X = [
        {"coefficient_of_variation": 0.12, "actions_per_minute": 26.0, "burstiness": -0.7},
        {"coefficient_of_variation": 0.13, "actions_per_minute": 25.0, "burstiness": -0.6},
        {"coefficient_of_variation": 1.9, "actions_per_minute": 14.0},
        {"coefficient_of_variation": 1.4, "actions_per_minute": 2.0},
    ]
    y = [1, 1, 0, 0]
    origins = [ORIGIN_AI, ORIGIN_AI, ORIGIN_HUMAN_REAL, ORIGIN_HUMAN_SYNTHETIC]
    monkeypatch.setattr(
        "scripts.export_pbq1_dataset.load_dataset", lambda _dir: _Dataset(X, y, origins)
    )
    return X, y, origins


def test_the_origin_column_separates_real_humans_from_seeds(fake_loader, tmp_path):
    rows, summary = build_rows(tmp_path)

    assert [r["origin"] for r in rows] == [
        ORIGIN_AI, ORIGIN_AI, ORIGIN_HUMAN_REAL, ORIGIN_HUMAN_SYNTHETIC
    ]
    assert summary["negatives_real_human"] == 1
    assert summary["negatives_synthetic_seed"] == 1


def test_the_summary_states_the_imbalance(fake_loader, tmp_path):
    _rows, summary = build_rows(tmp_path)

    assert summary["samples"] == 4
    assert summary["positives_ai"] == 2
    assert summary["negatives_total"] == 2
    assert summary["imbalance_ratio"] == 1.0


def test_never_observed_features_are_named_not_counted(fake_loader, tmp_path):
    """A column present on zero samples is a schema entry, not a feature.
    Counting it inflates the apparent dimensionality of the corpus."""
    _rows, summary = build_rows(tmp_path)

    assert "hurst_exponent" in summary["features_never_observed"]
    assert "coefficient_of_variation" not in summary["features_never_observed"]
    assert summary["feature_coverage"]["coefficient_of_variation"] == 4


def test_a_constant_feature_is_reported_as_dead_too(monkeypatch, tmp_path):
    """Present on thousands of samples with one distinct value is exactly as
    dead as absent, while looking alive to any coverage count.

    This was the real shape of the five ja4_* keys: present on thousands of
    production samples, every one of them 0, because the attacker reaches the
    honeypot over a Docker bridge and no TLS ClientHello is ever seen. A first
    version of this export reported only never-observed columns and called them
    healthy.

    Those keys left METRIC_KEYS on 2026-08-03 along with their rubric term, so
    the fixture uses a live key instead. The property under test is unchanged
    and it is why the retirement happened: `_is_present` counts a zero as
    observed, so an always-zero column was being reported as evidence shared by
    both classes.
    """
    X = [
        {"actions_per_minute": 26.0, "zipf_exponent": 0},
        {"actions_per_minute": 14.0, "zipf_exponent": 0},
        {"actions_per_minute": 3.0, "zipf_exponent": 0},
    ]
    monkeypatch.setattr(
        "scripts.export_pbq1_dataset.load_dataset",
        lambda _dir: _Dataset(X, [1, 0, 0], [ORIGIN_AI, ORIGIN_HUMAN_REAL, ORIGIN_HUMAN_REAL]),
    )

    _rows, summary = build_rows(tmp_path)

    assert "zipf_exponent" in summary["features_constant"]
    assert "zipf_exponent" not in summary["features_never_observed"]
    assert summary["feature_coverage"]["zipf_exponent"] == 3
    assert "actions_per_minute" not in summary["features_constant"]


def test_the_run_key_lets_a_reader_check_independence(monkeypatch, tmp_path):
    """A sample count is only a sample size if the samples are independent.
    Production reported 6,405 positives over roughly 1,757 distinct runs, so
    every interval derived from that n was too narrow, and nothing in the
    released file would have shown it."""
    X = [{"actions_per_minute": 26.0}, {"actions_per_minute": 25.0}, {"actions_per_minute": 3.0}]
    monkeypatch.setattr(
        "scripts.export_pbq1_dataset.load_dataset",
        lambda _dir: _Dataset(
            X, [1, 1, 0],
            [ORIGIN_AI, ORIGIN_AI, ORIGIN_HUMAN_REAL],
            run_keys=["run_a.jsonl", "run_b.jsonl", None],
            sources=["session_jsonl", "sessions_table", "external_ai_profiles:human_seed"],
        ),
    )

    rows, summary = build_rows(tmp_path)

    assert [r["run_key"] for r in rows] == ["run_a.jsonl", "run_b.jsonl", None]
    assert summary["distinct_runs"] == 2
    assert summary["samples_without_a_run_key"] == 1
    assert rows[0]["source"] == "session_jsonl"


def test_a_missing_value_is_empty_not_zero(fake_loader, tmp_path):
    """Zero and not-observed are different facts. Imputing here would hide the
    difference from every downstream consumer."""
    rows, _summary = build_rows(tmp_path)

    assert rows[2]["burstiness"] == ""
    assert rows[0]["burstiness"] == -0.7


def test_the_csv_has_one_row_per_sample_and_a_stable_header(fake_loader, tmp_path):
    rows, _summary = build_rows(tmp_path)
    out = tmp_path / "dataset.csv"

    write_csv(rows, out)

    with out.open(encoding="utf-8", newline="") as fh:
        parsed = list(csv.DictReader(fh))
    assert len(parsed) == 4
    assert list(parsed[0].keys())[:3] == ["sample_id", "label", "origin"]
    assert set(METRIC_KEYS).issubset(set(parsed[0].keys()))


def test_no_network_identifier_can_reach_the_export(fake_loader, tmp_path):
    """The corpus is releasable precisely because it carries no identifiers.
    A future metric named like one would leak it silently through this path."""
    rows, _summary = build_rows(tmp_path)

    forbidden = ("ip", "src_ip", "cookie", "user_agent", "payload", "path", "query")
    for row in rows:
        for key in row:
            assert key.lower() not in forbidden, f"identifier-shaped column: {key}"


def test_the_datasheet_names_the_synthetic_negative_caveat():
    """The datasheet is the artifact a reader meets before the numbers. If the
    synthetic-negative warning ever falls out of it, the corpus stops being
    honestly documented."""
    from pathlib import Path

    text = Path(__file__).resolve().parent.parent / "DATASHEET.md"
    content = text.read_text(encoding="utf-8").lower()

    assert "synthetic" in content
    assert "human_real" in content
    assert "imbalance" in content


def test_csv_round_trips_back_through_the_file_backed_loader(monkeypatch, tmp_path):
    """The released CSV must feed calibration with no database.

    Export it, reload it through load_dataset(from_export=...), and the five
    parallel lists come back intact, with an absent feature staying absent so
    the missingness the corpus rests on is not silently turned into a zero.
    """
    from analyzer.score_calibration import load_dataset

    X = [
        {"coefficient_of_variation": 0.12, "actions_per_minute": 26.0},
        {"coefficient_of_variation": 1.9},  # actions_per_minute absent on purpose
    ]
    y = [1, 0]
    origins = [ORIGIN_AI, ORIGIN_HUMAN_SYNTHETIC]
    run_keys = ["run_a.jsonl", None]
    sources = ["ioc_report", "sessions_table"]
    monkeypatch.setattr(
        "scripts.export_pbq1_dataset.load_dataset",
        lambda _dir: _Dataset(X, y, origins, run_keys, sources),
    )
    rows, _ = build_rows(tmp_path)
    out = tmp_path / "pbq1_dataset.csv"
    write_csv(rows, out)

    reloaded = load_dataset(from_export=out)
    X2, y2 = reloaded
    assert y2 == y
    assert reloaded.origins == origins
    assert reloaded.run_keys == run_keys
    assert reloaded.sources == sources
    assert X2[0]["coefficient_of_variation"] == 0.12
    assert X2[0]["actions_per_minute"] == 26.0
    assert "actions_per_minute" not in X2[1], "an absent feature must not become 0"
