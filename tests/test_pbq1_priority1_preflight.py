from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from scripts import pbq1_priority1_preflight as preflight


def test_preflight_reports_missing_ai_without_real_human_sessions(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(
        preflight,
        "calibration",
        SimpleNamespace(
            MIN_SAMPLES_PER_CLASS=15,
            load_dataset=lambda _sessions_dir: ([{} for _ in range(31)], [0] * 20 + [1] * 11),
            _human_source_counts=lambda: {"human_seed": 20},
        ),
    )
    monkeypatch.setattr(preflight, "_db_counts", lambda _query: {})

    report = preflight.build_readiness(tmp_path)

    assert report["status"] == "insufficient_data"
    assert report["samples"]["human"] == 20
    assert report["samples"]["ai"] == 11
    assert report["samples"]["missing_human"] == 0
    assert report["samples"]["missing_ai"] == 4
    assert any(action.startswith("collect_ai_baseline:") for action in report["next_actions"])


def test_preflight_can_refresh_calibration_when_requested(tmp_path: Path, monkeypatch):
    calls = []

    monkeypatch.setattr(preflight, "_db_counts", lambda _query: {})

    def _fake_run_calibration(sessions_dir: Path, out_path: Path):
        calls.append((sessions_dir, out_path))
        return {"meta": {"calibration_skipped": False}}

    monkeypatch.setattr(
        preflight,
        "calibration",
        SimpleNamespace(
            MIN_SAMPLES_PER_CLASS=15,
            load_dataset=lambda _sessions_dir: ([{} for _ in range(35)], [0] * 20 + [1] * 15),
            _human_source_counts=lambda: {"human_seed": 20},
            run_calibration=_fake_run_calibration,
            OUTPUT_PATH=tmp_path / "report.json",
        ),
    )

    report = preflight.build_readiness(tmp_path, refresh_calibration=True)

    assert report["status"] == "ready_for_candidate"
    assert report["calibration_refreshed"] is True
    assert report["calibration_skipped"] is False
    assert calls == [(tmp_path, tmp_path / "report.json")]


class _Dataset(tuple):
    """Stand-in for calibration.LabeledDataset: unpacks as X, y plus .origins."""

    def __new__(cls, x, y, origins):
        obj = super().__new__(cls, (x, y))
        obj.origins = origins
        return obj


def _calibration_stub(n_real: int, n_synthetic: int, n_ai: int):
    y = [0] * (n_real + n_synthetic) + [1] * n_ai
    origins = (
        ["human_real"] * n_real + ["human_synthetic"] * n_synthetic + ["ai"] * n_ai
    )
    return SimpleNamespace(
        MIN_SAMPLES_PER_CLASS=15,
        ORIGIN_HUMAN_SYNTHETIC="human_synthetic",
        ORIGIN_HUMAN_REAL="human_real",
        load_dataset=lambda _d: _Dataset([{} for _ in y], y, origins),
        _human_source_counts=lambda: {
            "human_real": n_real,
            "human_seed": n_synthetic,
        },
    )


def test_synthetic_seeds_alone_are_not_ready_for_a_candidate(tmp_path: Path, monkeypatch):
    """20 seeds cleared MIN_SAMPLES_PER_CLASS and reported ready_for_candidate
    while run_calibration refused the same dataset as synthetic_negatives_only.
    Two surfaces contradicting each other on one dataset is worse than either
    being wrong alone."""
    monkeypatch.setattr(preflight, "calibration", _calibration_stub(0, 20, 40))
    monkeypatch.setattr(preflight, "_db_counts", lambda _query: {})

    report = preflight.build_readiness(tmp_path)

    assert report["status"] == "synthetic_negatives_only"
    assert report["samples"]["human_real"] == 0
    assert report["samples"]["human_synthetic"] == 20
    assert report["samples"]["missing_human_real"] == 15
    assert any(a.startswith("collect_real_human_sessions:") for a in report["next_actions"])


def test_real_human_sessions_reach_ready_for_candidate(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(preflight, "calibration", _calibration_stub(15, 5, 40))
    monkeypatch.setattr(preflight, "_db_counts", lambda _query: {})

    report = preflight.build_readiness(tmp_path)

    assert report["status"] == "ready_for_candidate"
    assert report["samples"]["human_real"] == 15
    assert report["samples"]["missing_human_real"] == 0
