"""A published figure must not travel with a sample size that is not its own.

The generation chain already guarantees that every number in `RESULTS.md` comes
from an artifact. It does not guarantee that a number is attached to the result
it belongs to, and those are different properties. The fifth external review
found the gap: a sentence introduced the offline timing separation "at n_ai /
n_scripted of 1319 / 12" while the table for the same result carried 1229 / 12.
Both numbers were real and both came from artifacts. 1319 agent sessions clear
the Hurst estimator's step floor; the classifier's [5, 90] band then removes 90
more, and 1229 is what the model is actually fitted on. The figures were sound
and the sentence was wrong, which is exactly the failure a provenance check
cannot see.

Two rules close it, and both are about the class rather than that occurrence.

First, a sample-size pair written in prose must be a pair some artifact record
actually carries together. Inventing 1319 / 12 fails this: no record holds those
two side by side. Second, an AUC that appears in more than one table must carry
the same sample size in each, so a result cannot acquire a second n by being
republished under another heading.
"""
from __future__ import annotations

import collections
import itertools
import json
import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
RESULTS = REPO_ROOT / "docs" / "results" / "RESULTS.md"
DATA_DIR = REPO_ROOT / "data"

# Keys that name how many observations something rests on. Deliberately not a
# catch-all over every integer in the artifacts: a permissive vocabulary would
# make the guard accept any pair of numbers that happened to co-occur, which is
# the same as having no guard. Bootstrap iteration counts and fold counts are
# excluded for that reason, since they are not sample sizes.
_N_KEYS_EXACT = frozenset({"n", "complete", "current_n", "sessions", "count"})


def _is_sample_size_key(key: str) -> bool:
    return (
        key in _N_KEYS_EXACT
        or key.startswith("n_")
        or key.endswith("_n")
        or key.startswith("total_")
    )


def _collect_pairs(node: object, out: set[tuple[int, int]]) -> None:
    """Every ordered pair of sample sizes recorded on one record.

    Pairs are formed inside a single dict and never across dicts, because the
    claim under test is "these two numbers describe the same measurement". Two
    counts from unrelated records do not.
    """
    if isinstance(node, dict):
        values = [
            value
            for key, value in node.items()
            if _is_sample_size_key(key)
            and isinstance(value, int)
            and not isinstance(value, bool)
        ]
        out.update(itertools.permutations(values, 2))
        out.update((value, value) for value in values)
        for value in node.values():
            _collect_pairs(value, out)
    elif isinstance(node, list):
        for value in node:
            _collect_pairs(value, out)


def _artifact_digest(path: Path) -> str:
    """The same truncated sha256 the generator writes into the provenance table."""
    import hashlib

    return hashlib.sha256(path.read_bytes()).hexdigest()[:16]


_PROVENANCE = re.compile(r"^\|\s*([\w./-]+\.json)\s*\|\s*sha256:([0-9a-f]{16})\s*\|", re.M)


def results_provenance(text: str) -> dict[str, str]:
    """filename -> the sha256:16 RESULTS.md claims produced it."""
    return {name: digest for name, digest in _PROVENANCE.findall(text)}


def on_the_generating_host(data_dir: Path, text: str) -> bool:
    """True only when EVERY artifact RESULTS.md lists is present and matches.

    A partial match is not enough and that is the whole point of this function.
    Several of the reports reproduce byte-identically from committed inputs on
    any host, so a handful of matching digests says nothing about whether the
    document and the artifacts are the same generation. Only when all of them
    match is the on-disk data the generation that produced this RESULTS.md, and
    only then can its prose be checked against them. On the deploy gate at least
    one prod-generated report differs, so this is False and the prose check
    skips instead of failing a correct document.
    """
    provenance = results_provenance(text)
    if not provenance:
        return False
    for name, expected in provenance.items():
        path = data_dir / name
        if not path.exists() or _artifact_digest(path) != expected:
            return False
    return True


def pairs_from_artifacts_matching_results(data_dir: Path, text: str) -> set[tuple[int, int]]:
    """Sample-size pairs, but only from artifacts that produced THIS RESULTS.md.

    The data directory is gitignored, so the deploy gate and any second host see
    a different generation of these files than the one the committed RESULTS.md
    was built from. Checking the document's prose against a mismatched artifact
    is how a correct sentence gets called a lie on the gate. Gate the check on
    the provenance table the generator already writes: an artifact contributes
    its pairs only when its bytes hash to the digest RESULTS.md recorded. On the
    authoring host every artifact matches and the check has full teeth; on any
    other host the matching set is empty and the caller skips.
    """
    provenance = results_provenance(text)
    pairs: set[tuple[int, int]] = set()
    for path in sorted(data_dir.rglob("*.json")):
        name = path.relative_to(data_dir).as_posix()
        expected = provenance.get(name) or provenance.get(path.name)
        if expected is None or _artifact_digest(path) != expected:
            continue
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        _collect_pairs(doc, pairs)
    return pairs


# A pair only counts as a sample-size claim when the prose says so. "27/34
# against 26/34" counts features, not sessions, and a rule that policed every
# slash in the document would fail on it for no reason.
_PROSE_PAIR = re.compile(
    r"\bn(?:_ai\s*/\s*n_scripted)?\b(?:\s+(?:of|is|=))?\s*(\d{1,6})\s*/\s*(\d{1,6})"
)


def prose_sample_size_pairs(text: str) -> list[tuple[int, int, int, str]]:
    """(line number, left, right, context) for every sample size stated in prose."""
    found: list[tuple[int, int, int, str]] = []
    for number, line in enumerate(text.splitlines(), 1):
        if line.startswith("|"):
            continue
        for match in _PROSE_PAIR.finditer(line):
            start = max(0, match.start() - 60)
            found.append(
                (
                    number,
                    int(match.group(1)),
                    int(match.group(2)),
                    line[start : match.end() + 20],
                )
            )
    return found


_AUC_CELL = re.compile(r"0\.\d{3,4}")
_PAIR_CELL = re.compile(r"(\d{1,6})\s*/\s*(\d{1,6})")


def table_auc_sample_sizes(text: str) -> dict[str, set[tuple[int, int]]]:
    """Sample sizes published beside each AUC, over every table in the document.

    Only rows carrying exactly one AUC and exactly one pair are read. A row with
    two of either is ambiguous about which belongs to which, and guessing would
    invent failures rather than find them.
    """
    seen: dict[str, set[tuple[int, int]]] = collections.defaultdict(set)
    for line in text.splitlines():
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        aucs = [cell for cell in cells if _AUC_CELL.fullmatch(cell)]
        pairs = [
            (int(match.group(1)), int(match.group(2)))
            for cell in cells
            if (match := _PAIR_CELL.fullmatch(cell))
        ]
        if len(aucs) == 1 and len(pairs) == 1:
            seen[aucs[0]].add(pairs[0])
    return dict(seen)


def _results_text() -> str:
    if not RESULTS.exists():
        pytest.skip("RESULTS.md absent on this host")
    return RESULTS.read_text(encoding="utf-8")


class TestThePublishedDocument:
    def test_every_sample_size_in_prose_is_carried_by_one_artifact_record(self):
        text = _results_text()
        if not DATA_DIR.exists():
            pytest.skip("source artifacts absent on this host")
        if not on_the_generating_host(DATA_DIR, text):
            pytest.skip(
                "the on-disk artifacts are not the generation that produced this "
                "RESULTS.md (some report's digest differs from its provenance "
                "line), so the document's prose can only be checked on the host "
                "that generated it, not on the deploy gate"
            )
        known = pairs_from_artifacts_matching_results(DATA_DIR, text)

        orphans = [
            (line, left, right, context)
            for line, left, right, context in prose_sample_size_pairs(text)
            if (left, right) not in known
        ]

        assert not orphans, (
            "prose states a sample size no artifact record carries together, "
            "which is how a real number gets attached to the wrong result:\n"
            + "\n".join(
                f"  RESULTS.md:{line} claims n {left}/{right} in: ...{context}..."
                for line, left, right, context in orphans
            )
        )

    def test_one_auc_carries_one_sample_size_across_every_table(self):
        text = _results_text()

        conflicts = {
            auc: sizes
            for auc, sizes in table_auc_sample_sizes(text).items()
            if len(sizes) > 1
        }

        assert not conflicts, (
            "the same AUC is published with more than one sample size:\n"
            + "\n".join(f"  AUC {auc}: {sorted(sizes)}" for auc, sizes in conflicts.items())
        )


class TestTheExtractorsThemselves:
    def test_the_historical_defect_is_caught(self):
        """The exact shape of the bug, against an artifact carrying the true n."""
        known = set()
        _collect_pairs({"timing_variance": {"n_ai": 1229, "n_scripted": 12}}, known)
        prose = "The offline timing separation is reported at n_ai / n_scripted of 1319 / 12."

        stated = prose_sample_size_pairs(prose)

        assert [(left, right) for _, left, right, _ in stated] == [(1319, 12)]
        assert (1319, 12) not in known
        assert (1229, 12) in known

    def test_the_corrected_sentence_passes(self):
        known = set()
        _collect_pairs({"timing_variance": {"n_ai": 1229, "n_scripted": 12}}, known)
        prose = "The offline timing separation is published at n_ai / n_scripted of 1229 / 12."

        stated = prose_sample_size_pairs(prose)

        assert all((left, right) in known for _, left, right, _ in stated)

    def test_a_feature_ratio_is_not_read_as_a_sample_size(self):
        prose = "on more of them (27/34 against 26/34): much of what reads as a model"

        assert prose_sample_size_pairs(prose) == []

    def test_a_pair_split_across_two_records_is_not_accepted(self):
        """The point of forming pairs per record rather than per file."""
        known = set()
        _collect_pairs(
            {"floor": {"complete": 1319}, "classifier": {"n_scripted": 12}}, known
        )

        assert (1319, 12) not in known

    def test_iteration_counts_are_not_treated_as_sample_sizes(self):
        known = set()
        _collect_pairs({"auc_ci": {"iterations": 2000, "folds": 5}}, known)

        assert known == set()

    def test_a_table_row_with_two_pairs_is_left_alone(self):
        text = "| set | 0.8608 | 1229 / 12 | 1229 / 24 |"

        assert table_auc_sample_sizes(text) == {}

    def test_two_tables_disagreeing_on_one_auc_is_reported(self):
        text = "\n".join(
            [
                "| Timing variance | 0.8608 | 1229 / 12 |",
                "| AI vs S0 | 0.8608 | 1319 / 12 |",
            ]
        )

        found = table_auc_sample_sizes(text)

        assert found["0.8608"] == {(1229, 12), (1319, 12)}


class TestTheProvenanceGate:
    """Rule 1 must only run where the artifacts produced the document.

    The data directory is gitignored, so the deploy gate sees prod-generated
    artifacts while RESULTS.md is the committed generation. Without the gate this
    guard fails on the VPS for a correct document; the first version of it did
    exactly that. These tests pin the gate so it cannot regress into either
    failure mode: a false red on a mismatched host, or a silent pass that never
    checks anything on the right one.
    """

    def _write(self, tmp_path, name, doc):
        path = tmp_path / name
        path.write_text(json.dumps(doc), encoding="utf-8")
        return path

    def _results_with(self, data_dir, name):
        digest = _artifact_digest(data_dir / name)
        return (
            "| Generated at | x |\n"
            f"| {name} | sha256:{digest} |\n"
            "The separation is published at n_ai / n_scripted of 1229 / 12.\n"
        )

    def test_a_matching_artifact_contributes_its_pairs(self, tmp_path):
        self._write(tmp_path, "pbq1_agency_report.json",
                    {"timing_variance": {"n_ai": 1229, "n_scripted": 12}})
        text = self._results_with(tmp_path, "pbq1_agency_report.json")

        pairs = pairs_from_artifacts_matching_results(tmp_path, text)

        assert (1229, 12) in pairs

    def test_a_drifted_artifact_is_ignored(self, tmp_path):
        """Same filename, different bytes than the provenance line: not counted."""
        path = self._write(tmp_path, "pbq1_agency_report.json",
                            {"timing_variance": {"n_ai": 1229, "n_scripted": 12}})
        text = self._results_with(tmp_path, "pbq1_agency_report.json")
        # The gate's copy differs, so its digest no longer matches the table.
        path.write_text(json.dumps({"timing_variance": {"n_ai": 1319, "n_scripted": 12}}),
                        encoding="utf-8")

        pairs = pairs_from_artifacts_matching_results(tmp_path, text)

        assert pairs == set(), (
            "an artifact whose bytes do not match the provenance digest must not "
            "contribute pairs, or the gate checks the wrong generation"
        )


class TestTheGeneratingHostGate:
    """on_the_generating_host is all-or-nothing on purpose."""

    def _emit(self, tmp_path, files):
        lines = ["| Generated at | x |"]
        for name, doc in files.items():
            (tmp_path / name).write_text(json.dumps(doc), encoding="utf-8")
            lines.append(f"| {name} | sha256:{_artifact_digest(tmp_path / name)} |")
        return "\n".join(lines) + "\n"

    def test_all_present_and_matching_is_the_generating_host(self, tmp_path):
        text = self._emit(tmp_path, {"a.json": {"n": 1}, "b.json": {"n": 2}})

        assert on_the_generating_host(tmp_path, text) is True

    def test_one_drifted_artifact_disqualifies_the_host(self, tmp_path):
        text = self._emit(tmp_path, {"a.json": {"n": 1}, "b.json": {"n": 2}})
        (tmp_path / "b.json").write_text(json.dumps({"n": 999}), encoding="utf-8")

        assert on_the_generating_host(tmp_path, text) is False, (
            "a single differing report means a different generation, which is the "
            "exact deploy-gate condition; a partial match must not pass"
        )

    def test_one_missing_artifact_disqualifies_the_host(self, tmp_path):
        text = self._emit(tmp_path, {"a.json": {"n": 1}, "b.json": {"n": 2}})
        (tmp_path / "b.json").unlink()

        assert on_the_generating_host(tmp_path, text) is False
