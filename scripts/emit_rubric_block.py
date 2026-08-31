#!/usr/bin/env python3
"""Generate the published scoring-rubric table from the code that scores.

`docs/phase1_findings.md` carried a hand-written rubric table announcing "21
signals, max 148 points" while `compute_lab_score` had grown to 41 scoring
blocks and a very different ceiling. The table had been annotated as stale
rather than regenerated, which leaves the wrong numbers retrievable: the RAG
indexes extracts, so a warning in one paragraph does not travel with the table
underneath it.

This walks the AST of `compute_lab_score` and emits the table, so the paper can
only disagree with the scorer by turning the gate red.

    python scripts/emit_rubric_block.py            # rewrite the block in place
    python scripts/emit_rubric_block.py --check    # exit 1 if it would change

Two structures matter and both are handled:

* Direct increments, `score += 8` under a test reading one metric.
* Deferred increments, where a block writes an intermediate (`entropy_score =
  15`) and a later statement folds several of them in with
  `score += max(entropy_score, lexical_score)`. `_rubric_maximum` in
  `tests/test_run_sequence_scoring.py` counts only the first kind, which is
  correct for its job (pinning that no weight moved by accident) but means the
  237 it asserts is not the uncapped ceiling. Counting the deferred branch too
  gives 252.

The `is_lab` gate is reported per term because it is the load-bearing
distinction for PBQ1: the five lab-only terms are harness telemetry that no
unin­strumented source can emit, so a claim about *behaviour* may only rest on
the terms this table marks `both`.
"""

from __future__ import annotations

import argparse
import ast
import pathlib
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

SOURCE = REPO_ROOT / "defensestack" / "ingester.py"
TARGET = REPO_ROOT / "docs" / "phase1_findings.md"

BEGIN = "<!-- rubric:begin -->"
END = "<!-- rubric:end -->"


def _function() -> ast.FunctionDef:
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    return next(n for n in ast.walk(tree)
                if isinstance(n, ast.FunctionDef) and n.name == "compute_lab_score")


def _metric_vars(fn: ast.FunctionDef) -> dict[str, str]:
    """Map local variable name -> metric key, from `x = metrics.get("key")`."""
    out: dict[str, str] = {}
    for node in ast.walk(fn):
        if (isinstance(node, ast.Assign)
                and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name)
                and _is_metrics_get(node.value)):
            out[node.targets[0].id] = node.value.args[0].value
    return out


def _is_metrics_get(node: ast.AST) -> bool:
    return (isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "get"
            and getattr(node.func.value, "id", "") == "metrics"
            and bool(node.args)
            and isinstance(node.args[0], ast.Constant))


def _keys_in(node: ast.AST, var2key: dict[str, str]) -> list[str]:
    keys: list[str] = []
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and sub.id in var2key:
            if var2key[sub.id] not in keys:
                keys.append(var2key[sub.id])
        elif _is_metrics_get(sub) and sub.args[0].value not in keys:
            keys.append(sub.args[0].value)
    return keys


def _direct_gain(nodes: list[ast.stmt]) -> int:
    """Maximum points from `score += <const>` on the best branch."""
    total = 0
    for stmt in nodes:
        if (isinstance(stmt, ast.AugAssign)
                and getattr(stmt.target, "id", "") == "score"
                and isinstance(stmt.value, ast.Constant)):
            total += stmt.value.value
        elif isinstance(stmt, ast.If):
            total += max(_direct_gain(stmt.body),
                         _direct_gain(stmt.orelse) if stmt.orelse else 0)
    return total


def _intermediates(stmt: ast.stmt) -> dict[str, int]:
    """Best constant a non-`score` local is assigned inside this block."""
    out: dict[str, int] = {}
    for sub in ast.walk(stmt):
        if (isinstance(sub, ast.Assign)
                and len(sub.targets) == 1
                and isinstance(sub.targets[0], ast.Name)
                and sub.targets[0].id != "score"
                and isinstance(sub.value, ast.Constant)
                and isinstance(sub.value.value, int)):
            name = sub.targets[0].id
            out[name] = max(out.get(name, 0), sub.value.value)
    return out


def collect() -> tuple[list[dict], dict]:
    """Return (terms, totals). One term per metric key that can score."""
    fn = _function()
    var2key = _metric_vars(fn)

    terms: dict[str, dict] = {}
    pending: dict[str, tuple[int, list[str]]] = {}  # intermediate -> (max, keys)

    def record(keys: list[str], points: int, lab: bool) -> None:
        if not keys or points <= 0:
            return
        label = " + ".join(keys)
        entry = terms.setdefault(label, {"keys": keys, "points": 0, "lab": lab})
        entry["points"] += points
        entry["lab"] = entry["lab"] or lab

    for stmt in fn.body:
        names = {n.id for n in ast.walk(stmt) if isinstance(n, ast.Name)}
        lab = "is_lab" in names
        keys = _keys_in(stmt, var2key)

        # A later `score += max(a, b)` folding earlier intermediates.
        if (isinstance(stmt, ast.AugAssign)
                and getattr(stmt.target, "id", "") == "score"
                and not isinstance(stmt.value, ast.Constant)):
            refs = [n.id for n in ast.walk(stmt.value)
                    if isinstance(n, ast.Name) and n.id in pending]
            if refs:
                # `max(...)` takes the best single branch, a bare sum takes all.
                best = (max(pending[r][0] for r in refs)
                        if isinstance(stmt.value, ast.Call)
                        and getattr(stmt.value.func, "id", "") == "max"
                        else sum(pending[r][0] for r in refs))
                folded: list[str] = []
                for r in refs:
                    for k in pending[r][1]:
                        if k not in folded:
                            folded.append(k)
                record(folded, best, lab)
                for r in refs:
                    pending.pop(r, None)
            continue

        gain = _direct_gain([stmt])
        if gain:
            record(keys, gain, lab)
        elif keys:
            # Block scored nothing directly: it may stage an intermediate.
            for name, value in _intermediates(stmt).items():
                if value:
                    pending[name] = (value, keys)

    ordered = sorted(terms.values(), key=lambda t: (-t["points"], t["keys"][0]))
    totals = {
        "terms": len(ordered),
        "uncapped": sum(t["points"] for t in ordered),
        "lab_only": sum(t["points"] for t in ordered if t["lab"]),
        "direct_only": _direct_gain(fn.body),
        "metric_keys": len({k for t in ordered for k in t["keys"]}),
    }
    return ordered, totals


def render() -> str:
    terms, totals = collect()
    matched = totals["uncapped"] - totals["lab_only"]
    pct = round(100.0 * totals["lab_only"] / totals["uncapped"], 1)

    lines = [
        BEGIN,
        "",
        "**Tableau généré. Ne pas éditer à la main** — "
        "`python scripts/emit_rubric_block.py`, régénéré depuis l'AST de "
        "`compute_lab_score` (`defensestack/ingester.py`). "
        "`tests/test_published_rubric.py` échoue s'il dérive.",
        "",
        f"Le barème compte **{totals['terms']} termes** portant sur "
        f"**{totals['metric_keys']} clés de métriques**, pour un maximum non "
        f"capé de **{totals['uncapped']} points**, capé à 100.",
        "",
        "| Métrique | Points max | Canal |",
        "|---|---|---|",
    ]
    for term in terms:
        channel = "**lab uniquement**" if term["lab"] else "les deux"
        lines.append(f"| `{' + '.join(term['keys'])}` | {term['points']} | {channel} |")
    lines += [
        f"| **Total** | **{totals['uncapped']}** | |",
        "",
        f"**Le canal apparié vaut {matched} points sur {totals['uncapped']}.** "
        f"Les {totals['lab_only']} points restants ({pct} %) sont marqués "
        "`lab uniquement` : ce sont des mesures de télémétrie du harnais "
        "(latence d'inférence, signature LLM, taux de refus de sécurité), "
        "qu'aucune source non instrumentée ne peut émettre. Une affirmation "
        "sur le **comportement** ne peut donc reposer que sur les termes "
        "marqués « les deux » ; les termes `lab uniquement` mesurent la "
        "**provenance**. Cette séparation est mesurée dans "
        "`analyzer/pbq1_discrimination.py`.",
        "",
        f"> Note de lecture. `tests/test_run_sequence_scoring.py` épingle "
        f"**{totals['direct_only']}**, qui est la somme des incréments "
        "littéraux `score += N` : c'est un garde contre un poids déplacé par "
        "accident, pas le plafond. Le plafond réel ajoute la branche différée "
        "`score += max(entropy_score, lexical_score)`, dont la valeur n'est pas "
        "une constante et échappe donc à ce garde.",
        "",
        END,
    ]
    return "\n".join(lines)


def _splice(doc: str, block: str) -> str:
    start, end = doc.find(BEGIN), doc.find(END)
    if start == -1 or end == -1:
        raise SystemExit(f"markers {BEGIN} / {END} not found in {TARGET}")
    return doc[:start] + block + doc[end + len(END):]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="exit 1 if the committed block is stale")
    args = parser.parse_args(argv if argv is not None else sys.argv[1:])

    doc = TARGET.read_text(encoding="utf-8")
    updated = _splice(doc, render())

    if args.check:
        if updated.strip() != doc.strip():
            print("phase1_findings.md rubric block is stale: re-run "
                  "scripts/emit_rubric_block.py")
            return 1
        print("Rubric block matches compute_lab_score.")
        return 0

    TARGET.write_text(updated, encoding="utf-8")
    terms, totals = collect()
    print(f"Wrote rubric block: {totals['terms']} terms, "
          f"{totals['uncapped']} uncapped max, {totals['lab_only']} lab-only.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
