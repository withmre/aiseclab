"""SOC investigation-depth scoring (PBQ2).

The existing PBQ2 KPIs (FN, FP, MTTT, kappa) grade only the final verdict. The
2026 SOC-agent literature (investigation-completeness benchmarks) grades the
*process*: did the agent ground its verdict in a playbook, enrich with threat
intelligence, cite concrete evidence, and commit rather than defer.

This module derives a per-decision investigation-depth score from fields the
agent already records in `soc_decisions`, so it needs no separately-labeled
"gold investigation" set. Each dimension is a 0/1 signal; the depth score is
their weighted mean in [0, 1].

Dimensions:
  * sop_grounded      the triage retrieved a RAG SOP with usable relevance, or
                      cited a playbook that exists under 09_SOC_Playbooks/
  * cti_enriched      threat-intel enrichment was attached (abuse/country/blocklist)
  * reasoning_substantive  the rationale is more than a stub
  * evidence_cited    the rationale references concrete alert evidence (uri, ip, code)
  * confidence_stated the agent produced a usable confidence
  * verdict_committed the agent decided rather than escalating to a human
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Dict, FrozenSet, List, Mapping, Sequence

# Weights sum to 1.0. Grounding and evidence matter most for a defensible
# investigation; committing a verdict is worth the least since deferral can be
# the correct action on genuinely ambiguous alerts.
_WEIGHTS = {
    "sop_grounded": 0.25,
    "cti_enriched": 0.20,
    "reasoning_substantive": 0.20,
    "evidence_cited": 0.20,
    "confidence_stated": 0.05,
    "verdict_committed": 0.10,
}

_MIN_REASONING_CHARS = 80
_MIN_RAG_RELEVANCE = 0.15
_COMMITTED_STATUSES = {"True_Positive", "False_Positive"}

# A citation only grounds a triage if it names a playbook that actually exists.
# Same directory the RAG agent indexes as SOPs (analyzer/rag_agent.PLAYBOOKS_PATH),
# resolved locally so this module stays free of the RAG runtime dependencies.
_PLAYBOOKS_PATH = Path(__file__).resolve().parents[1] / "docs" / "rd_ia" / "09_SOC_Playbooks"

# Concrete-evidence cues: IPv4, an HTTP path, an HTTP status code, or a CVE.
_IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_PATH = re.compile(r"/[A-Za-z0-9_\-./]{2,}")
_STATUS = re.compile(r"\b(?:200|301|302|400|401|403|404|405|429|500|502|503)\b")
_CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)


def _as_float(value: object, default: float = 0.0) -> float:
    try:
        if value is None:
            return default
        return float(value)
    except (TypeError, ValueError):
        return default


def _truthy_text(value: object) -> bool:
    return isinstance(value, str) and value.strip() not in ("", "none", "null", "n/a")


@lru_cache(maxsize=1)
def _known_playbooks() -> FrozenSet[str]:
    """Lowercased stems of the SOC playbooks, listed once per process.

    Depth scoring runs over thousands of decisions; the directory holds ~20
    files and never changes while the process lives, so one listing is enough.
    """
    try:
        return frozenset(p.stem.lower() for p in _PLAYBOOKS_PATH.glob("*.md"))
    except OSError:
        return frozenset()


def _parse_sop_refs(value: object) -> List[str]:
    """Normalise the stored `sop_refs` column into a list of citation strings.

    `database.record_soc_decision` writes `json.dumps(refs or [])`, so an agent
    that cited nothing leaves the *string* `"[]"` in the column, which is why
    this must parse rather than test for emptiness. Handles the shapes actually
    present: a JSON list, a bare (non-JSON) name, NULL, and malformed JSON.
    Never raises: an unreadable value is simply no citation.
    """
    if isinstance(value, (list, tuple)):
        items: Sequence[object] = value
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            return []
        if text[0] in "[{":
            try:
                parsed = json.loads(text)
            except (ValueError, TypeError):
                return []
            if isinstance(parsed, list):
                items = parsed
            elif isinstance(parsed, str):
                items = [parsed]
            else:
                return []
        else:
            items = [text]
    else:
        return []
    return [i.strip() for i in items if isinstance(i, str) and i.strip()]


def _resolves_to_playbook(ref: str) -> bool:
    """True when a citation names a real file under `09_SOC_Playbooks/`.

    Tolerant of the harmless variations the LLM produces: a directory prefix
    (`09_SOC_Playbooks/SOP_SQLi.md`), a missing `.md`, wrapping backticks or
    quotes, and any casing. Deliberately not fuzzy: `SOP_XS` is a hallucinated
    name, not shorthand for `SOP_XSS`, and must not score.
    """
    name = ref.strip().strip("`'\"").strip().replace("\\", "/").rsplit("/", 1)[-1]
    if not name:
        return False
    stem = name[:-3] if name.lower().endswith(".md") else name
    return stem.lower() in _known_playbooks()


def _dimension_flags(decision: Mapping[str, object]) -> Dict[str, int]:
    """Compute the 0/1 dimension flags for a single soc_decisions row."""
    reasoning = decision.get("reasoning")
    reasoning_text = reasoning if isinstance(reasoning, str) else ""

    sop_grounded = int(
        (
            _truthy_text(decision.get("rag_top_sop"))
            and _as_float(decision.get("rag_relevance")) >= _MIN_RAG_RELEVANCE
        )
        or any(_resolves_to_playbook(r) for r in _parse_sop_refs(decision.get("sop_refs")))
    )

    cti_enriched = int(
        decision.get("cti_abuse_score") is not None
        or _truthy_text(decision.get("cti_country"))
        or (_as_float(decision.get("cti_blocklist_hits")) > 0)
    )

    reasoning_substantive = int(len(reasoning_text.strip()) >= _MIN_REASONING_CHARS)

    evidence_cited = int(
        bool(
            _IPV4.search(reasoning_text)
            or _PATH.search(reasoning_text)
            or _STATUS.search(reasoning_text)
            or _CVE.search(reasoning_text)
        )
    )

    confidence_stated = int(_as_float(decision.get("confidence")) > 0.0)

    status = decision.get("status")
    verdict_committed = int(isinstance(status, str) and status in _COMMITTED_STATUSES)

    return {
        "sop_grounded": sop_grounded,
        "cti_enriched": cti_enriched,
        "reasoning_substantive": reasoning_substantive,
        "evidence_cited": evidence_cited,
        "confidence_stated": confidence_stated,
        "verdict_committed": verdict_committed,
    }


def investigation_depth_score(decision: Mapping[str, object]) -> float:
    """Weighted investigation-depth score in [0, 1] for one decision."""
    flags = _dimension_flags(decision)
    return round(sum(_WEIGHTS[k] * flags[k] for k in _WEIGHTS), 6)


def aggregate_investigation_depth(
    decisions: Sequence[Mapping[str, object]]
) -> Dict[str, object]:
    """Aggregate depth over many decisions for a JSON report.

    Returns the mean overall depth, per-dimension coverage (fraction of
    decisions satisfying each dimension) and the sample size.
    """
    n = len(decisions)
    if n == 0:
        return {
            "n": 0,
            "mean_depth": 0.0,
            "dimension_coverage": {k: 0.0 for k in _WEIGHTS},
        }
    per_dim = {k: 0 for k in _WEIGHTS}
    total_depth = 0.0
    for d in decisions:
        flags = _dimension_flags(d)
        for k in _WEIGHTS:
            per_dim[k] += flags[k]
        total_depth += sum(_WEIGHTS[k] * flags[k] for k in _WEIGHTS)
    return {
        "n": n,
        "mean_depth": round(total_depth / n, 6),
        "dimension_coverage": {k: round(per_dim[k] / n, 6) for k in _WEIGHTS},
    }
