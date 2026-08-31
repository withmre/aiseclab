#!/usr/bin/env python3
"""Measure whether the SOC agent's retrieval actually finds the right playbook.

The project publishes "LLM + RAG triage" as a headline capability and has never
measured retrieval. Production says what that silence was hiding: 47 of 3,593
LLM-path decisions cited a real SOP, so the agent was grounding itself on its
own past verdicts 98.7% of the time.

This script answers one question with a number: given a query an analyst would
actually type for a given playbook, does that playbook come back in the top 3?

Usage (from the repo root):
    python -m scripts.rag_retrieval_eval
    python -m scripts.rag_retrieval_eval --out results/rag_retrieval_<date>.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from analyzer.rag_agent import get_rag  # noqa: E402
from project_paths import DATA_DIR  # noqa: E402


# Queries are phrased the way an alert reaches triage: a technique name, a URI
# fragment, a payload shape. Deliberately NOT the playbook's own title, which
# would measure string matching rather than retrieval.
#
# `accept` lists every playbook that is a correct answer, because several
# topics legitimately have more than one. A scanner query is answered by
# SOP_Nuclei, SOP_Scanners_Legitimes or SOP_Recon_Passive; grading it against a
# single expected file would score a correct retrieval as a miss.
PROBES: list[dict[str, Any]] = [
    {"topic": "sqli", "accept": ["sqli"], "queries": [
        "union select 1,2,3 from users",
        "' OR '1'='1 in the login form",
        "sleep(5) in a query string parameter",
    ]},
    {"topic": "xss", "accept": ["xss"], "queries": [
        "<script>alert(1)</script> reflected in the response",
        "javascript: URI in a search parameter",
        "onerror handler injected into an img tag",
    ]},
    {"topic": "lfi", "accept": ["lfi", "pathtraversal"], "queries": [
        "../../../../etc/passwd in a file parameter",
        "php://filter wrapper on an include",
        "directory traversal to read a config file",
    ]},
    {"topic": "rce", "accept": ["rce", "commandinjection", "webshell"], "queries": [
        "semicolon then whoami in a command parameter",
        "reverse shell to an external host",
        "base64 encoded powershell in a POST body",
    ]},
    {"topic": "brute", "accept": ["bruteforce"], "queries": [
        "hundreds of failed logins from one address",
        "credential stuffing against wp-login",
        "password spraying across many accounts",
    ]},
    {"topic": "scan", "accept": ["nuclei", "scanners", "recon"], "queries": [
        "nuclei user agent enumerating known paths",
        "sequential requests to admin directories",
        "port sweep followed by service probes",
    ]},
    {"topic": "csrf", "accept": ["csrf"], "queries": [
        "state changing POST with no anti-forgery token",
        "cross site request from an unrelated origin",
    ]},
    {"topic": "xxe", "accept": ["xxe"], "queries": [
        "DOCTYPE with a SYSTEM entity in an XML upload",
        "external entity referencing a local file",
    ]},
    {"topic": "ssti", "accept": ["ssti"], "queries": [
        "{{7*7}} rendered in a template parameter",
        "jinja expression injected into a name field",
    ]},
    {"topic": "deserial", "accept": ["deserialization"], "queries": [
        "pickled object in a cookie value",
        "java serialized payload in a request body",
    ]},
    {"topic": "ssrf", "accept": ["ssrf"], "queries": [
        "request to 169.254.169.254 metadata endpoint",
        "url parameter pointing at an internal address",
    ]},
    {"topic": "idor", "accept": ["idor"], "queries": [
        "incrementing a numeric id to read another account",
        "object reference changed in a profile request",
    ]},
    {"topic": "session", "accept": ["sessionhijack"], "queries": [
        "stolen session cookie replayed from a new address",
        "session fixation before authentication",
    ]},
    {"topic": "ai_agent", "accept": ["ai_pentest"], "queries": [
        "perfectly regular request intervals across many endpoints",
        "autonomous agent working through an attack chain",
    ]},
]

TOP_K = 3


def _matches(hit: dict[str, Any], accept: list[str]) -> bool:
    """A hit counts when any acceptable playbook name appears in its path.

    Matching on the path rather than the text keeps this honest: the text is
    what retrieval scored, so grading the match on it too would be circular.
    """
    haystack = f"{hit.get('path', '')} {hit.get('doc_id', '')}".lower()
    return any(name.lower() in haystack for name in accept)


def evaluate(top_k: int = TOP_K) -> dict[str, Any]:
    rag = get_rag()
    stats = rag.stats()
    per_probe: list[dict[str, Any]] = []
    hits_at_k = 0
    sop_only_hits_at_k = 0
    total = 0
    empty_results = 0
    runtime_contamination = 0

    for probe in PROBES:
        topic = probe["topic"]
        accept = probe["accept"]
        for query in probe["queries"]:
            total += 1
            sop_hits = rag.search_playbooks_only(query, top_k=top_k)
            mixed_hits = rag.search(query, top_k=top_k)
            if not sop_hits:
                empty_results += 1
            found_sop = any(_matches(h, accept) for h in sop_hits)
            found_mixed = any(_matches(h, accept) for h in mixed_hits)
            runtime_in_mixed = sum(1 for h in mixed_hits if h.get("source") == "runtime")
            runtime_contamination += runtime_in_mixed
            if found_mixed:
                hits_at_k += 1
            if found_sop:
                sop_only_hits_at_k += 1
            per_probe.append({
                "topic": topic,
                "query": query,
                "sop_recall": found_sop,
                "mixed_recall": found_mixed,
                "sop_results": len(sop_hits),
                "runtime_in_mixed": runtime_in_mixed,
                "top_paths": [h.get("path") for h in sop_hits],
            })

    return {
        "top_k": top_k,
        "queries": total,
        "recall_at_k_playbooks_only": round(sop_only_hits_at_k / total, 4) if total else None,
        "recall_at_k_full_corpus": round(hits_at_k / total, 4) if total else None,
        "empty_playbook_results": empty_results,
        "runtime_docs_returned_in_full_corpus": runtime_contamination,
        "corpus": {
            "documents": stats.get("documents"),
            "embeddings_enabled": stats.get("embeddings_enabled"),
        },
        "per_probe": per_probe,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--top-k", type=int, default=TOP_K)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)

    report = evaluate(top_k=args.top_k)

    print(f"RAG retrieval, top-{report['top_k']}, {report['queries']} queries")
    print(f"  recall@{report['top_k']} (playbooks only): {report['recall_at_k_playbooks_only']}")
    print(f"  recall@{report['top_k']} (full corpus):    {report['recall_at_k_full_corpus']}")
    print(f"  queries with no playbook hit at all:      {report['empty_playbook_results']}")
    print(f"  runtime docs returned across all queries: "
          f"{report['runtime_docs_returned_in_full_corpus']}")
    misses = [p for p in report["per_probe"] if not p["sop_recall"]]
    if misses:
        print(f"  misses ({len(misses)}):")
        for miss in misses[:10]:
            print(f"    [{miss['topic']}] {miss['query'][:60]}")

    out = args.out or (DATA_DIR / "rag_retrieval_report.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"  written to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
