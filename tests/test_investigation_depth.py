"""Unit tests for analyzer/investigation_depth.py (PBQ2 investigation completeness)."""

from analyzer import investigation_depth as idp


def _full_decision():
    return {
        "rag_top_sop": "SOP-SQLI-01",
        "rag_relevance": 0.8,
        "sop_refs": "SOP-SQLI-01",
        "cti_abuse_score": 42.0,
        "cti_country": "RU",
        "cti_blocklist_hits": 2,
        "reasoning": (
            "Attacker 203.0.113.9 hit /wp-login.php returning 403 after a "
            "sqlmap UNION probe; matches SOP for credential-stuffing. Blocking."
        ),
        "confidence": 0.9,
        "status": "True_Positive",
    }


def test_full_investigation_scores_one():
    assert idp.investigation_depth_score(_full_decision()) == 1.0


def test_empty_decision_scores_zero():
    assert idp.investigation_depth_score({}) == 0.0


def test_deferred_verdict_loses_only_commit_weight():
    d = _full_decision()
    d["status"] = "Requires_Human"
    # Everything else satisfied; only verdict_committed (0.10) missing.
    assert idp.investigation_depth_score(d) == 0.9


def test_stub_reasoning_drops_reasoning_and_evidence():
    d = _full_decision()
    d["reasoning"] = "bad"
    # loses reasoning_substantive (0.20) and evidence_cited (0.20)
    assert abs(idp.investigation_depth_score(d) - 0.6) < 1e-9


def test_no_sop_no_cti():
    d = _full_decision()
    d["rag_top_sop"] = ""
    d["sop_refs"] = ""
    d["cti_abuse_score"] = None
    d["cti_country"] = ""
    d["cti_blocklist_hits"] = 0
    # loses sop_grounded (0.25) and cti_enriched (0.20)
    assert abs(idp.investigation_depth_score(d) - 0.55) < 1e-9


def test_low_rag_relevance_not_grounded_unless_sop_refs():
    d = _full_decision()
    d["rag_relevance"] = 0.01
    d["sop_refs"] = ""
    # rag_top_sop present but relevance too low and no sop_refs -> not grounded
    assert abs(idp.investigation_depth_score(d) - 0.75) < 1e-9


def test_evidence_detects_path_ip_status_cve():
    base = {"status": "False_Positive", "confidence": 0.5}
    for ev in ("hit /admin/config", "from 10.0.0.5", "returned 500", "exploit CVE-2021-1234"):
        d = dict(base)
        d["reasoning"] = ev + " " + "x" * 80
        assert idp._dimension_flags(d)["evidence_cited"] == 1


def test_aggregate_shape_and_values():
    decisions = [_full_decision(), {}]
    agg = idp.aggregate_investigation_depth(decisions)
    assert agg["n"] == 2
    assert agg["mean_depth"] == 0.5
    assert agg["dimension_coverage"]["sop_grounded"] == 0.5
    assert agg["dimension_coverage"]["cti_enriched"] == 0.5


def test_aggregate_empty():
    agg = idp.aggregate_investigation_depth([])
    assert agg["n"] == 0
    assert agg["mean_depth"] == 0.0


# sop_refs grounding. The column is written as json.dumps(refs or []), so an
# agent that cited nothing stores the *string* "[]". Treating that as text used
# to ground every row and published sop_grounded = 1.0 over the 55-alert corpus.

def _no_rag_decision(sop_refs):
    """A decision whose only possible grounding is the sop_refs citation."""
    return {
        "rag_top_sop": "",
        "rag_relevance": 0.0,
        "sop_refs": sop_refs,
        "reasoning": "short",
        "confidence": 0.0,
        "status": "Requires_Human",
    }


def _grounded(sop_refs) -> int:
    return idp._dimension_flags(_no_rag_decision(sop_refs))["sop_grounded"]


def test_serialized_empty_list_is_not_grounding():
    assert _grounded("[]") == 0
    assert _grounded("[ ]") == 0
    assert _grounded([]) == 0
    assert _grounded(None) == 0


def test_json_list_naming_a_real_playbook_grounds():
    assert _grounded('["SOP_SQLi.md"]') == 1
    # Second ref real, first not: one valid citation is enough.
    assert _grounded('["SOP_Triage.md", "SOP_BruteForce.md"]') == 1


def test_hallucinated_sop_xs_does_not_ground():
    # SOP_XS is not a file; SOP_XSS.md is. A wrong citation must fail, so no
    # prefix/fuzzy matching onto the real playbook.
    assert _grounded('["SOP_XS"]') == 0
    assert _grounded('["SOP_XSS"]') == 1


def test_unknown_and_runtime_refs_do_not_ground():
    # Shapes seen in production: an invented playbook name, and the RAG's own
    # runtime triage docs leaking into the citation list.
    assert _grounded('["SOP_Webshell_Upload.md"]') == 0
    assert _grounded('["triage/dataset_cdd84add6f1e417b89169d260635986d"]') == 0


def test_bare_string_ref_is_handled():
    assert _grounded("SOP_SQLi.md") == 1
    assert _grounded("  SOP_SQLi  ") == 1
    assert _grounded("SOP_Nope.md") == 0


def test_ref_variants_resolve():
    for ref in (
        '["09_SOC_Playbooks/SOP_SQLi.md"]',
        '["docs/rd_ia/09_SOC_Playbooks/SOP_SQLi.md"]',
        '["sop_sqli.md"]',
        '["`SOP_SQLi.md`"]',
        '"SOP_SQLi.md"',
    ):
        assert _grounded(ref) == 1, ref


def test_malformed_json_does_not_raise_and_does_not_ground():
    for ref in ('["SOP_SQLi.md"', "[", "{}", '{"sop": "SOP_SQLi.md"}', "[null]", "[1, 2]"):
        assert _grounded(ref) == 0, ref


def test_rag_top_sop_path_still_grounds_without_usable_refs():
    d = _no_rag_decision("[]")
    d["rag_top_sop"] = "SOP_BruteForce.md"
    d["rag_relevance"] = 0.66
    assert idp._dimension_flags(d)["sop_grounded"] == 1
    # Relevance below the floor still fails, as before.
    d["rag_relevance"] = 0.01
    assert idp._dimension_flags(d)["sop_grounded"] == 0


def test_known_playbooks_listing_is_cached():
    first = idp._known_playbooks()
    assert "sop_sqli" in first and "sop_xss" in first
    assert "sop_xs" not in first
    # Cached: same frozenset object, no filesystem hit per decision row.
    assert idp._known_playbooks() is first
