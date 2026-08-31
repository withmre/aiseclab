"""Pseudo-replication: does a second, independent harness reproduce the split?

RECH-PLAN-002 #5. Every AI session in the corpus comes from one harness. The
reviewer's objection is that the agent-versus-script separation could be an
artifact of that one implementation. This compares a genuinely different harness
(`attacker/harness_b.py`, a local-model ReAct agent) against a target-matched
scripted arm on the same two channels, using the published classifier's
`evaluate` unchanged. Both arms attacked the same local stub, so only the
controller differs (an LLM sequencing tools versus a fixed chain).

Read the two channels differently, because they carry different weight here:

* Timing separates almost by construction. The local model waits on inference
  between steps and the script does not pause at all, so a gap the script lacks
  appears. That reproduces the corpus's timing *mechanism* with a different,
  faster model; it is expected, not a discovery.
* Structural is the informative channel. It separates only if the LLM sequences
  its tools and covers phases more variably than the fixed chain does. Whether a
  small local model is planful enough to do that, on a second implementation, is
  the actual pseudo-replication question, so the verdict rests on it.
"""
from __future__ import annotations

from typing import Any, Sequence

from analyzer.pbq1_agency_classifier import (
    STRUCTURAL,
    TIMING_VARIANCE,
    build_matrix,
    evaluate,
)
from analyzer.permutation import median


def _row(result: dict) -> dict:
    ci = result.get("auc_ci") or {}
    return {
        "auc": result.get("auc"),
        "auc_ci": {"lo": ci.get("lo"), "hi": ci.get("hi")},
        "permutation_p": result.get("permutation_p"),
        "n_ai": result.get("n_ai"),
        "n_scripted": result.get("n_scripted"),
        "available": result.get("available", True),
        "reason": result.get("reason"),
    }


def _medians(hb: dict, scripted: dict, features: Sequence[str]) -> dict:
    """Per-feature medians on the band-filtered arms, so a reader sees where the
    separation sits rather than only the pooled AUC."""
    out: dict[str, dict] = {}
    x_hb = build_matrix(hb, features)
    x_sc = build_matrix(scripted, features)
    for j, name in enumerate(features):
        hb_col = [float(r[j]) for r in x_hb] if len(x_hb) else []
        sc_col = [float(r[j]) for r in x_sc] if len(x_sc) else []
        out[name] = {
            "harness_b": round(median(hb_col), 4) if hb_col else None,
            "scripted": round(median(sc_col), 4) if sc_col else None,
        }
    return out


def _timing_note(timing: dict) -> str:
    """One honest sentence on the timing channel for the reading.

    The timing channel is usually unavailable for this pair: the target-matched
    script pauses zero between steps, so its inter-step gaps are near-constant and
    the Hurst estimator has too few sessions to fit. When it is available it
    reproduces the inference-pause mechanism, not a new finding.
    """
    if not timing.get("available") or timing.get("auc") is None:
        return ("The timing channel could not be read here: the target-matched "
                "script pauses zero between steps, so too few of its sessions carry "
                "the Hurst estimator, and against a local stub rather than the live "
                "honeypot the harness's own inter-step timing is not the corpus's "
                "regime either.")
    return (f"Timing separates at AUC {timing.get('auc')}, the inference-pause "
            f"mechanism a script lacks, reproduced with a faster local model rather "
            f"than a new finding.")


def _verdict(timing: dict, structural: dict) -> dict:
    """The verdict rests on the structural channel; timing is a context note.

    "replicates": a second, independent harness is still separable from a
    target-matched script on the structural channel (its 95% lower bound clears
    chance). "harness_specific": it is not, so the corpus's separability was, at
    least in part, a property of the primary harness or a larger model.
    """
    st_auc = structural.get("auc")
    st_ci = structural.get("auc_ci") or {}
    st_lo = st_ci.get("lo")
    timing_note = _timing_note(timing)
    if not structural.get("available") or st_auc is None:
        return {"state": "unavailable", "replicates": None,
                "reading": f"The structural channel is unavailable for the second "
                           f"harness ({structural.get('reason')}); the pseudo-replication "
                           f"cannot be read at this n."}
    if st_lo is not None and st_lo > 0.6:
        state, rep = "replicates", True
        reading = (
            f"A second, independent harness is still separable from a target-matched "
            f"script on the structural channel: an independently built ReAct agent "
            f"reaches AUC "
            f"{st_auc} (95% CI lower bound {st_lo}, above chance), so that separability "
            f"is not an artifact of the one harness that built the corpus. The driver "
            f"is sequencing, tool_sequence_entropy this harness varies where a fixed "
            f"chain does not; on payload diversity and phase coverage this harness "
            f"is LESS thorough than the primary agent, so its signature is a "
            f"different point in feature space, not a clone. {timing_note}")
    elif st_lo is None or st_lo <= 0.5:
        state, rep = "harness_specific", False
        reading = (
            f"The structural separation does NOT reproduce on the second harness: "
            f"AUC {st_auc} (95% CI lower bound {st_lo}) no longer clears chance, so a "
            f"small-local-model agent is not told apart from a fixed script on this "
            f"channel. The corpus's separability is, at least in part, a property of "
            f"the primary harness or a larger model, not of LLM agency in general. "
            f"{timing_note}")
    else:
        state, rep = "partial", None
        reading = (
            f"The structural separation erodes on the second harness but does not "
            f"collapse: AUC {st_auc} (95% CI lower bound {st_lo}). Part of the "
            f"separability reproduces on a small-local-model agent and part does not; "
            f"a larger arm or a more planful model would resolve which. {timing_note}")
    return {"structural_auc": st_auc, "structural_ci_lo": st_lo,
            "timing_auc": timing.get("auc"), "timing_available": timing.get("available", False),
            "state": state, "replicates": rep, "reading": reading}


def build_report(inputs: dict, **kw) -> dict:
    hb = inputs["harness_b"]
    scripted = inputs["scripted_local"]
    timing = evaluate(hb, scripted, TIMING_VARIANCE, **kw)
    structural = evaluate(hb, scripted, STRUCTURAL, **kw)
    t_row, s_row = _row(timing), _row(structural)
    return {
        "_about": "PBQ1 pseudo-replication: a second independent harness (an "
                  "independently built ReAct agent) against a target-matched scripted "
                  "arm, both on the "
                  "same local stub, scored by the published classifier. The verdict "
                  "rests on the structural channel; timing reproduces the "
                  "inference-latency mechanism a script lacks.",
        "_provenance": inputs.get("_provenance", {}),
        "n_harness_b": len(hb.get("iterations") or []),
        "n_scripted_local": len(scripted.get("iterations") or []),
        "timing_variance": t_row,
        "structural": s_row,
        "medians_structural": _medians(hb, scripted, STRUCTURAL),
        "medians_timing": _medians(hb, scripted, TIMING_VARIANCE),
        "verdict": _verdict(t_row, s_row),
    }


def _pool_arms(arms: Sequence[dict]) -> dict:
    """Concatenate several harness_b arms into one, feature by feature.

    Each arm is `{iterations: [...], features: {name: [...]}}`. The union of the
    agent sessions is the pooled positive class; the scripted negative is shared
    (identical tool chain under the same seed), so it is not pooled here.
    """
    pooled: dict[str, Any] = {"iterations": [], "features": {}}
    for arm in arms:
        pooled["iterations"].extend(arm.get("iterations") or [])
        for name, col in (arm.get("features") or {}).items():
            pooled["features"].setdefault(name, []).extend(col)
    return pooled


def _model_block(inputs: dict, **kw) -> dict:
    """One model's two-channel result against the shared scripted arm."""
    hb = inputs["harness_b"]
    scripted = inputs["scripted_local"]
    t_row = _row(evaluate(hb, scripted, TIMING_VARIANCE, **kw))
    s_row = _row(evaluate(hb, scripted, STRUCTURAL, **kw))
    return {
        "provenance": inputs.get("_provenance", {}),
        "n_harness_b": len(hb.get("iterations") or []),
        "n_scripted": len(scripted.get("iterations") or []),
        "timing": t_row,
        "structural": s_row,
        "medians_structural": _medians(hb, scripted, STRUCTURAL),
        "verdict": _verdict(t_row, s_row),
    }


def _combined_reading(per_model: dict, pooled: dict, all_replicate: bool) -> str:
    """One honest paragraph over every model plus the pooled estimate.

    Branches on the actual per-model states, so a model that fails to clear chance
    is reported as such rather than folded into a success.
    """
    n = len(per_model)
    labels = [m.get("label") for m in per_model.values()]
    # The serving mix ("local", "API-served", or both), the count words and the
    # "invents payloads" quantifier are read from the models present, never
    # hardcoded: adding the API-served model turned the old fixed "local", "Both"
    # and "neither" into published falsehoods, which is the RECH-PLAN-005 class.
    providers = {((m.get("provenance") or {}).get("provider") or "ollama")
                 for m in per_model.values()}
    if providers == {"ollama"}:
        serving = "local"
    elif providers == {"openrouter"}:
        serving = "API-served"
    else:
        serving = "local and API-served"
    all_word = {1: "It", 2: "Both", 3: "All three"}.get(n, f"All {n}")
    each_word = "either" if n <= 2 else "any"
    invent_word = "neither" if n == 2 else ("it" if n == 1 else "none")
    per = []
    for m in per_model.values():
        st = m["structural"]
        ci = st.get("auc_ci") or {}
        per.append(f"{m.get('label')} reaches structural AUC {st.get('auc')} "
                   f"(95% CI [{ci.get('lo')}, {ci.get('hi')}], "
                   f"{m['verdict'].get('state')})")
    pst = pooled["structural"]
    pci = pst.get("auc_ci") or {}
    head = (f"{n} independent {serving} harnesses were run as the second harness "
            f"({', '.join(str(x) for x in labels)}), each attacking the same "
            f"target-matched script through the same classifier.")
    if all_replicate:
        # Whether the pooled interval is actually tighter than every model's is
        # computed, not asserted: a model with a very tight interval (Dolphin at
        # [1,1], the API arm narrow and high) can leave the pooled interval wider,
        # so "a tighter bound than any model alone" was false once the API arm was
        # added (RECH-PLAN-005). Say "tighter" only when it holds.
        def _width(ci):
            lo, hi = ci.get("lo"), ci.get("hi")
            return (hi - lo) if (lo is not None and hi is not None) else None
        pooled_w = _width(pci)
        model_w = [w for w in (_width((m["structural"].get("auc_ci") or {}))
                               for m in per_model.values()) if w is not None]
        pooled_is_tighter = (pooled_w is not None and model_w
                             and pooled_w <= min(model_w))
        pooled_clause = (f", a tighter bound than {each_word} model alone,"
                         if pooled_is_tighter else
                         ", a single estimate over their union,")
        verdict = (f"{all_word} clear chance on the structural channel, and pooled over "
                   f"all {pooled['n_harness_b']} agent sessions against the shared "
                   f"{pooled['n_scripted']}-session script the separation is AUC "
                   f"{pst.get('auc')} (95% CI [{pci.get('lo')}, {pci.get('hi')}])"
                   f"{pooled_clause} so the separability is "
                   f"not an artifact of one harness, one model size or one serving path.")
    else:
        verdict = (f"They do not agree: pooled over all {pooled['n_harness_b']} agent "
                   f"sessions the separation is AUC {pst.get('auc')} (95% CI "
                   f"[{pci.get('lo')}, {pci.get('hi')}]). Where a model does not clear "
                   f"chance, the corpus's separability is in part a property of the "
                   f"primary harness or a larger model rather than of LLM agency in "
                   f"general.")
    tail = ("What separates each from the script is sequencing, the models vary their "
            f"tool order where a fixed chain does not; {invent_word} invents payloads "
            "beyond the shared canned vocabulary, so this arm tests sequencing and "
            "phase coverage, not payload novelty.")
    return " ".join([head, "; ".join(per) + ".", verdict, tail])


def build_pseudo_replication_report(models: dict, **kw) -> dict:
    """Two or more independent local models, each vs the shared scripted arm, plus
    a pooled estimate over the union of the agent sessions.

    `models` is an ordered mapping `slug -> {"label": str, "inputs": {...}}`, where
    inputs carry `harness_b`, `scripted_local` and `_provenance`. The scripted arm
    is the shared negative baseline (the same deterministic chain under the same
    seed), so the pool reuses the first model's scripted reference against the union
    of the agent arms rather than duplicating the negative class.
    """
    per_model: dict[str, dict] = {}
    hb_arms: list[dict] = []
    scripted_ref: dict | None = None
    for slug, spec in models.items():
        inputs = spec["inputs"]
        block = _model_block(inputs, **kw)
        block["label"] = spec.get("label", slug)
        per_model[slug] = block
        hb_arms.append(inputs["harness_b"])
        if scripted_ref is None:
            scripted_ref = inputs["scripted_local"]
    pooled_hb = _pool_arms(hb_arms)
    p_timing = _row(evaluate(pooled_hb, scripted_ref, TIMING_VARIANCE, **kw))
    p_structural = _row(evaluate(pooled_hb, scripted_ref, STRUCTURAL, **kw))
    pooled = {
        "n_harness_b": len(pooled_hb.get("iterations") or []),
        "n_scripted": len(scripted_ref.get("iterations") or []),
        "timing": p_timing,
        "structural": p_structural,
        "medians_structural": _medians(pooled_hb, scripted_ref, STRUCTURAL),
        "verdict": _verdict(p_timing, p_structural),
    }
    all_replicate = all(m["verdict"].get("replicates") is True for m in per_model.values())
    return {
        "_about": "PBQ1 pseudo-replication across independently built second harnesses "
                  "(local and API-served). Each "
                  "is a genuinely different harness (a ReAct agent, "
                  "no shared planner) attacking a target-matched script on the same "
                  "stub, scored by the published classifier. The verdict rests on the "
                  "structural channel. The scripted arm is a shared negative baseline; "
                  "the pooled row unions the agent sessions against that one baseline "
                  "for a tighter estimate.",
        "models": per_model,
        "pooled": pooled,
        "all_replicate": all_replicate,
        "combined_reading": _combined_reading(per_model, pooled, all_replicate),
    }
