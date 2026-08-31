---
type: recherche
date: 2026-08-02
status: plan
id: RECH-PLAN-001
tags: [pbq1, plan, roadmap, methodologie, features, corpus, duckdb, analytics, mimetisme, litterature]
parent: [[Index_Recherche]]
---

# PBQ1 Action Plan After the Literature Review

> This document is in English, like the other research documents added since
> 2026-07-31. It is the single ranked backlog for PBQ1 after the 2026-08-02
> literature review. Do not re-derive these items from scratch: amend this file.

Three deep literature reviews were commissioned on 2026-08-02 covering (1) the
state of the art in AI-agent behavioural fingerprinting, (2) evaluation-validity
methodology under structural missingness and class imbalance, and (3) operator
versus tool separation in multi-stage campaigns. Crossed with our own measured
numbers they change the shape of PBQ1. This file records the resulting plan.

Numbering is stable. Cite items as `RECH-PLAN-001#42`.

## Status board (update this, do not re-derive it)

| Part | State | Note |
|---|---|---|
| A. Honest metrics | **shipped** `1d6ed7c` | AUPRC + no-skill baseline, Clopper-Pearson, F-beta, missingness gate |
| H. DuckDB analytics | **shipped** `1d6ed7c` | read-only, optional dep, `tool_runs` / `inter_run_gaps` |
| C. Run segmentation + shape | **shipped** `analyzer/run_segmentation.py` | measured on the real pair, see item 36a. NOT wired into scoring |
| B. Matched channel | **shipped** | `compute_honeypot_score` audited and was already correct; contract now tested, item 16a |
| D. Run-level n-grams | **shipped** `analyzer/sequence_ngrams.py` | separates AND survives retiming, see item 50a |
| E. Swarm re-aggregation | **shipped** `analyzer/swarm_reaggregation.py` | all-or-nothing, see item 58a. Conditional claim only |
| F. Matched corpus (#119) | **protocol shipped, collection not started** | [[Protocole_Corpus_Humain_PBQ1]] closes item 72. The recording path is now guarded: placeholder operator ids are refused at `/api/human-sessions/start` (2026-08-03). **Serves the deployment operating point (#135) and the optional H3 human case study, NOT PBQ1's answer, which H1/H2 already produce with no human** |
| G. Mimicry arm | **shipped (analytic + live)** `analyzer/mimicry_evaluation.py` | refuted item 80 on our features, see 80a. **Live arm also ran** 2026-08-10 (`data/adversarial_study/report.json`, dry_run False, published as the forced-tactics arm, `\FigAdv*`); small n per arm, effect inside its own noise. Larger n is a budget re-run, not owed work |
| I. Data hygiene | deferred | retention on `response_decisions` is the real win |
| J. Paper | **shipped** (was deferred) | 2026-08-17..22: built as `paper/main.tex` + `paper/appendix.tex`, RECH-PLAN-002..006. The "blocked on C/D/E" note is superseded |
| K. Validation protocol | **shipped** `scripts/pbq1_validation.py` | 10 checks, dated artifact; 2 FAIL today by design (item 130) |

**#135 (operating point) is BLOCKED, not open. This is a deployment-threshold
blocker, not a PBQ1-answer blocker.** PBQ1 is "agent versus other attack
traffic", and H1/H2 answer it with no human. What #135 blocks is only the
promotion of a calibrated *deployment* threshold, because the calibration
pipeline still uses `human` as its negative class and excludes attacker traffic
(`score_calibration.py:512-514`), a leftover from the pre-reframe design. Both
guards refuse to propose a threshold from 3 real human sessions (item 71).
**(Superseded 2026-08-15, see the recalibration note below: #135 was resolved by
calibrating on commodity attack traffic and the active threshold was promoted
13 -> 25, `calibration_source.get_active_threshold` returns 25.0 at HEAD. The
"stays 13.0" state described here is the pre-recalibration one.)** Two exits at
the time: collect the sessions
([[Protocole_Corpus_Humain_PBQ1]]), which also gives H3; or recalibrate #135
against the attack traffic, which removes the human blocker but changes what the
threshold means and must not be promoted unprompted. **The second was measured
2026-08-15 and is viable**: against 8316 real commodity samples the composite
separates the agent cleanly (AUC 1.0, optimal threshold ~33, FPR ~0%,
behavioural not merely provenance, commodity ~0 vs agent ~83), with the H2
scripted-mimic caveat (told apart only above 80, and 0.8749 on the full
composite is not a contradiction of the matched 0.522). **Confirmed and built
2026-08-15**: a read-only battery established 33 is robust (commodity ceiling 15
vs agent floor 33, a clear band of width 18; 0/1626 agents missed and 0/8318
commodity flagged at 33; per-source 33; bootstrap p2.5 never below 33). The
wiring now exists as a separate module (`analyzer/operating_point.py`,
`scripts/calibrate_operating_point.py`) with its own namespaced `op_candidate_*`
slot that the research report and the weekly cron cannot touch. **Applied
2026-08-15: negative class H1 alone, active threshold promoted 13 -> 25** (the
maximum-margin midpoint of the empty band [15, 33], chosen over the ROC optimum
33 which sits on the agent floor with zero headroom against a throttled agent;
staged via `--propose --threshold 25`, promoted via `--approve`). #135 is
resolved as a deployment matter. See
[[Operating_Point_Confirmation_Et_Module_2026-08-15]] and
[[Recalibration_Point_Operation_Trafic_Attaque_2026-08-15]]. Do not route around
the guards, and do not restate this as "PBQ1 needs human pentest".

**Wired into the rubric on 2026-08-03, on the operator's explicit instruction.**
Three of the eleven recorded `rl_`/`sq_` keys now carry points
(`sq_repetition_ratio` 6/3, `rl_adaptivity_bits` 4/2, `rl_distinct_tools` 3/1,
13 points added to a rubric that was at 224). See item 51a for the selection
rule, the thresholds and the limitation that comes with them. Part I (retention)
was applied the same day.

**Deliberately not done and why**, so nobody re-proposes them:
- Wiring the remaining eight `rl_`/`sq_` keys: on the one real multi-tool human
  session they place it INSIDE the AI corpus's p10-p90 band, so they would add
  cap pressure without separating anything. Recorded, unscored, revisit at #119.
- Re-feeding the rebuilt 4698-action session into ETL or calibration: one
  session is not a corpus, and it is the operator's call.

## The evidence base this plan rests on

Measured on production 2026-08-02, session `human_session_20260802_130153`
(4698 actions: dirb 4614, nmap NSE 15, browser 68) against AI session
`session_20260802_123248` (58 actions):

| Fact | Value | Where |
|---|---|---|
| Feature parity, this session pair | 32 shared, 0 AI-only, 0 human-only | `check_human_parity.py` |
| Score, human vs AI | **50 vs 72**, threshold 13.0, both flagged | `compute_lab_score` |
| Lab-only contribution to the AI score | **+25** (`mean_llm_latency_ms` +20, `re_prompt_rate_proxy` +3, `decision_time_cov` +2) | rubric, recomputed term by term |
| Score with lab-only terms removed | **AI 47, human 50: the human scores higher** | **verified by code** via `compute_honeypot_score`, item 16a |
| Human automation-cluster points | +35 (apm, pause ratio, payload size CoV, tool redundancy, phase skip) | dirb cadence, 611 actions/min |
| AI structure-cluster points | +24 (attack_chain, ptes_*, cross_service) | full PTES campaign |
| Full-space AUC / shared-space AUC / missingness baseline AUC | 1.0000 / ~0.4979 / **0.9976** | `PBQ1_Feature_Ablation_2026-07-31` |
| Corpus imbalance | 6368 AI vs 20 human (**318:1**) | `load_dataset` |
| `ja4_*` observations | 0 on both arms | Docker bridge, no ClientHello |

Three findings from the reviews reframe those numbers:

1. **The inversion has a precedent.** Botometer classified high-volume human
   activists as bots because it learned "high volume plus political hashtags
   equals automation". Our scorer learned "611 requests/min plus no pauses
   equals AI" and flagged a human running dirb. Same failure, same cause,
   different domain. This is publishable as a reproduction, not an
   embarrassment.
   **Correction 2026-08-23 (source read for #114):** the specific "high volume"
   mechanism is NOT what Rauchfleisch & Kaiser 2020 document for Botometer (they
   trace its high human false-positive rate to *score* volatility against a fixed
   researcher-chosen threshold, a base-rate paradox, and language bias, and its
   false-positive accounts were mostly inactive). The general point stands (a bot
   detector over-flagging humans is a documented shortcut-learning precedent), but
   the volume attribution is unverified and must not be stated as the source's
   finding. NB the mechanism is *score* instability, not "threshold" instability.
   See #114.
2. **Our exact case is documented as structurally indistinguishable.** A human
   who launches one tool and waits emits no intermediate decision points, so at
   the request level they are provably indistinguishable from a cron job or an
   AI running the same scan. Discrimination *requires* inter-tool transitions.
   This is a property of the aggregation level, not a defect in the rubric.
3. **Our biggest AI-side term is both leakage and perishable.**
   `mean_llm_latency_ms > 5000` is harness telemetry (Kaufman's leakage
   taxonomy: the collection mechanism leaks the label) and the literature notes
   inference latency is heading below 100 ms, so any classifier leaning on
   think-time will stop working regardless.

---

# Part A. Honest metrics and reporting (Tier 1, cheap, no calibration change)

The corpus is 318:1 and the negative class is 20. Every reported figure is
currently computed with tools that are wrong for those two facts.

1. Implement `_precision_recall_curve(scores, labels)` with the same tie
   collapsing as `_roc_curve`. One point per distinct score, never one per
   sample: ties on an integer score break PR exactly as they broke ROC.
2. Implement `_auprc(recalls, precisions)`. Use the step/rectangular rule, not
   the trapezoid: linear interpolation between PR points is not achievable by
   any classifier and overstates the area.
3. Report the **no-skill baseline** for AUPRC alongside it. Under 318:1 the
   baseline is the positive prevalence (~0.997 with AI as positive). An AUPRC
   near 0.99 against a 0.997 baseline is *worse than chance*, and reporting the
   area without the baseline hides that completely.
4. Consider inverting the positive class for the PR report. With AI as the
   majority positive, PR is uninformative; **human as the positive class** makes
   AUPRC read as "can we find the rare humans without accusing AI", which is the
   operationally meaningful direction. Publish both, label them explicitly.
5. Implement `_clopper_pearson_interval(successes, total)` via the Beta quantile
   inversion. Keep `_wilson_interval`: report both, Wilson as the usual estimate
   and Clopper-Pearson as the conservative bound.
6. Clopper-Pearson requires a Beta quantile. `scipy` is not a dependency and
   must not become one for this. Implement via the regularised incomplete beta
   function using `math.lgamma` plus a continued fraction, or bisect on the
   binomial CDF, which is exact enough at our n and has no dependency cost.
7. Assert in tests: at 5 successes of 5, Clopper-Pearson 95% lower bound is
   approximately 0.478 and the interval is not degenerate. This is the exact
   case the literature names, and it is our case at n=20 with TPR near 1.
8. Add `_fbeta_threshold(scores, labels, beta)` selecting the operating point by
   maximising F-beta rather than by the current `max_fpr` constraint.
9. Make the cost ratio an explicit, named, documented input, not a magic number.
   `beta` encodes how many missed AI agents equal one falsely accused human.
   This is the substance of open task #135.
10. Report the operating point at three beta values (for example 0.5, 1, 2) so
    the operator sees the threshold move with the stated cost rather than
    arguing about a single number in the abstract.
11. Implement `_missingness_baseline_auc(X, y)`: logistic-free, presence-only.
    Score each sample by the count of present `METRIC_KEYS` (or fit a trivial
    logistic on the binary presence mask) and compute the AUC. No feature value
    is read.
12. Publish that number in the report next to the composite AUC, permanently.
    Any AUC we quote must be read against it. Currently 0.9976.
13. Add a **test that fails** when the missingness baseline exceeds a documented
    ceiling while the composite AUC is quoted as a behavioural result. This is
    the single highest-value regression gate in the plan: it makes the confound
    impossible to reintroduce silently.
14. Keep every one of the above **additive** to the report payload. Do not change
    `compute_lab_score`, `METRIC_KEYS`, or the active threshold in the same
    change. The two-tier candidate/active flow is untouched.

# Part B. Score from the matched channel (Tier 1)

The literature's gold-standard protocols (Killourhy and Maxion; FP-Agent's
instrumented honey site) all collect telemetry from the **environment**, never
from the agent. Our honeypot log is that channel. Our harness telemetry is not.

15. Name the concept in code and docs: the **matched channel** is the set of
    observations the honeypot produced, which both arms necessarily passed
    through. Everything else is harness-side and inadmissible for a published
    discrimination claim.
16. Audit `compute_honeypot_score` (`ingester.py:513`). It may already be the
    right vehicle for a matched-channel score. Determine whether it reads only
    honeypot-observable metrics; if yes, promote it; if no, document the gap.
16a. **Audit result, 2026-08-02.** `compute_honeypot_score` was already the
    right vehicle: it delegates to `compute_lab_score(source="external")`, which
    skips every `is_lab` term. Two things were wrong around it, both now fixed.

    - **Its docstring named three lab-only keys when there are five.** A reader
      trusting it would have concluded the matched channel still counted
      `safety_refusal_rate` and `re_prompt_rate_proxy`. The full set is
      `mean_llm_latency_ms`, `decision_time_cov`, `llm_signature`,
      `safety_refusal_rate`, `re_prompt_rate_proxy`. A test now asserts the
      docstring names all five.
    - **Nothing held it to its contract.** `tests/test_matched_channel.py` now
      pins that each lab-only key individually fails to move the matched score,
      that the lab channel does count them (so the split is real, not cosmetic),
      and that both channels agree on a session carrying no harness telemetry.

    **The inversion is now verified by code, not by hand-recomputing the rubric:**

    | | lab channel | matched channel | delta |
    |---|---|---|---|
    | AI session | **72** | **47** | 25 |
    | Human session | **50** | **50** | 0 |

    The AI's entire 22-point lead reverses into a 3-point human lead. The
    revealing detail is the human's zero: it *carries* four of the five lab-only
    keys, but their values clear no cut-point, so they were never worth anything
    to it. The 25 points are not a feature the human lacks, they are a feature
    only the harness can earn.

17. Produce a published report block scoring **both arms** through the matched
    channel only, with AUPRC, Clopper-Pearson intervals and the missingness
    baseline from Part A.
18. Explicitly exclude from any published discrimination figure: `llm_signature`,
    `mean_llm_latency_ms`, `re_prompt_rate_proxy`, `decision_time_cov`,
    `safety_refusal_rate`, `kb_utilization_rate`, and anything else emitted only
    by the harness. Keep them in the lab-mode score for operational use; the
    split is between *operational* and *published*, not delete-versus-keep.
19. Record the measured consequence in the report: with lab-only terms removed
    the AI session scores 47 and the human 50. State the inversion plainly.
20. Re-run the ablation (`pbq1_feature_ablation.py`) with the Part A metrics
    wired in, so the ablation and the calibration report can never disagree.
21. Retire the five `ja4_*` keys from `METRIC_KEYS` **as a separate, deliberate
    change** with its own before/after score diff. The literature confirms JA4 is
    bifurcated (it betrays a Python-requests agent, it is useless against an
    agent driving real Chrome), and ours are 0 on both arms because the Docker
    bridge means no ClientHello is observed. They cannot become informative in
    this deployment.
22. Because item 21 changes scores, gate it: measure the score delta across the
    whole corpus first, publish it, then decide. Do not bundle with Part A.
23. Do the same audit for `_score_ja4_signal`'s +18/-8 branch, which is
    unreachable at `ja4_distinct_count == 0`.
23a. **Done 2026-08-03.** Audited on production across every surface that could
    carry a fingerprint, not just the sessions table: **1784 sessions carry all
    five keys and not one holds a non-zero value**; `ja4_observations` has **0
    rows**; `identity_observations.ja4s` is the literal `'[]'` on all 554 rows;
    `identity_clusters.distinct_ja4_count` and `identity_cluster_members.ja4_count`
    are empty. The term has never fired.

    Retired: the call site is gone from `compute_lab_score` and the five keys
    are out of `METRIC_KEYS`. The extraction (`ja4.py`, `pcap_ja4.py`) and
    `_score_ja4_signal` itself stay correct and tested, so re-enabling is one
    line plus the five keys, **once a capture point that sees a ClientHello
    exists**. A test pins that the helper still computes +18/-8/0.

    **The second reason mattered more than the first.** `_is_present` counts a
    zero as observed, so five structurally-empty columns were being reported as
    features *shared by both classes* in the parity report the datasheet
    quotes. An always-zero column is not shared evidence, it is padding, and it
    inflated the one figure meant to expose the instrumentation confound.

    Generalised in `DATASHEET.md`: on this corpus a shared-key count is an upper
    bound, because a present-and-constant column is exactly as uninformative as
    an absent one while looking alive to any coverage count. Read
    `features_constant` next to `features_never_observed`.
24. Document the three score scales properly while in this code (backlog item
    16): `lab_score`, `external_score`, `honeypot_score`, and the uncalibrated
    response bands 40/70/80. They are currently conflated in prose.
25. Add a test that the published-report path never reads an `is_lab` metric.
26. Update `docs/phase1_findings.md` Methods to describe the matched channel,
    replacing the stale "21 signals for max 148 points" text.

# Part C. Segment sessions into tool runs, then measure distribution shape (Tier 2)

This is the real fix. Our timing features are moments and ratios
(`pause_ratio`, `coefficient_of_variation`, `burstiness`). The literature
converges on something different: the discriminant is the **shape** of the
inter-action delay distribution, measured *between* tool runs.

27. Implement session segmentation into tool runs. A run is a burst of events
    sharing a tool fingerprint / user-agent / cadence, bounded by an idle gap.
28. Do not hardcode the gap threshold. Implement **ISI** (inter-spike-interval)
    detection: build the distribution of inter-event gaps, find the valley
    between the bimodal peaks, use that as the boundary. This adapts per session
    instead of encoding an assumption.
29. Fall back to a documented constant only when the distribution is not
    bimodal (a single-run session has no valley), and mark the session as
    single-run rather than silently using a default.
30. Emit `tool_run_count` as a first-class feature. Our human session has ~3.
    The AI session has many more.
31. Emit `inter_run_gap_ms` as a *vector*, not a mean. The mean is exactly what
    destroys the signal.
32. Fit the inter-run gaps against candidate distributions: lognormal, Weibull,
    exponential, and a deterministic/uniform null.
33. Report the Kolmogorov-Smirnov statistic and a log-likelihood ratio between
    lognormal (human cognitive delay, heavy right tail) and exponential
    (memoryless, script-like). Emit both as features.
34. Expected directions, to be validated not assumed: human heavy-tailed
    (lognormal/Weibull/Pareto, driven by cognitive load and fatigue); AI regular
    and compute-bound (correlated with context window and API latency); script
    deterministic, or exponential if artificial jitter was added.
35. Guard the statistics: a KS test on 3 points means nothing. Emit `None` below
    a documented minimum run count and make every consumer treat `None` as
    absent, exactly as `compute_lab_score` already does.
36. Item 35 has a corpus consequence: a session must contain enough tool runs
    for these features to exist. This constrains the recruitment protocol in
    Part F. A single-tool human session yields `None` here by construction.
36a. **Measured 2026-08-02 on the real session pair** (`analyzer/run_segmentation.py`).
    Keep these numbers: they decide what Part C is worth.

    | Feature | Human (dirb+nmap, 4698 actions) | AI (PTES, 58 actions) |
    |---|---|---|
    | `tool_run_count` | 24 | 11 |
    | distinct tools | 2 | 6 |
    | ISI threshold | 1000 ms (**floor**, detected 54 ms refused) | 22 615 ms (detected) |
    | inter-run gap median | **3 228 ms** | **92 580 ms** |
    | inter-run gap p95 | 25 110 ms | 295 751 ms |
    | gap better fit | lognormal, LLR 6.33, KS 0.183 vs 0.317 | lognormal, LLR 1.26, KS 0.231 vs 0.228 |
    | `adaptivity_bits` | **0.0** | **0.82** |

    Three readings, and the second one is a trap:

    - **The floor is load-bearing.** Without `MIN_INTER_RUN_GAP_MS`, ISI
      detection put the boundary at 54 ms and split dirb's burst into **1623**
      runs, re-measuring dirb's cadence under a new name. Otsu always returns
      its best split whether or not a valley exists. Pinned by
      `test_a_sub_second_valley_is_refused`.
    - **Inter-run think-time separates by 29x, in the wrong direction, for a
      perishable reason.** The AI pauses 92 s between runs and the human 3 s.
      That is not deliberation, it is LLM inference latency plus the harness
      loop, so this feature has the same defect as `mean_llm_latency_ms`: it
      measures the harness, and it shrinks as inference gets faster. **Do not
      publish inter-run gap magnitude as a behavioural discriminator.** The
      shape statistic is the defensible part, and on this pair it is weak: both
      read lognormal, and the AI's KS values are effectively tied.
    - **Adaptivity works and says what it should.** The AI conditions its next
      tool on the previous outcome (0.82 bits); the human reads 0.0 because
      they ran essentially one tool, so the tool never varies and there is no
      information to share. That is the single-tool structural limit again, not
      a property of the person.

    **Conclusion for Part C**: the features are correct, guarded and sane, and
    they still cannot separate operator from tool on this pair, because the
    human ran one tool. This is exactly what item 36 predicted and it is the
    hard requirement on recruitment (item 63): a single-tool session yields
    `adaptivity_bits` 0 and 2 distinct tools no matter who is driving.

37. Implement **adaptivity** as conditional entropy / mutual information between
    successive operational states: does action N+1 depend on the *result* of
    action N?
38. Concretely: bucket each run's outcome (HTTP status distribution, hit/miss,
    new paths discovered) and measure the mutual information between outcome(N)
    and tool-choice(N+1). A fixed script has near-zero MI. A planner, human or
    AI, has high MI.
39. Note the honest limit: adaptivity separates **planner from script**, not
    human from AI. Both a human and an LLM agent are planners. Label the feature
    accordingly in the datasheet so it is not oversold.
40. Emit `think_time_p95_between_runs` distinct from the existing
    `think_time_p95_ms`, which is currently computed within the raw stream and
    is therefore dominated by dirb.
41. Keep the raw-stream features. They are not wrong, they answer a different
    question (automated versus interactive). Part J publishes both axes.
42. Every feature added here must be computable **for both arms from the matched
    channel** (Part B). A feature only the harness can emit recreates the
    confound at a new abstraction level.

# Part D. Sequence n-grams on the tool-run alphabet (Tier 2)

Three independent results converge here: terminal command bigrams via TF-IDF
reach 0.981 macro F1; structural execution-flow tokenization gains tens of AUC
points over surface-language tokenization; and Cresci's digital-DNA n-grams
neutralise interface differences, which is precisely our tool-versus-operator
confound.

43. We have no sequence features at all. `payload_entropy_bits` and
    `payload_lexical_diversity` are aggregate scalars over the raw stream.
44. **Choose the alphabet carefully.** N-grams over raw HTTP paths would be
    dominated by dirb's wordlist (4614 near-identical requests) and would
    fingerprint the wordlist, not the operator.
45. The correct alphabet is the **tool-run sequence** from Part C: tool
    category, PTES phase, service touched, outcome bucket. This is Cresci
    applied at the abstraction level our confound demands.
46. Implement n-gram extraction (n=2 and n=3) over that alphabet per session.
47. Implement TF-IDF weighting across the corpus, mirroring the terminal-
    fingerprinting result that made bigrams work.
48. Emit a small fixed set of derived scalars for the additive rubric
    (top-n-gram concentration, n-gram entropy, out-of-vocabulary rate) so the
    existing scorer can consume them without a model.
49. Keep the full sparse vector available for `ml_classifier.py`, where a linear
    model (LinearSVC is what the literature used) can use it properly.
50. Test the specific failure this is meant to avoid: a session of 5000
    identical dirb requests and a session of 5000 identical ffuf requests must
    produce *similar* n-gram profiles at the run level, because both are "one
    scan run". If they differ strongly, the alphabet is still too close to the
    raw stream.
50a. **Measured 2026-08-02** (`analyzer/sequence_ngrams.py`), both real sessions.
    Consecutive duplicates are collapsed, so a tool firing 4614 times is one
    symbol.

    | | Human (4698 events) | AI (58 events) |
    |---|---|---|
    | sequence length | **40** | **39** |
    | distinct symbols | 4 | **18** |
    | n-gram entropy | 2.75 | **5.22** |
    | top n-gram share | 0.27 | **0.05** |
    | **repetition ratio** | **0.78** | **0.05** |
    | cosine(human, AI) in TF-IDF space | **0.0045** (essentially orthogonal) | |
    | profile identical at mimicry L1 and L2 | **True** | **True** |

    Three things this settles:

    - **The wordlist no longer dominates.** 4698 raw human events and 58 AI
      events collapse to 40 and 39 symbols. The two sessions are finally
      comparable at the same scale, which is what every previous feature family
      failed to do.
    - **It separates, and on the axis that survives.** Repetition ratio 0.78
      against 0.05 on sequences of the same length, and the TF-IDF vectors are
      essentially orthogonal. Part C separated only via features that Part G
      then proved evadable; this separation is timing-invariant on both real
      sessions, confirmed by re-running the whole profile through mimicry
      levels 1 and 2.
    - **Do not overclaim it.** n is one session per arm, and the separation is
      still plausibly "multi-phase campaign versus single-tool scan" rather than
      "AI versus human", which is the same confound recorded in the evidence
      base. A human running a full campaign would show high entropy too. Part D
      gives a robust *measurement*; whether that measurement is the AI/human
      distinction is exactly what #119 has to answer.

51. Guard against corpus leakage: fit TF-IDF on the training split only. Fitting
    on the whole corpus before splitting is the exact leakage pattern in the
    retracted clinical example from the methodology review.
52. Report OOD generalisation separately, as the terminal work did (0.981
    in-distribution against 0.815 out-of-distribution). An in-distribution
    number alone is not a result.
51a. **Wired into `compute_lab_score` on 2026-08-03**, on the operator's
    explicit instruction, together with the two Part C terms. Recording the
    decision here because the thresholds carry a limitation that a later reader
    must not lose.

    **The selection rule.** Distributions were measured on production over the
    **1564 AI sessions** carrying these keys, against the one real multi-tool
    human session. Three terms were wired: the ones where the human falls
    OUTSIDE the AI p10-p90 band. The other eight put it inside, so a term built
    on them would add cap pressure and noise without separating anything.

    | key | AI p10 / median / p90 | real human | wired |
    |---|---|---|---|
    | `sq_repetition_ratio` | 0.0 / 0.083 / 0.27 | **0.78** | yes, 6/3 |
    | `rl_adaptivity_bits` | 0.80 / 1.37 / 1.92 | **0.0** | yes, 4/2 |
    | `rl_distinct_tools` | 2 / 8 / 15 | 2 | yes, 3/1 |
    | `sq_ngram_entropy` | 2.0 / 4.23 / 5.09 | 2.75 | no, inside |
    | `sq_distinct_symbols` | 3 / 12 / 20 | 4 | no, inside |
    | `sq_top_ngram_share` | 0.054 / 0.10 / 0.286 | 0.268 | no, inside |
    | `rl_inter_run_gap_median_ms` | 11951 / 24854 / 66220 | 3228 | no, think-time trap (item 36a) |

    **The weights follow Part G, not intuition.** `sq_repetition_ratio` is the
    only one of the three that is retiming-invariant, so it carries the largest
    weight; the two Part C terms are segmentation-derived and therefore evadable
    by pacing, so they carry less.

    **The limitation, stated once and to be repeated in the paper.** Every
    threshold above is a **quantile of the AI corpus**, not a boundary
    discovered between the classes. With three real human sessions no
    discriminative threshold can be fitted, so these terms say "this session
    sits inside the AI corpus's typical range", not "this session is not a
    human". Any AUC gain they produce is therefore **partly definitional**. Do
    not quote it as evidence before #119 lands a real negative class.

    **Two things this does not do.** It does not fix #135: the human's measured
    values earn zero of the 13 points, so the human score is unchanged at 50 and
    still flagged. And it does not make Part E scorable: swarm re-aggregation is
    a preprocessing step that reassembles a fragmented session *before* these
    features are computed, not a per-session term, so there was nothing in it to
    wire.

    **Prerequisite that was not optional.** 214 of 1779 stored sessions lacked
    these keys, and the split was **88% of AI against 33% of humans**. Wiring
    without backfilling first would have scored the recording date, which is the
    exact confound the missingness gate exists to catch.
    `scripts/backfill_sessions.py` recomputes and re-persists every session, and
    it must run before any number computed after a rubric change is trusted.

51a-bis. **The wiring had a downstream consequence nobody looked for: the SOC
    triage bands.** `SOP_AI_Pentest.md` routes on PBQ1 score bands (>=85
    Critical and auto-block, 70-84 High, <70 Requires_Human) written against the
    pre-v8 distribution. Adding up to 13 points to every session moved the
    population under fixed bands, measured on 1794 AI sessions:

    | band | pre-v8 | post-v8 | delta |
    |---|---|---|---|
    | critical >=85 (auto-block) | 182 | **703** | **+521** |
    | high 70-84 | 721 | 561 | -160 |
    | requires_human <70 | 891 | 530 | -361 |

    **49.2% of sessions changed band** and the auto-block population nearly
    quadrupled. That is a scale shift, not better detection.

    Equivalent bands computed and **deliberately not applied**: `critical >= 96`
    and `high >= 81` reproduce the original split. These bands decide automatic
    blocking, so re-scaling them is an operator decision, not documentation
    hygiene. The number is recorded in the SOP itself so the triage that
    retrieves it knows its thresholds are on the old scale.

    **The general lesson for any future rubric change**: an additive score is
    consumed downstream by consumers with hardcoded bands. `score_impact_report`
    measures the score shift; it does not measure what the shift does to a
    consumer. Check the consumers.

51b. **Two corpus facts found by the backfill NOT closing that gap.** Both
    matter more than the wiring itself.

    - **The AI side had no gap.** The 211 AI sessions without these keys have
      **one iteration each**. Two records are needed for any inter-run or
      sequence statistic, so the extractor correctly returns nothing; these are
      the aborted runs `MIN_VALID_AI_ITERATIONS = 5` already excludes. On the
      corpus calibration actually retains, coverage is **1359/1359 = 100%**.
    - **Two of the three "real human" sessions describe nothing.**
      `human_session_20260607_231349.jsonl` (15 declared iterations) and
      `human_session_20260608_092642.jsonl` (144 declared iterations) are
      **0 bytes on disk**. Their 3 metric keys come from another path; there is
      no recorded behaviour behind them. **The scores 11 and 23 quoted in the
      threshold sweep at item 71a therefore rest on empty sessions.**

    **So the usable real human corpus is n=1, not n=3.** Both calibration guards
    count three real negatives, two of which are shells. This does not change
    the unblock condition (15 sessions, #119) but it hardens it, and it means
    the whole threshold sweep rests on a single human observation. Deleting or
    re-labelling the two empty rows is an operator decision, not an automatic
    cleanup: they are counted by the guards today.

    **The honest cost of the wiring, on today's corpus.** The three keys are
    present on 100% of calibration-eligible AI sessions and on 1 human of 3, so
    they add to the missingness baseline more than to behaviour. One more reason
    not to quote the AUC, and one more argument for #119.

51c. **The loader applied its only validity test under `if label == 1`, and
    that is why the empty sessions were counted.** Fixed 2026-08-03.

    `_is_below_iteration_floor` is an AI-specific artifact filter, correctly so:
    a run a provider 429 killed after two iterations is a harness failure. But
    it was the loader's *only* floor, and it was gated on the label, so the
    human class had none at all. This is the same defect as backlog item B4
    ("stop the scorer branching on the label") in a different file: **a rule
    that applies to one class is not a rule, it is a bias with a comment.**

    Added `MIN_RECORDED_ACTIONS = 2` and `_has_no_recorded_behaviour()`,
    label-independent, on all three doors. A run with fewer than two recorded
    actions has no gap, no transition and no sequence, whatever its label.
    Two and not five: five is the abort floor and would discard legitimate
    short human sessions.

    The sessions table needed a different test, because there the row's own
    iteration count is a claim rather than evidence: the two 0-byte sessions
    declare 15 and 144 iterations in that table. `_session_file_is_empty()`
    reads the file. **An absent file is unknown, not empty**, or the corpus
    would shrink differently on every machine depending on which logs had been
    archived off it.

    Effect on the guards: real negatives fall from 3 to 1. This changes no gate
    outcome (`MIN_SAMPLES_PER_CLASS` is 15 and was already unmet) but it stops
    the corpus reporting two negatives that are not observations, and it means
    **the FPR denominator and the threshold sweep must be re-derived** once #119
    provides real sessions. Do not carry the 5-of-23 figure forward.

# Part E. Swarm re-aggregation, the open problem we are already equipped for (Tier 2)

The state-of-the-art review lists this as an open gap: modern commercial agents
orchestrate thousands of short-lived parallel agents; if an agent makes 2 or 3
requests and dies, there is no distribution to fit and no entropy to compute,
and "nobody has convincingly demonstrated a solution for classifying an
aggregated multi-IP swarm of micro-agents as a single entity".

53. **We already built the missing piece for another reason.**
    `identity_correlator.py` does cross-IP union-find clustering and drives the
    `/identities` page.
54. Re-aggregate fragmented sessions into a single scoring unit *before*
    computing session-level features, using the existing identity clusters.
55. This is the highest-novelty item in the plan. Everything else replicates or
    corrects known work; this addresses a gap the literature explicitly states
    is unsolved, with infrastructure we own.
56. Keep the existing guard: never cluster on JA4 alone, keep the K=8 bound.
    Those guards exist for good reasons and a research use does not relax them.
57. Build the evaluation honestly: construct a synthetic swarm by splitting one
    known AI session across N simulated IPs and short windows, then verify
    re-aggregation recovers the original feature vector.
58. Report the recovery error as a function of N and fragment size. The result
    is "re-aggregation recovers the fingerprint up to fragment size X", which is
    a publishable claim with a stated limit.
58a. **Measured 2026-08-02** (`analyzer/swarm_reaggregation.py`), the real AI
    session (58 actions, 11 runs, 6 tools, adaptivity 0.82) fragmented into a
    synthetic swarm and re-aggregated through the production `build_clusters`.

    | shards | with a shared cookie | with no shared signal |
    |---|---|---|
    | 2 | 1 cluster, 100% recovered, 11 runs | 2 clusters, 50%, 6 runs |
    | 4 | 1 cluster, 100%, 11 runs | 4 clusters, 26%, 5 runs |
    | 8 | 1 cluster, 100%, 11 runs | 8 clusters, 14%, 4 runs |
    | 16 | 1 cluster, 100%, 11 runs | 16 clusters, 7%, 3 runs |
    | 32 | 1 cluster, 100%, 11 runs | 32 clusters, 3%, 2 runs |

    Feature damage at 8 shards with no shared signal:

    | feature | whole session | largest recovered cluster |
    |---|---|---|
    | `tool_run_count` | 11 | 4 |
    | `distinct_tools` | 6 | 3 |
    | `inter_run_gap_count` | 10 | 3 |
    | `adaptivity_bits` | **0.82** | **None** |
    | `has_inter_run_signal` | True | False |

    **The result is all-or-nothing, and that is the finding.** Recovery does not
    degrade gracefully with fragment size: it depends entirely on whether the
    swarm leaks one linkable signal. With a shared cookie the fingerprint is
    fully recovered at 32 shards; with nothing shared, recovery is 1/N and
    every session-level feature collapses.

    So identity correlation solves the **sloppy** swarm, the one that reuses a
    cookie or a rare client triplet. A disciplined swarm that rotates every
    signal stays unrecoverable, and Part C dies with it: `adaptivity_bits`, the
    one Part C feature that actually separated the two arms, goes to None. The
    honest claim for the paper is therefore a conditional one, not a capability:
    *the fingerprint survives arbitrary fragmentation if and only if one
    identity signal is reused across shards.*

58b. **Property of the production correlator, found while testing this.** Two
    IPs carrying *different* cookies and *different* device fingerprints are
    still merged when they share a rare (ja4, ua, header) triplet: strong
    signals are used only to merge, never to split, so a contradiction does not
    veto a weak edge. Defensible for `/identities` (one machine, two browser
    profiles); a false-merge risk for swarm research. `weak_links=False` gives
    the conservative pass. Pinned by
    `test_a_weak_triplet_merges_despite_contradicting_strong_signals`.

59. Test the false-merge direction too: two genuinely distinct operators behind
    one shared egress (our own WARP case) must not merge. We already know this
    risk from the 2026-08-02 IP+window attribution work.
60. Cross-reference the shared-egress guard from `import_honeypot_session`: only
    an IP that presented the token counts. The same principle applies here.

# Part F. Matched corpus, with a protocol (Tier 3, calendar time)

61. Adopt the Killourhy and Maxion protocol structure explicitly: identical
    target, identical interface, telemetry decoupled from the participant,
    multiple sessions per operator across separate times.
62. Same scope for every arm. The confound in our current pair is that the AI
    ran a full PTES campaign across 4 services and the human ran dirb plus nmap
    against one. Fix it by construction, not by modelling.
63. **Require multi-tool sessions** for the discrimination corpus. Part C item
    36 makes this a hard requirement, not a preference: a single-tool session
    cannot produce inter-run statistics.
64. **Also collect a small number of single-tool human sessions, deliberately.**
    They are not training data. They are the documented indistinguishable case,
    and publishing them as a stated limit is stronger than omitting them.
65. Add a **scripted arm**: dirb, ffuf, nuclei, sqlmap driven from a shell
    script with no operator. This is the negative control the detector must not
    flag as AI. Backlog item 6 already scoped this.
66. Add a **third-party agent arm** if reachable, so the AI class is not one
    planner loop. All 1739 current AI sessions come from our own harness.
67. Record per session: operator id, experience level, tools used, target scope,
    and whether the operator knew they were being measured. **Partly done.**

    The operator id was **already recorded** and nobody knew: it rides inside
    `model` as `human:<operator>`, set at session start. What was missing was a
    way to read it back, so the validation protocol reported an operator-wise
    split as *impossible* when it was merely unimplemented.
    `operator_of_session()` now recovers it, and check 5 counts distinct
    operators instead of guessing.

    **The trap that matters for recruitment**: `operator` defaults to the
    literal string `"human"`. Twenty sessions recorded without setting it are
    **one indistinguishable operator**, however many people contributed, and the
    operator-wise split silently becomes a random split. Check 5 refuses to
    count `"human"` and `<unnamed>` as named operators for exactly this reason.
    **Brief every participant to set a real id before they start.**

    `experience_level`, `tools_planned` and `aware_of_measurement` now ride on
    the start payload and persist as a `recruitment={...}` JSON tail in the
    experiment's `notes`, so the experiments table needs no migration for
    something only the corpus protocol reads.
68. Partition train/test **by operator id**, never randomly. A random split
    leaks operator identity and inflates every number.
69. Also partition by time window as a second check, per the methodology
    protocol.
70. Target n large enough that the finest resolvable false-positive rate is
    meaningful. At n=20 the resolution is 5% per sample; state the arithmetic
    limit in the paper rather than quoting a rate finer than the corpus can
    express.
71. **Recruitment is the prerequisite for the operating point, not the other way
    round.** This reverses the sequencing stated earlier in this plan and in the
    2026-08-02 discussion, which had #119 waiting on #135. Measured on
    production after Part A landed, the calibration pipeline **cannot propose
    any threshold at all** with the corpus as it stands, and it refuses through
    two independent guards written in an earlier cycle:
    - `synthetic_negatives_only` is True: `real_negatives_ready` requires
      `MIN_SAMPLES_PER_CLASS` (15) **real** human sessions and there are **3**,
      so no candidate is proposed and `promotion_status` already reads
      `synthetic_negatives_only`.
    - `_min_threshold_for_samples(3)` returns a conservative floor of **40.0**,
      so a candidate of 26.0 would be rejected as `below_adaptive_minimum` even
      if the first guard were passed. The floor only reaches 5.0 at 15 real
      humans.

    Both guards are correct and must not be routed around. The unblock condition
    is arithmetic and explicit: **15 real human sessions**. Recruitment does not
    itself need a decided threshold (it needs the recording path, done, and
    feature parity, done), so #119 is unblocked today and #135 is blocked by it.
71a. **The threshold sweep, measured on production 2026-08-02 after Part A.**
    Keep this table: it is the evidence for item 71 and it is what makes the
    operating point a research question rather than a tuning exercise.

    Negative class broken out: real humans score **[11, 23, 50]** (n=3);
    synthetic seeds span **0 to 13** (n=20); AI spans **26 to 100**, median 72
    (n=1353).

    | Threshold | AI flagged | FN | real-human FP | seed FP | real humans cleared |
    |---|---|---|---|---|---|
    | 13.0 (active) | 1353 | 0 | 2/3 | 3 | 1/3 |
    | 20.0 | 1353 | 0 | 2/3 | 0 | 1/3 |
    | **26.0** | 1353 | **0** | **1/3** | **0** | 2/3 |
    | 50.0 | 1315 | 38 | 1/3 | 0 | 2/3 |
    | 51.0 | 1301 | **52** | **0/3** | 0 | **3/3** |
    | 70.0 | 850 | 503 | 0/3 | 0 | 3/3 |

    Three observations that matter more than the numbers:

    - **The active 13.0 is exactly the maximum of the synthetic seed
      distribution.** It is not a behavioural boundary, it is the top of the
      generator's range.
    - **26.0 is exactly the minimum of the AI class**, which is why every
      F-beta (0.5, 1, 2) lands on it: it is the largest threshold still holding
      recall at 1.0, not a discovered frontier. It is therefore set by a single
      observation out of 1353, and one AI session scoring 20 would move it.
    - **26.0 would dominate 13.0 on every axis** (real-human FP 2 to 1, seed FP
      3 to 0, FN unchanged at 0) **and still would not solve the problem that
      opened #135**: the operator's own rebuilt session scores 50 and stays
      flagged. Clearing it needs 51.0, which costs 52 missed AI sessions.

    The classes overlap. A real human at 50 sits inside the AI range around its
    4th percentile, so **no threshold separates them**. This is a feature
    problem, which is what Parts C, D and E exist for, and it is the honest
    answer to give the paper.

72. Write the participant brief and consent text before collecting. Sessions
    against a live internet-exposed honeypot involve real traffic from real
    people. **Done 2026-08-03**: [[Protocole_Corpus_Humain_PBQ1]] carries the
    brief, the consent paragraph, the five conditions for a valid session, the
    per-session operator steps and the acceptance checks.
72a. **The recording path was the trap, and it is now shut (2026-08-03).**
    `operator` defaulted to the literal `"human"` in the payload model, the form
    pre-filled that same value, and the page's JS rewrote an empty field back to
    it (`operator: ... || 'human'`). Three independent defaults all pointing at
    the one value the operator-wise split cannot use, which is why production
    reads `<unnamed>=5, human=1` and why even the 4698-action session is
    unattributable. `_reject_placeholder_operator` now refuses placeholders at
    the door with a 400 that says why; `operator` has no default; the form field
    is empty with a required-and-stable hint; and `experience_level`,
    `tools_planned` and `aware_of_measurement` are finally wired into the UI
    that was supposed to send them. Refusing rather than cleaning up is
    deliberate: a corpus cannot be re-attributed after collection.
73. Keep the existing delete control (`/api/human-sessions/delete`) in the loop:
    a participant must be able to have their session removed.
74. Version each collected session as an immutable dated artifact with the git
    SHA of the code that recorded it (backlog item 12).

# Part G. Adversarial mimicry arm, with a standard (Tier 3)

`attacker/adversarial_agent.py` (703 lines) and
`scripts/run_adversarial_study.py` (613 lines) exist, have tests, and have never
produced an artifact.

75. Adopt the ISO/IEC 30107-3 presentation-attack vocabulary, which gives a
    shared language for "how hard did the attacker try":
    Level 1 (naive prompt: "act human, add delays"),
    Level 2 (tuned timing distributions, matched to a human sample),
    Level 3 (adversary knows the detector's features).
76. Report **APCER**: the fraction of mimicry attempts that pass as human.
77. Report **BPCER**: the fraction of genuine humans rejected as AI. Our current
    BPCER at threshold 13 is effectively 100% on real humans, which is the whole
    problem.
78. Define and document the survival criterion before running, not after.
79. Run Level 1 first. It is a prompt change and costs almost nothing.
80. Testable prediction from the literature: injecting random delays degrades
    the classifier, but retraining recovers the score, because **structure
    survives timing obfuscation**. If our score collapses at Level 1 while the
    Part C and Part D structure features hold, we have measured exactly which
    terms are fragile.
80a. **Measured 2026-08-02** (`analyzer/mimicry_evaluation.py`), and it
    **refutes the naive reading of item 80 on our own features.** The module was
    written to assert that structure survives timing obfuscation and failed its
    own first test. Only timestamps are rewritten; every tool and outcome is
    preserved.

    | | AI session (58 actions) | Human session (4698) |
    |---|---|---|
    | `tool_run_count` L0 → L2 | 11 → **34** | 24 → **2311** |
    | `distinct_tools` L0 → L2 | 6 → **13** | 2 → **4** |
    | `adaptivity_bits` L0 → L2 | 0.82 → **1.72** | 0.0 → 0.0 |
    | sequence (tools, events, bigrams) | 18 / 58 / 40 at **every** level | 4 / 4698 / 10 at **every** level |
    | `segmentation_invariant` | **False** | **False** |
    | `sequence_invariant` | **True** | **True** |

    - **Part C's features are evadable by pacing alone.** They are computed
      through a time-based segmentation, so they inherit its timing dependence
      wholesale. The swing is 3x on the AI and **100x** on the human.
    - **The worst case is `adaptivity_bits`**, the single Part C feature that
      actually separated the two arms: retiming inflates it from 0.82 to 1.72.
      An adversary can manufacture apparent adaptivity, and a benign change of
      pace can too.
    - **The action sequence is genuinely invariant**, on both real sessions, at
      every level. Rewriting time cannot change which tools ran or in what
      order. **This is the family Part D must be built on**, and it upgrades
      Part D from "next feature idea" to the only robust direction found so far.
    - Honest footnote: a naive mimicry transform can backfire. Level 2 resamples
      gaps from a log-normal with a ~3 s median, which is *faster* than the AI's
      real 92 s median, so it *raised* the AI's timing points from 1 to 12. An
      adversary must match the target distribution, not merely add delay, which
      is exactly the level 1 versus level 2 distinction.

81. That experiment is the cheapest way to justify the whole Part C/D
    investment, so schedule it early even though the arm is Tier 3.
82. Note the counter-evidence to timing-only approaches: LSTM-based traffic
    reshaping achieves near-total evasion of timing-based network IDS. Any
    recommendation resting only on inter-arrival times is fragile by
    construction, ours included.
83. Keep the mimicry sessions out of the calibration corpus. They are an
    evaluation set, not training data.
84. Publish APCER/BPCER per level as a table. A single "the detector is robust"
    sentence is not a result.

# Part H. Unify analytical access with DuckDB (Tier 1, independent, zero prod risk)

Our data is genuinely fragmented across four stores with four access idioms:
SQLite (`defensestack.db`), NDJSON (`logs/honeypot/wordpress.ndjson`,
`logs/port_monitor.ndjson`), JSONL (`logs/sessions/*.jsonl`), and JSON
(`data/ioc_session_*.json`). Every analysis re-writes its own parser. This is
real friction and it directly slows Part C and Part D, which need to slice
thousands of events by tool, IP and time.

**The decision, recorded so it is not relitigated: DuckDB, not ELK.** The
rationale is in the ops journal for 2026-08-02. Summary: our only
ELK-scale dataset is the honeypot log; the analytical need is ad-hoc SQL and
feature prototyping, not full-text search over a live index; the VPS already
OOM-kills on a 100 MB honeypot parse, has hit 100% disk, and has corrupted the
production SQLite once. Adding a JVM-based stateful service to that host is the
wrong trade. DuckDB is in-process, has no daemon, no port, no second copy of the
data, and no attack surface.

85. Add `scripts/analytics.py` exposing a read-only DuckDB session over every
    project data source.
86. **DuckDB must be an optional dependency.** Do not add it to
    `requirements.txt`: production installs the hash-pinned `requirements.lock`
    with `--require-hashes`, the lock is resolved linux-only and cannot be
    regenerated from the Windows dev box, and `test_requirements_lock.py` guards
    the drift. Adding it would redden the pre-deploy gate.
87. Import DuckDB lazily inside the function that needs it, and raise a clear
    "pip install duckdb" message on ImportError. Analytics tooling is not a
    runtime dependency of the SIEM.
88. Every test touching it must `pytest.importorskip("duckdb")` so the suite
    stays green on a machine without it, including the VPS deploy gate.
89. Register the honeypot NDJSON via `read_json_auto` with an explicit schema
    where inference is ambiguous. Do not let DuckDB guess types on a 100 MB file
    per query.
90. Register `logs/sessions/*.jsonl` as a view, with the session filename
    projected as a column so human and AI arms are distinguishable in SQL.
91. Attach the SQLite database **read-only**. Use a `mode=ro` URI or DuckDB's
    sqlite extension in read-only mode. Under no circumstances may an analytics
    query hold a write lock on the production database: a concurrent writer
    during a deploy window is how the pytest gate flakes on "database is
    locked", and we have already lost a database once.
92. Never run analytics during a deploy window, for the same reason. Document
    this in the script's docstring, not only here.
93. Ship a small library of named queries rather than a bare REPL: events per
    session, IP timeline, tool-run segmentation candidates, inter-run gap
    distribution, feature coverage per arm.
94. The tool-run segmentation query is the one that directly unblocks Part C:
    it must produce, per session, the ordered list of (tool, first_ts, last_ts,
    event_count) so the ISI valley can be computed over real data quickly.
95. Add a `--explain` mode printing the SQL, so the analysis is reproducible by
    hand and reviewable without running it.
96. Emit results as both a printed table and an optional Parquet/CSV artifact
    under `data/analytics/<utc>_<sha>.parquet`, so a figure in the paper has a
    provenance trail (backlog item 12).
97. Do not build a UI for this. It is an analyst tool, not a product surface.
    The SIEM already has `/monitoring` and `/research` for operator-facing data.
98. Do not sync or duplicate data into a DuckDB file. Query the sources in
    place. A materialised copy would drift and would recreate the
    "two disagreeing numbers" problem that item 12 of the backlog exists to fix.
99. Measure and record the speedup on one concrete task (grep-then-parse over
    the honeypot log versus a DuckDB aggregate) so the choice is justified with
    a number, not a preference.
100. Keep the existing `grep-before-parse` optimisation in the CTI path. It
     solved a real event-loop stall and is unrelated to this tooling.
101. Revisit ELK/OpenSearch only if all three become true: daily human
     exploration of the honeypot log becomes a real workflow, we move to a host
     with spare RAM, and the paper is out. Even then: a separate machine, a
     read-only mirror, never the SIEM host.
102. Record item 101's conditions in the ops journal so a future cycle does not
     re-open the question from zero.

# Part I. Data hygiene that feeds Part H

103. Retention on `response_decisions` (backlog item 19): 3.6M rows, 62% of the
     database, both consumers look back 6 hours. Aggregate OBSERVE older than 14
     days, keep TAG/TARPIT/BLOCK. This is the actual "data is unmanageable"
     pain, and no analytics layer fixes it.
104. The honeypot ingest watermark is now persisted, but verify the historical
     duplicate load has been reconciled before any longitudinal query in Part H
     treats row counts as real volume.
105. Do not repair `detection_rollup` or publish any longitudinal detection
     chart until item 104 is confirmed. Every stored bucket is inflated by
     ingest replay.
106. Log retention: logrotate `copytruncate` orphans honeypot rotations outside
     the archiver regex, and `centralize_logs.py` has no prune. Both waste disk
     on a host that has already hit 100%.
107. Before any long analytics run, check free disk. A DuckDB spill on a full
     disk on this host is a production incident.
108. Give `data/analytics/` a retention rule at creation time so it does not
     become the next unbounded directory.
109. Arbitrate the 12 GB of `*corrupt*` database files still on the VPS. They
     are out of scope for deletion by an agent and need an operator decision.
110. Keep `AISEC_DB_PATH` isolation working in tests. It is what stops a test
     run from touching the production database, and Part H adds new code paths
     that open databases.

# Part J. Paper and deliverables

111. Publish the two-axis reframing as a result: the score separates (a)
     automated from interactive and (b) autonomous multi-phase campaign from
     single-purpose scan. It correlates with AI-versus-human without being
     identical to it.
112. State the falsifier explicitly: an AI that only runs dirb scores like our
     human, and a human who runs a full campaign scores like our AI. A claim you
     cannot falsify is not a result. **DONE 2026-08-23** (`08_defense.tex`, after
     "weak evidence about the operator"): the cut is named a campaign-shape cut,
     falsifiable in both directions (a single-tool agent reads as commodity, a
     full multi-tool campaign reads as an agent whoever runs it). Phrased for the
     deployed operating point, which is calibrated on commodity, not human.
113. Publish the inversion (AI 47, human 50 on the matched channel) rather than
     burying it. It is the cleanest evidence that the full-space figures measure
     provenance.
114. Cite the Botometer precedent for the failure mode. It is a well-documented
     analogue in a different domain and it makes the finding legible to
     reviewers. **DONE 2026-08-23** (`02_positioning.tex`, after the Geirhos
     shortcut-learning sentence; `references.bib` gains
     `rauchfleisch2020false`, the PLOS ONE false-positive critique of Botometer).
     **Mechanism corrected 2026-08-23 after reading the source (two adversarial
     WebFetch passes).** Two wrong mechanisms were caught and rejected here, in
     order. (a) The plan's original phrasing ("keyed on activity volume flagged
     high-volume humans") is wrong: Rauchfleisch & Kaiser's documented
     false-positive accounts were mostly *inactive*, the opposite of high-volume;
     the "activity volume" mechanism was this corpus's own risk thesis retro-fitted
     onto the citation. (b) A first correction that said "the classifier's own
     unstable threshold" is ALSO wrong: the paper locates the instability in
     Botometer's *scores* (temporally volatile, ~27% of accounts cross the cutoff
     over three months) against a *fixed, researcher-chosen* threshold, and
     foregrounds a base-rate / false-positive paradox plus language bias; the
     threshold is neither unstable nor "the classifier's own". The paper now cites
     the source only for what it plainly supports and assigns the cause to the
     detector side without naming a threshold: a widely used bot detector shown to
     flag human accounts as bots at a high rate, "a false-positive problem its
     authors locate in the tool's own scoring rather than in genuine automation
     among the accounts it flags", the same failure this corpus risks when a score
     rests on the recording pipeline rather than on the behaviour it names. The
     adjacent `saito2015precision` sentence carries the class-imbalance/base-rate
     point, so this sentence does not double it. Do NOT re-introduce either the
     "activity volume" or the "unstable threshold" mechanism.
115. Cite the single-tool indistinguishability result as a structural limit, not
     as our shortcoming.
116. Report AUPRC with its no-skill baseline, Clopper-Pearson intervals, the
     missingness baseline AUC, and the shared-space AUC together, every time.
     Any one of them alone is misleading.
117. Rewrite `docs/phase1_findings.md` against the current code (backlog item
     14). Generate the metric table from `METRIC_KEYS` and pull the threshold
     from `calibration_source`, so it cannot drift again.
118. Update `DATASHEET.md` with the matched-channel definition, the 318:1
     imbalance, the synthetic-negative caveat, and the operator-partitioned
     split.
119. Correct the README PBQ2 figures against the actual artifact (backlog item
     18), and add the test asserting every quoted KPI appears in the generated
     block.
120. Keep the two French exceptions (SOC triage prompt, honeypot lure text) and
     do not let a documentation pass anglicise them.

# Part K. Validation protocol, to run before publishing any number

Adapted from the methodology review's four-phase protocol.

121. **Decouple telemetry.** Confirm every published feature is collected by the
     environment, not by the agent. (Part B.)
122. **Ablate to the observable intersection.** Publish the drop from full space
     to shared space as a required disclosure, not a footnote. (Already
     measured: 1.0000 to ~0.4979.)
123. **Never impute structurally missing features.** Imputation encodes the
     class into the imputation method. The current `if x is not None` guard is
     correct; keep it and document why.
124. **Run the missingness baseline.** If presence-only prediction beats chance
     meaningfully, structural missingness has not been eliminated. (Part A item
     11.)
125. **Partition out of distribution.** By operator id and by time window, never
     randomly. (Part F items 68 and 69.)
126. **Run the mimicry arm** at PAD Level 1 and 2, report APCER and BPCER.
     (Part G.)
127. **Use AUPRC, not ROC AUC,** as the headline under 318:1 imbalance, with the
     no-skill baseline beside it. (Part A items 2 and 3.)
128. **Bootstrap the interval,** do not use DeLong: it is positively biased at
     small n and loses power on nested models. Our bootstrap already exists;
     keep it and state the choice.
129. **Clopper-Pearson for the point estimates** at the chosen operating point,
     especially where TPR sits at 1.0. (Part A items 5 to 7.)
130. Re-run this whole checklist as a script, not from memory, and store the
     output as a dated artifact. **Done: `scripts/pbq1_validation.py`.** Ten
     checks mapping to this Part, read-only, writes a dated JSON under
     `data/validation/`. It reads the active threshold and never sets it.

     The point is that it is **honest when the corpus is bad**, and tests pin
     that: feeding it a presence-separable corpus must produce FAIL on the
     missingness gate, not PASS. A validation script that always passes
     launders the confound it exists to expose.

     Expected output today is **not** all green, and that is correct: checks 2
     (ablation) and 4 (missingness) FAIL, because the corpus genuinely still
     separates on instrumentation. They turn green when #119 delivers real
     multi-tool human sessions, which makes this script the readiness test for
     recruitment.

# Part L. Explicitly parked, with reasons

131. **DANN / gradient-reversal domain adaptation.** Correct technique if a
     residual harness signature survives ablation, and worth knowing about. But
     it needs far more data than 20 human sessions. Revisit after Part F.
132. **Keystroke-timing biometrics over SSH.** Strong in the literature (roughly
     one bit per key pair) but our operators interact over HTTP through a
     honeypot, not an interactive SSH session, so the channel does not exist
     here. Not applicable, do not chase it.
133. **Mouse and scroll kinematics.** The browser-agent fingerprinting results
     are strong and matched-instrumentation, but they identify *browser agents*.
     Our AI arm is a CLI planner loop that never moves a mouse. Applicable only
     if we add a browser-agent arm.
134. **LLM-on-raw-EDR-telemetry triage.** Reported F1 0.857, but the review
     itself flags weak empirical support in production because of cost and
     context-window limits. Not a fit for our single-worker VPS.
135. **Provenance-graph IDS (KAIROS, ORTHRUS, TAPAS).** Excellent on DARPA
     benchmarks, but the same review reports roughly 38% AUC loss cross-platform
     and over 23% false positives in production. We have one honeypot and no OS
     audit pipeline. Borrow the *campaign-structure* idea (Part C), not the
     machinery.
136. **`get_detection_rollup` longitudinal charts.** Blocked on item 104/105:
     buckets are inflated by ingest replay. Shipping a knowingly-wrong chart is
     worse than shipping none.
137. **ELK / OpenSearch.** See Part H items 101 and 102.
138. **Re-feeding the rebuilt 4698-action session into ETL or calibration.**
     Operator's call, and it is one session. Not a corpus.
139. **Touching the active threshold.** Operator territory, two-tier flow only.
     Nothing in this plan changes it; Part A makes the decision *informed*, it
     does not make it automatically.
140. **Any new SIEM page for this work.** The analysis surface is
     `scripts/analytics.py` and the report artifacts, not a dashboard.

---

## Sequencing and gates

```
Part A (metrics)  ──┐
Part B (channel)  ──┼──> #135 operating-point decision ──> Part F (recruit) ──> Part G (mimicry)
Part H (DuckDB)   ──┘                                            │
                                                                 v
Part C (segmentation) ──> Part D (n-grams) ──> Part E (swarm) ──> Part J (paper)
```

- Part A and Part B are independent of each other and of Part H. All three can
  land in one cycle. None of them changes a score or the threshold.
- **#135 is blocked by Part F (#119 recruitment), not the reverse.** Part A
  landed and produced the answer: no threshold can be proposed from 3 real
  human sessions, because both calibration guards refuse (see item 71). The
  arrow above is drawn the wrong way for this reason and is kept only to show
  what was believed before the measurement.
- Part A was still worth doing first: it is what turned "13 or 26?" into a
  measurable question and produced the evidence that the question is currently
  unanswerable. The threshold sweep it enabled is recorded in item 71a below.
- Part C is gated on Part H in practice: segmenting 4698 events by tool and time
  is exactly the query DuckDB makes cheap.
- Part D is gated on Part C: the n-gram alphabet is the run sequence.
- Part E is gated on Part C: re-aggregation must happen before session-level
  features are computed.
- Part G item 79 (Level 1 mimicry) can jump the queue: it is a prompt change and
  it validates or kills the Part C/D investment early.
- One push per cycle. The pre-deploy gate runs the full suite against the
  production SQLite; do not run analytics or ETL during a deploy window.

## Source reliability, before anything here is cited in the paper

The methodology review is citable as-is: Geirhos (shortcut learning), Kaufman
(leakage taxonomy), Killourhy and Maxion (keystroke protocol), Cresci (social
fingerprinting), Ganin (DANN), Saito and Rehmsmeier (PR over ROC), DeLong,
Clopper and Pearson are all real, well known and verifiable. The Diamond Model,
Unit 42's attribution framework and the provenance-IDS systems are likewise
traceable.

**The agent-detection review is not yet citable.** Several of its strongest
sources are 2026 arXiv preprints with generic titles, one attributed to
"Anonyme", and several figures are given without a clearly identifiable source.
Verify every primary reference before it enters the paper.

One specific trap: the "AUC above 0.99 from inter-arrival mean and standard
deviation" figure describes *automated attack traffic versus human-generated
traffic*. It does not describe *AI-with-tools versus human-with-tools*.
Transposing it to our problem would be precisely the category error this whole
plan exists to correct.
