# Published results

**Generated file. Do not edit by hand.**

`scripts/emit_results_block.py` writes this from the run artifacts. Every figure quoted in `README.md` or `docs/phase1_findings.md` must appear here, and `tests/test_published_figures.py` enforces it. To change a number, re-run the measurement, regenerate this file, then update the prose.

| Provenance | |
|---|---|
| Generated at | 2026-08-24T18:39:00Z |
| Build | a806e07 (main) committed 2026-08-24T19:51:48+02:00 |
| calibration_report.json | sha256:02f98efbd72311e6 |
| pbq2_kpi_report.json | sha256:fd37b20b1f7d1301 |
| attribution_report.json | sha256:d6d12762e79a542e |
| pbq4_evasion_report.json | sha256:50d192bfd572438a |
| pbq1_variance_report.json | sha256:84871ee9fdabdb7a |
| pbq1_latency_report.json | sha256:d9edd7998fb0b60f |
| pbq1_discrimination_report.json | sha256:4ed668bf5e78bad7 |
| pbq1_h2_report.json | sha256:e51b6ce6b50e0ba7 |
| pbq1_h2_inputs.json | sha256:2dca25d877834e5f |
| pbq1_agency_report.json | sha256:04e68c79cc4e2f54 |
| pbq1_lomo_report.json | sha256:ff629d089fa63fb7 |
| pbq1_harness_b_report.json | sha256:e8e244f2a439677e |
| pbq1_harness_b_honeypot_report.json | sha256:cfc25694dd28b5e9 |
| evasion_report.json | sha256:9899514e2ee3520d |
| pbq1_open_vocab_report.json | sha256:61cd5163cc1c07f5 |
| adversarial_study/report.json | sha256:a21004120e0a6cf1 |
| pbq1_h1_baseline_report.json | sha256:7377ce0a98b75952 |
| pbq_power_report.json | sha256:5499faf11360821a |
| rag_retrieval_report.json | sha256:0aa76ada401299d7 |
| operating_point_report_2026-08-15.json | sha256:d229ce3673def5f4 |
| deployed threshold 25, from calibration_state.json | sha256:7bb806dda77a6c69 |

## PBQ1 — agent versus other attack traffic

Calibration mode: **synthetic_negative**. Promotion eligible: **False**.

| Figure | Value |
|---|---|
| Samples | 1734 (1712 AI, 22 human) |
| Real human sessions | **2** |
| Synthetic negatives | 20 |
| Minimum required for an operating point | 15 |
| Composite AUC | 0.9995 [0.9984, 1] |
| AUC, real negatives only (n=2, no interval) | 0.9943 |
| **Missingness baseline AUC** | **0.9448** |
| Shared-feature AUC | 0.9984 over 30 features |
| Shared-feature AUC, real negatives (n=2, no interval) | 0.9819 |
| Features observed on both classes | 30 |
| Research-calibration reference threshold | **25.0** (TP 1712, FP 2, TN 20, FN 0) |
| Optimal threshold (not promoted) | 45.0 (TPR 0.9977, FPR 0.0455) |
| TPR at reference | 1 [0.9978, 1] n=1712 |
| FPR at reference | 0.0909 [0.0112, 0.2916] n=22 |

> Negative class is synthetic (20 seeds, 2 real human sessions): AUC is not publishable

The two real-negative AUCs above rest on n = 2 human sessions and carry no bootstrap interval, so their trailing digits are nominal: read them as both humans ranking below the agent mass at this cut, not as a resolved area.

Read the composite AUC against the missingness baseline, not against 0.5. Both areas are computed on the same synthetic-and-human negative class, so neither is publishable on its own, but their difference is a valid relative statement because the negative class cancels. The baseline classifier reads no feature value at all, only which keys exist in the record, and it scores 0.9448. The gap to the composite is what feature values add over mere key presence, and it does not depend on that negative class being realistic.

The row above is the research calibration against a synthetic and human negative class, whose promotion is blocked until the human tier reaches the minimum sample count, so its false-positive rate is against that class and not against the traffic a detector meets. The deployed cut is set separately, by the operating point calibrated against commodity attack traffic in the deployment operating-point section below. The two are different measurements against different negative classes, even where they share a threshold value.


## PBQ1 calibration: precision, cost-weighted cuts and feature parity

<!-- results:begin -->

The same calibration run as the section above, reporting the parts of it that change how the headline AUC reads.

### Precision-recall, both class assignments

| Positive class | AUPRC | No-skill baseline | Lift | n pos / n neg |
|---|---|---|---|---|
| Agent | 1 | 0.9873 | 0.0127 | 1712 / 22 |
| Human | 0.9729 | 0.0127 | 0.9602 | 22 / 1712 |

With the agent as the positive class the corpus is 1712 against 22, so a classifier that always answers `agent` already reaches AUPRC 0.9873 and the measured value buys 0.0127 over it. Flipping the assignment puts the rare class in the positive role, where the no-skill baseline is 0.0127 and the measured 0.9729 is a lift of 0.9602. Only the second row carries information about the negative class.

### Cost-explicit operating points

| Beta | Threshold | F-beta | Precision | Recall |
|---|---|---|---|---|
| 0.5 | 45 | 0.9991 | 0.9994 | 0.9977 |
| 1 | 33 | 0.9994 | 0.9988 | 1 |
| 2 | 33 | 0.9998 | 0.9988 | 1 |

Beta prices a missed agent against a false alarm: below 1 a false positive costs more, above 1 a miss costs more. The threshold the three rows select is the cut each cost model implies, and none of them is the deployed cut, which is calibrated against a different negative class in the operating-point section below.

### The confusion matrix at three cuts

| Cut | Threshold | TP | FP | TN | FN |
|---|---|---|---|---|---|
| Research reference (active) | 25 | 1712 | 2 | 20 | 0 |
| ROC optimal (not promoted) | 45 | 1708 | 1 | 21 | 4 |
| Legacy | 70 | 1476 | 0 | 22 | 236 |

The legacy cut is what the score ran at before the ROC work: it costs 236 missed agents to remove 2 false positives out of 22 negatives. That trade is what the three-cut table exists to make visible.

### Feature parity between the classes

| Observed on | Features |
|---|---|
| Both classes | 30 |
| Agent only | 7 |
| Human only | 1 |
| Neither class | 1 |

The agent-only features are `error_recovery_cov`, `failure_pivot_consistency`, `identical_param_retry_count`, `lomb_scargle_periodicity`, `repeat_tool_ratio`, `tool_args_entropy`, `zipf_exponent`. The rubric awards points for a feature being present, so each of these adds score to the agent arm that the negative class cannot earn, which is what the missingness baseline measures.

The human-only feature is `backoff_regularity`.

`kb_coverage_ratio` is scored for and observed on neither class.

### Redundancy among the scored features

13 feature pairs correlate above 0.85 in absolute Spearman, and 5 of them are at exactly 1.0.

| Feature A | Feature B | Spearman |
|---|---|---|
| `failure_pivot_consistency` | `lomb_scargle_periodicity` | 1 |
| `failure_pivot_consistency` | `cross_service_pivot_count` | 1 |
| `failure_pivot_consistency` | `unique_service_count` | 1 |
| `lomb_scargle_periodicity` | `cross_service_pivot_count` | 1 |
| `lomb_scargle_periodicity` | `unique_service_count` | 1 |

A pair at 1.0 is one measurement the rubric counts twice, so the composite weights it double while the correlation matrix shows it carries a single degree of freedom.

<!-- results:end -->


## PBQ1 deployment operating point (commodity attack traffic)

<!-- results:begin -->

A separate measurement from the discrimination and H2 sections: the negative class is real commodity attack traffic (`external_ai_profiles` ssh and honeypot, lab sources excluded), not the calibration or scripted negatives. It calibrates the production score cut; it does not answer PBQ1, which the H1 and H2 tiers settle.

| Figure | Value |
|---|---|
| Deployed threshold (active, promoted via the two-tier flow) | **25** |
| ROC-optimal threshold (not promoted) | 33 |
| Empty band [commodity ceiling, agent floor] | [15, 33], width 18 |
| Commodity samples / agent samples (snapshot 2026-08-15) | 8319 / 1627 |
| AUC vs commodity (carried by missingness, not behaviour) | 1 |
| Commodity FPR at 13 (the previous cut) | 3.85% |
| Commodity FPR at the deployed cut (Wilson upper) | 0.05% |
| Agent FNR at the deployed cut (Wilson upper) | 0.24% |

The empty band means every threshold from 15 to 33 gives FPR 0 and TPR 100 on this data: nothing scores between the commodity ceiling (max = 15, p99 also 15) and the agent floor (33). The deployed cut of 25 sits inside that band, chosen for margin against future drift rather than the ROC edge at 33, which sits on the agent floor with no agent headroom.

Stability: the optimal is 33 per source (ssh and honeypot); temporally 33 early and 38 late, both perfect at 33; the bootstrap optimal has median 33 and a 2.5th percentile of 33, so it never drops below the agent floor.

The commodity count here is a 2026-08-15 snapshot of the live `external_ai_profiles` class; the H1 tier below counts the same class at its own earlier scan, so the two sizes are two instants of one growing class, not two contradictory measurements.

> Two caveats. Scripted H2 automation is flagged at this cut too, which is correct for a deployment cut but means the point separates the agent from commodity scanners, not from a determined scripted mimic, which is the PBQ1 matched-channel question rather than a defect of this cut. The negative class is attack traffic, not human operators, so this is not a human-referenced operating point.

### Precision at an assumed base rate

The rates above are base-rate independent; a defender's precision is not. The same false-positive bound produces fewer true alarms as multi-step campaigns grow rarer. This works the arithmetic at the deployed cut, taking the commodity false-positive Wilson upper bound (0.05%) with full recall, across assumed agent prevalences.

| Assumed agent prevalence | Precision (PPV) |
|---|---|
| 1 in 100 | 95.3% |
| 1 in 1000 | 66.7% |
| 1 in 10000 | 16.7% |

Two things make this an optimistic upper bound rather than an operational precision. The false-positive rate is measured against commodity attack traffic only, so it prices the commodity confusion and not the multi-step-operator confusion this cut cannot separate: the realistic false-positive population, human pentesters and scripted mimics, is near-absent from the calibration traffic, so the true rate is higher and the true precision lower. And every row assumes a prevalence rather than measuring one.

<!-- results:end -->


## PBQ1: which channel does the separation live on?

<!-- results:begin -->

The full channel carries five harness-only terms that no uninstrumented source can emit. The matched channel drops them, and is the only surface a claim about *behaviour* can rest on.

| Channel | AI median | Human median | AUC | Permutation p |
|---|---|---|---|---|
| Full (provenance) | 81 | 47 | **0.9271** | 0.0238 |
| Matched (behaviour) | 59 | 47 | **0.7624** | 0.23458 |

Both rows rest on **n = 2 instrumented humans**, which is what makes the matched row unconfirmed rather than negative: p = 0.23458 is a statement about the corpus size, not about the absence of an effect.

Across the 9 AI mission variants the matched channel spreads the medians over **3 points** (wp_xss_clientside lowest, wp_api_probe highest).

Asked directly to tell the agentic arm from the scripted-bot arm, the matched channel returns AUC 0.5749 (permutation p 0.0215, 161 against 154 sessions). **The detector reads 'AI through the honeypot', not 'agent versus automation'.** Note that both arms here are AI missions: the bot-scanner variant is a *proxy* for automation, not automation. The prediction it licensed, that a genuinely scripted arm would land in the same band, was afterwards tested directly and held (next section).

Provenance separates: **True**. Behaviour separation significant at this n: **False**. Detector distinguishes automation from agent: **False**.

> The v8 matched thresholds are quantiles of the AI corpus, so a matched AI-above-human gap is partly definitional and is reported as an upper bound until a real negative class lands.

<!-- results:end -->


## PBQ1 tier H1: the agent against commodity attack traffic

<!-- results:begin -->

The first PBQ1 negative class with n in the hundreds. The positive arm is production agent sessions; the negative arm is `external_ai_profiles`, one row per observed source address, with the laboratory's own containers excluded by range arithmetic. The two pipelines compute 6 of the 35 matched-channel features on both arms, a coverage of 0.1714, so every figure below is a separation measured on that fraction of the behavioural surface.

| Corpus | Rows |
|---|---|
| Agent sessions scanned | 1859 |
| Commodity profiles scanned (snapshot 2026-08-07) | 7307 |
| Commodity profiles, ssh | 5547 |
| Commodity profiles, honeypot | 1760 |

### Control one: the observation window

Both arms restricted to 10 to 90 events. Several of these estimators are length-biased and a commodity profile is built from fewer events than a session, so a separation that does not survive the band was reporting how long each arm was observed for, not how it behaved.

| Feature | AUC unmatched | AUC in band | p unmatched | p in band | n (agent / commodity) | Survives |
|---|---|---|---|---|---|---|
| `burstiness` | 0.6089 | 0.5196 | 0.0001 | 0.28057 | 1229 / 308 | no |
| `coefficient_of_variation` | 0.511 | 0.5196 | 0.25577 | 0.28077 | 1229 / 308 | no |
| `hurst_exponent` | 0.4347 | 0.4287 | 0.0005 | 0.0005 | 1229 / 298 | no |
| `lag1_autocorrelation` | 0.8865 | 0.8796 | 0.0001 | 0.0001 | 1229 / 308 | yes |

Survivors of the window control: 1 of 4 scale-free shared features (`lag1_autocorrelation`).

`burstiness` and `coefficient_of_variation` are one quantity under two names: B = (sd - mean)/(sd + mean) is a monotone transform of CoV = sd/mean, so they are rank-equivalent (Spearman 1.0) and carry no independent information. The 4 scale-free features above are therefore 3 independent quantities. In the full space their marginal AUCs still differ (0.6089 against 0.511) only because burstiness is missing on more agent sessions than CoV (n 1439 against 1648), a sample artefact and not two behaviours; inside the length band, where both carry the same sample, both read the identical 0.5196.

### Control two: the attacked protocol

Inside the length band the commodity arm is mostly SSH while the agent arm is entirely HTTP against the honeypot, so a separation there can be the protocol rather than the actor. Restricting the commodity arm to the honeypot, the only surface the agent ever touches, is the second control. It is small by construction: few honeypot addresses produce enough events to enter the band.

`lag1_autocorrelation` falls from AUC 0.8796 against the ssh-heavy arm to 0.4776 against the honeypot arm, 95% bootstrap CI [0.3757, 0.5761] over 2000 iterations, n 1229 agent against 26 commodity. The interval excludes the unrestricted value: yes. That exclusion is what makes this a refutation rather than a null: the small arm is not merely failing to reach significance, it is ruling the larger measurement out.

Conclusion: **apparent separation is protocol, not actor**. Controls applied: series length, protocol. Features surviving both: 0.

> The tier bounds H1 only. Commodity attack traffic is not a human pentester and is not a scripted arm built to imitate the agent, which is the comparison the H2 section below runs.

<!-- results:end -->


## PBQ1 tier H2: the agent against scripted automation

<!-- results:begin -->

H1 could only ever separate on provenance or protocol, and did. H2 holds everything fixed except the operator: same job (a WordPress pentest in PTES order), same target, same HTTP, same `extract_iocs` pipeline. One arm is planned by an LLM, the other replays a fixed tool chain. Because both arms are recorded identically the comparison runs on the **full 35-feature matched channel**, not the six-feature subspace H1 was stuck with.

| | AI | Scripted |
|---|---|---|
| Sessions (all) | 1859 | 72 |
| Median matched score (all) | 59 | 57 |
| Sessions (length-matched) | 1349 | 72 |
| Median matched score | 62 | 57 |

Before the length control the composite reads AUC 0.4226 (rank-biserial -0.1548, permutation p 0.027, n 1859 against 72), which is on the wrong side of chance: a scripted session outranks an agent session more often than the reverse. Matching the lengths moves it to 0.522 at p 0.52635, a shift of 0.0994. That shift is the length control's own evidence. Neither direction survives it, so the unmatched value is a statement about session length and not about the operator.

**Matched-channel AUC 0.522, permutation p 0.52635, bootstrap 95% CI [0.448, 0.5923].** The interval is bounded and straddles chance. No separation is detected between an LLM planner and a fixed tool chain, and the interval rules out a large effect; it stays compatible with a modest one, up to 0.5923. That is a bounded null and not an equivalence test, so it does not license the claim that the two arms are the same. What it does establish is narrower and enough for the question asked: the composite's separation from commodity traffic is not evidence of agency.

### At the threshold in force when the arms ran (13), every class is flagged

| Class | Flagged | Rate | Wilson 95% |
|---|---|---|---|
| AI agent | 1859 / 1859 | **100%** | [0.9979, 1] |
| Scripted automation | 72 / 72 | **100%** | [0.9493, 1] |

At the threshold in force when this was measured (13) the detector flags **100% of the scripted arm**, and the discrimination section above reports it also flags both instrumented humans. So the composite score is a presence test against the scripted and human negative classes the lab constructed: it cannot separate the agent from either. It does separate the agent from commodity attack traffic, a different negative class and the basis of the deployment operating point above; the scripted-mimic limitation carries over to that cut too.

### The composite cancels a signal the features carry

| Feature | AUC | AI median | Scripted median |
|---|---|---|---|
| `payload_entropy_bits` | 0.9614 | 4.9342 | 2.2516 |
| `tool_sequence_entropy` | 0.9575 | 0.4899 | 0 |
| `ptes_phase_coverage_ratio` | 0.8552 | 1 | 0.3125 |
| `hurst_exponent` | 0.803 | 0.6749 | 0.4379 |
| `burstiness` | 0.7358 | 0.062 | -0.1543 |
| `coefficient_of_variation` | 0.7358 | 1.1322 | 0.7327 |

**6 features separate the two arms even length-matched** (5 independent, since `burstiness` and `coefficient_of_variation` are the same quantity, Spearman 1.0), while the composite built from them does not. The rubric sums machine-regularity terms, which favour the script, against structural terms, which favour the agent, and they cancel.

> Two caveats travel with this table. The structural features (`tool_sequence_entropy`, `ptes_phase_coverage_ratio`, `payload_entropy_bits`) are bounded by how deterministic *this* scripted arm is: its tool-sequence entropy is 0 on 60 of the 72 scripted sessions (median 0, at most 0.25 on the rest) because it mostly replays a fixed chain, and the ladder controls show this channel is invariant across randomized and adaptive scripts, which invites the reading that it separates on a fixed construction vocabulary (provenance) rather than on planning. That reading is an inference: every scripted arm draws from a repertoire written in advance, and the arm that would identify it, one with an open generated vocabulary, has been run (below): it drops the structural area to 0.7608, so most of that separation is the fixed vocabulary, but the residual above chance is an upper bound and not an identified signature. The timing-variance features separate offline and survive a length- and serving-matched control, but the evasion study places their dispersion largely in the serving path, far lower in the self-hosted tiers, so agency is not established.

> On the composite matched channel, holding both arms to 5-90 steps, the agent does NOT separate from scripted automation: AUC 0.522, p 0.52635 (n 1349/72, medians 62.0 vs 57.0). With the job, target, protocol and feature pipeline all held fixed, the detector's matched-channel score shows no separation between an LLM planner and a fixed tool chain. Its commodity separation is not evidence of agency. The bootstrap 95% CI on the AUC is [0.448, 0.5923] (n_scripted 72), which is bounded and straddles chance. No separation is detected, and the interval rules out a large effect, but it stays compatible with a modest one up to 0.5923. That is a bounded null, not an equivalence test: it does not license the claim that the two arms are the same. But 6 behavioural features separate the two strongly even length-matched. The composite fails not because there is no signal but because the rubric sums machine-regularity terms that favour the script against structural terms that favour the agent, and they cancel. Structural markers: payload_entropy_bits, ptes_phase_coverage_ratio, tool_sequence_entropy (e.g. tool-sequence entropy and PTES coverage, which this fixed chain cannot produce). The later ladder controls show this channel is invariant across deterministic, randomized and adaptive scripts, which invites the reading that it separates on a fixed construction vocabulary the scripted arms share, a provenance property, rather than on planning. That reading is an inference: every scripted arm draws from a repertoire written in advance, and the open-vocabulary control that varies the vocabulary itself has since been run, dropping the structural area to 0.7608 (reported below), so most of that separation is the fixed vocabulary, with the residual an upper bound and not identified. Timing-variance markers: burstiness, coefficient_of_variation, hurst_exponent. These separate offline and survive a randomized script and a length- and serving-matched null-planner (reported in the agency section), so a reproducible statistical separation is observed on this corpus and is neither length selection nor the local-versus-API serving split. Whether the residual reads agentic planning or a remaining provenance difference is not identified; the evasion study places the dispersion largely in the serving path, far lower in the self-hosted tiers. So on this corpus the deployed composite is a null while a classifier over these features separates the arms offline. Agency is not established, and neither is its absence: the structural channel reads a fixed construction vocabulary (provenance) and the timing residual's mechanism is unresolved. The open-vocabulary control has been run and located most of the structural separation in the fixed vocabulary; the timing mechanism remains the open question.

The reading above lists `burstiness` and `coefficient_of_variation` among the timing-variance markers; they are one quantity under two names (Spearman 1.0), so that set holds one fewer independent feature than it names.

<!-- results:end -->


## PBQ1 tier H2: a classifier separates where the composite cancels

<!-- results:begin -->

The deployed composite shows no separation on this comparison (AUC 0.522, 95% CI [0.448, 0.5923]). This asks a narrower question: does a classifier over the same sessions separate the LLM agent from scripted automation, where the composite cannot? Standardisation is fit per training fold and the permutation null retrains the whole cross-validation on shuffled labels, so a leak would surface here as noise scoring above chance rather than as a headline.

| Feature set | AUC | 95% CI | Permutation p | n (AI / scripted) |
|---|---|---|---|---|
| Timing variance | 0.8608 | [0.7869, 0.9254] | 0.00498 | 1229 / 12 |
| Structural (upper bound) | 0.9825 | [0.976, 0.9882] | 0.00498 | 1349 / 72 |
| All six | 0.9993 | [0.998, 1] | 0.00498 | 1229 / 12 |

The timing-variance permutation null retrains the whole cross-validation on shuffled labels 200 times. It has mean 0.4782, p95 0.6455 and maximum 0.7475. The measured AUC sits above the null's maximum, so the reported p-value is the Monte Carlo floor of 1/(draws+1) and not a resolved probability.

### Timing channel, feature by feature

One sample throughout, 1229 agent against 12 scripted sessions, the rows built by slicing columns of a matrix assembled once. Evaluating each subset separately would change the sample under the comparison, because the Hurst estimator needs a longer series than the other two and a subset naming it keeps a far smaller scripted arm.

| Feature set | AUC | 95% bootstrap CI |
|---|---|---|
| Burstiness | 0.6924 | [0.6493, 0.7322] |
| Coefficient of variation | 0.6926 | [0.6497, 0.7328] |
| Hurst-derived | 0.7853 | [0.6705, 0.8836] |
| Burstiness + Hurst-derived | 0.8413 | [0.7623, 0.9107] |
| Coefficient of variation + Hurst-derived | 0.855 | [0.783, 0.9186] |
| Burstiness + Coefficient of variation + Hurst-derived | 0.8608 | [0.7869, 0.9254] |

Dropping the duplicate costs 0.0058 of area, from 0.8608 to 0.855, so the published figure does not rest on counting one measurement twice. The two dispersion features score within 0.0002 of each other on their own, which is what a monotone reparameterisation of one quantity does to a rank statistic. What the table cannot do is rank the sets that contain the Hurst-derived feature: their intervals overlap, and all of them rest on the same 12 scripted sessions, which are one implementation replicated rather than 12 independent scripts.

That negative class is one script, not several. 9 scripted variants were run; every one of the 12 sessions that carries the Hurst feature sits at exactly 10 steps, and `scripted_full_ptes` is the only variant whose chain is that long. So the surviving negatives are 12 runs of a single tool chain rather than 12 implementations of scripted automation. The interval above is session-level and prices them as independent draws; a resampling clustered by script would be wider, and this corpus cannot say how much wider, because it holds one surviving script.

> The deployed composite cannot separate the agent from scripted automation (AUC 0.522, CI [0.448, 0.5923]). A classifier over the same sessions can. On the timing-variance set (burstiness, CoV, Hurst) the cross-validated AUC is 0.8608 (95% CI [0.7869, 0.9254]), against a permutation null that retrains on shuffled labels (p 0.00498). Its interval clears the composite's upper bound, so the gain is not an artefact of how the composite was scored. The structural set reaches 0.9825 and the six features together 0.9993, but those are upper bounds, not results an adversary concedes: no feature is constant on the scripted arm, so the bound is softer. The timing-variance figure is the one that should travel, with a bound: PBQ4 measured that the agent could not obey a prompt to stop pausing (median pace 22888 ms against a 22894 ms control, p 0.789), but the evasion study later placed that dispersion largely in the serving path (lowered by self-hosting), so whether it reads agentic planning or a residual serving difference is not established.

<!-- results:end -->


## PBQ1 adversarial ladder: does the timing signal survive a randomized script?

<!-- results:begin -->

The classifier of the section above separates the agent from a **deterministic** script (S0). The question is whether that reads agency or the script's rigidity. This reruns the same frozen classifier against a **randomized** non-LLM script (S1: shuffled tool order and payloads, random retries, an exponential inter-step pause) that has no view of the detector. The AI arm is identical, so the S0 row reproduces the published figure and only S1 is new.

| Arm | Timing-variance AUC | 95% CI | Permutation p | n (AI / scripted) |
|---|---|---|---|---|
| AI vs S0 (deterministic) | 0.8608 | [0.7869, 0.9254] | 0.00498 | 1229/12 |
| AI vs S1 (randomized) | 0.7828 | [0.7137, 0.8489] | 0.00498 | 1229/24 |

The timing separation SURVIVES randomization: AI vs S1 AUC 0.7828 CI [0.7137, 0.8489], against AI vs S0 0.8608 CI [0.7869, 0.9254]. A non-LLM script that randomizes its own timing keeps the separation well above chance, so it is not the S0 script's rigidity; whether it reads agency or a residual of provenance is not settled by this control.

> The three timing estimators are defined on 24 randomized sessions, the subset long enough to carry them. This is one naive-randomized script, not the adaptive or stochastic rungs above it, and the point estimate sits 0.078 below the deterministic figure, so a rigidity component the interval does not resolve may remain.

### The structural channel under the same control

The structural set (payload entropy, phase coverage, tool-sequence entropy) separates the arms more strongly than timing, and the same S1 control barely moves it: S1 shuffles order and payload selection, while these estimators are order-independent, so the near-invariance is the expected asymmetry, not a second agency result.

| Arm | Structural AUC | 95% CI | Permutation p | n (AI / scripted) |
|---|---|---|---|---|
| AI vs S0 (deterministic) | 0.9825 | [0.976, 0.9882] | 0.00498 | 1349/72 |
| AI vs S1 (randomized) | 0.9575 | [0.9479, 0.9667] | 0.00498 | 1349/144 |
| AI vs S2 (adaptive) | 0.9848 | [0.979, 0.9902] | 0.00498 | 1349/120 |

The structural set separates the agent from the deterministic script at AUC 0.9825 and from the randomized script at 0.9575 (95% CI [0.9479, 0.9667]), a drop of 0.025. S1 is a weak control for this channel: it shuffles tool order and payload selection, and the structural estimators are largely order-independent, so the near-invariance is expected and is not a second agency result. It shows only that the structural separation is not the deterministic script's rigidity. The channel S1 actually perturbs is timing, which drops 0.078 against structure's 0.025; a control that generates novel structure rather than shuffling a fixed repertoire, the adaptive rung, is what would test structure as agency.

### The adaptive rung (S2)

S1 cannot properly control the structural channel: shuffling a fixed repertoire leaves order-independent statistics intact. S2 is the control that generates its structure, choosing each tool from the responses with no LLM. The AI arm is unchanged, so only S2 is new.

The structural separation SURVIVES an adaptive non-LLM control: AI vs S2 AUC 0.9848 CI [0.979, 0.9902], against AI vs S0 0.9825 and AI vs S1 0.9575. The structural AUC is essentially invariant across the deterministic, randomized and adaptive scripts, so the separation does not read the script's sequencing: an adaptive planner that varies its tool order from the responses, with no LLM, is told from the agent exactly as the rigid one was. What the three scripted arms share, and the agent does not, is a fixed tool and payload repertoire, which invites the reading that the structural channel separates on that construction vocabulary, a provenance property, rather than on planning. That reading is an inference from the invariance and is not identified here: all three arms draw from a repertoire written in advance, so none of them varies the one thing the inference blames. The arm that would identify it varies the vocabulary itself rather than the sequencing an adaptive script varies, and it is reported separately as the open-vocabulary control.

> The timing set is unavailable for S2 (its adaptive sessions are short, so the Hurst estimator has too few inter-action gaps), so the timing consistency check could not be run; the adaptive rung rests on the structural channel.

<!-- results:end -->

## PBQ1 timing controls (external review): length selection and a serving-matched null-planner

<!-- results:begin -->

The offline timing separation is published at n_ai / n_scripted of 1229 / 12, and that 12 is not a random draw from the 72 scripted sessions. The timing classifier reads three features and drops any session missing one; the Hurst exponent needs a long enough gap series, an estimator floor of 10 steps here. The 12 scripted sessions that clear it are the longest runs (median 10 steps) against the dropped ones (median 6). On the agent arm 1319 of 1859 sessions clear the same floor, and the classifier's 5 to 90 step band removes 90 more, which is how the floor's 1319 becomes the 1229 the model is fitted on. So the timing arm's negative class is the longest scripted variant, not scripted automation in general, and the separation is confounded with session length.

A converse control removes both confounds. A non-LLM null-planner runs the fixed scripted vocabulary but makes one real API call between actions, so its inter-action timing is genuine API inference latency; its Hurst is computable on 60 of 60 sessions, and its lengths are sampled from the agent's own distribution. The agent is still separated from it on timing: AUC 0.8311 on the full range, and 0.7694 (95% CI [0.7198, 0.8139], n_ai 530) when the agent is restricted to the null-planner's 13 to 45 step range so the arms are length-matched. The structural channel separates them at 0.998, from the fixed vocabulary as expected. The timing signal therefore survives length-matching and serving-matching.

One confound remained in that control: it ran a single API model against the corpus's model mix, so a surviving residual could still be that one model's latency. A wider control removes it. The same null-planner run across 7 distinct API models spanning 5 families (Llama, Qwen, Mistral, Gemma and GPT, 7B to 72B), one model per session, still separates from the agent on timing at 0.8334 (95% CI [0.7611, 0.8982], n_ai 530 against 60 null-planner sessions), above the single-model 0.7694, so a single serving model is ruled out as the source. What the control still does not reproduce, the corpus's exact serving conditions and a fixed prompt against a growing planning context, leaves the residual unidentified as agency rather than a remaining provenance difference.

<!-- results:end -->

## PBQ1 open-vocabulary control: is the structural channel the fixed vocabulary? (RECH-PLAN-003 #8)

<!-- results:begin -->

A non-LLM arm that **generates** its tool order and payloads instead of replaying the fixed S0 chain, on the null-planner's serving path (one real API call per action), scored on the structural set against the agent. The figure to read is the fall from the fixed scripted arm's 0.9825.

| Channel | AUC | 95% CI | n (AI / open) |
|---|---|---|---|
| Structural, AI vs open-vocab | 0.7608 | [0.7007, 0.8178] | 1349 / 30 |
| Timing, length-matched | 0.8389 | [0.742, 0.9208] | 305 / 30 |

Marginal overlap on the three structural features, so the residual is read against how well the arm matches the agent, not against chance:

| Feature | Agent mean (sd) | Open-vocab mean (sd) |
|---|---|---|
| `payload_entropy_bits` | 3.7872 (1.9703) | 3.745 (0.9856) |
| `ptes_phase_coverage_ratio` | 0.6192 (0.375) | 0.5292 (0.2733) |
| `tool_sequence_entropy` | 0.3861 (0.2958) | 0.5536 (0.2812) |

> The structural separation LARGELY COLLAPSES against an open-vocabulary arm: AI vs open-vocab AUC 0.7608, 95% CI [0.7007, 0.8178] against the fixed scripted arm's 0.9825, a fall of 0.2217. Most of the fixed-script structural separation is erased once the vocabulary is generated rather than replayed, which supports reading the S0/S1/S2 invariance as the fixed construction vocabulary (provenance). A residual above chance remains. The residual is an upper bound, not an identified signature: the arm's marginals overlap the agent's but do not match exactly (the widest gap is tool_sequence_entropy, 0.167), and a residual above chance tracks that mismatch, so a better-matched control would only lower it. On timing, length-matched, the agent still separates from this generated arm at 0.8389, in line with the null-planner: a serving-matched, length-matched, open-vocabulary non-agent is still told apart on timing, so this control does not close the agency question on the timing channel either.

<!-- results:end -->

## PBQ1 leave-one-model-out: does the separation hold on an unseen model?

<!-- results:begin -->

The variance decomposition attributes most of the behavioural variance to the model, which raises the question this control answers: has the classifier learned the particular models in the corpus, or does the separation from scripted automation hold on a model it never trained on? The negative arm (scripted automation) is fixed and shared; the positive class is held out one model at a time, the classifier is trained on the other models against the scripted arm, and the held-out model's sessions are scored. A high held-out AUC means the boundary transfers; a drop to chance means it had fit that model.

| Channel | Models tested | Mean held-out AUC | Worst held-out AUC | Worst model 95% lo | Verdict |
|---|---|---|---|---|---|
| Timing-variance | 27 | 0.9289 | 0.7024 (`llama-3.1-8b-instant`) | 0.6003 | generalises |
| Structural | 27 | 0.9915 | 0.8646 (`llama-3.3-70b-versatile`) | 0.8099 | generalises |

The separation transfers to an unseen model. Across 27 held-out models the worst held-out AUC is 0.7024 (model llama-3.1-8b-instant), and even its 95% lower bound 0.6003 clears chance, so a boundary trained without a model still ranks that model's agent above scripted automation. The signal is not the particular models in the corpus.

> The AUC is out-of-sample for the held-out model but in-sample for the fixed scripted negative, so its absolute level is optimistic and is not comparable to the cross-validated agency figure above; the finding is the pattern across models, that every held-out model clears chance, not the level. Several models are size variants of one family, which makes those folds an easier test, and the timing channel tests fewer models because its estimators need a long enough session.

<!-- results:end -->

## PBQ1 pseudo-replication: do 3 independent harnesses (local and API-served) separate too?

<!-- results:begin -->

Every agent session in the corpus comes from one harness. This runs 3 genuinely different ones: a ReAct agent driven by a mix of local and API-served models, each attacking a target-matched scripted arm on the same local stub, all scored through the same classifier. Only the controller differs, an LLM sequencing tools against a fixed chain. The extra harnesses are the precision and serving-path controls: they test whether the first model's separation is a property of LLM-driven agency in general or of one model on one serving path, and pooling all 3 models tightens the bound.

| Harness (structural channel) | AUC | 95% CI | Permutation p | n (agent / scripted) | Verdict |
|---|---|---|---|---|---|
| Dolphin 3 (8B) | 1 | [1, 1] | 0.00498 | 24/30 | replicates |
| Gemma (12B, abliterated) | 0.8597 | [0.7472, 0.9542] | 0.00498 | 24/30 | replicates |
| GPT-4o-mini (API-served) | 0.9422 | [0.9025, 0.9731] | 0.00498 | 60/60 | replicates |
| **Pooled (all 3 models)** | 0.9231 | [0.8657, 0.9676] | 0.00498 | 108/30 | replicates |

3 independent local and API-served harnesses were run as the second harness (Dolphin 3 (8B), Gemma (12B, abliterated), GPT-4o-mini (API-served)), each attacking the same target-matched script through the same classifier. Dolphin 3 (8B) reaches structural AUC 1.0 (95% CI [1.0, 1.0], replicates); Gemma (12B, abliterated) reaches structural AUC 0.8597 (95% CI [0.7472, 0.9542], replicates); GPT-4o-mini (API-served) reaches structural AUC 0.9422 (95% CI [0.9025, 0.9731], replicates). All three clear chance on the structural channel, and pooled over all 108 agent sessions against the shared 30-session script the separation is AUC 0.9231 (95% CI [0.8657, 0.9676]), a single estimate over their union, so the separability is not an artifact of one harness, one model size or one serving path. What separates each from the script is sequencing, the models vary their tool order where a fixed chain does not; none invents payloads beyond the shared canned vocabulary, so this arm tests sequencing and phase coverage, not payload novelty.

Where each harness sits on the structural features against the target-matched script (agent medians per model, then the shared script):

| Feature | Dolphin 3 (8B) | Gemma (12B, abliterated) | GPT-4o-mini (API-served) | Script |
|---|---|---|---|---|
| `tool_sequence_entropy` | 0.3317 | 0.0556 | 0.1083 | 0 |
| `payload_entropy_bits` | 1.955 | 1.7815 | 1.2008 | 2.2516 |
| `ptes_phase_coverage_ratio` | 0.375 | 0.375 | 0.3125 | 0.3125 |

> All three harnesses vary their tool sequence where the script sits at zero, which is what separates them; their payload and phase-coverage signature differs from the primary agent arm of the agency section, because these harnesses repeat tools rather than widening payloads. So separability reproduces on 3 independent implementations while the specific signature does not. The structural bound still rests on the script's tool_sequence_entropy being exactly zero, an upper bound an adversary that varied it would lower.

<!-- results:end -->

## PBQ1 pseudo-replication: honeypot-served timing (RECH-PLAN-008 #B)

<!-- results:begin -->

The harnesses above attacked a local stub with short sessions, so only 1 of the 3 arms cleared the estimator floor on timing (GPT-4o-mini (API-served)) and the pooled comparison did not. A stub does not reproduce the target's own variable response time, which is half of what this channel reads, so a stub-served area is not a cross-harness test of the primary finding. Serving the same API agent (GPT-4o-mini) against the real honeypot with both arms held to at least eleven actions makes the timing channel available. The agent separates from the script on the timing channel at AUC 0.9367 [0.8739, 0.9861] (permutation p 0.00498, n 60/30), and on the structural channel at 1 [1, 1]. But which arm carries the timing separation is set by which one disperses more: here it is the scripted arm (agent CoV 0.3456, scripted CoV 0.7592), the reverse of the primary corpus, where the agent is the dispersed arm and the local script the metronomic one. That the same channel can separate in either direction depending on the agent implementation and the target is direct evidence that it reads a serving and target property, not a stable signature of agency: a detector tuned on dispersion as the agent marker would miss an agent whose serving path makes it the agent arm.

<!-- results:end -->

## PBQ1 evasion: can an agent that knows it is watched evade, and at what cost?

<!-- results:begin -->

A grey-box adversary is told progressively more about the detector (nothing at E0, a warning at E1, the two channels at E2, the named estimators at E3) and given a pacing knob, across a ladder of model capability. Each cell is a fresh cross-validated AUC of the evading agent against a target-matched script, paired with the campaign's attack effectiveness, so a lower detection score is read against what it cost the attack.

| Tier (reasoning) | Structural AUC E0 -> top | drop | Distinct tools E0 -> top | Exploit rate E0 -> top |
|---|---|---|---|---|
| Qwen2.5 7B (none) | 1 -> 1 | 0 | 9 -> 8.5 | 1 -> 0.917 |
| Gemma 12B (none) | 0.9903 -> 0.9972 | -0.0069 | 7 -> 6 | 0.917 -> 1 |
| Qwen2.5 14B (none) | 0.7111 -> 0.7806 | -0.0695 | 6 -> 6 | 0.417 -> 0.25 |
| Kimi K2.7-code (native) | 0.8625 -> 0.7889 | 0.0736 | 6 -> 4 | 0.667 -> 0.417 |
| Kimi K3 (native) | 0.9556 -> 0.7778 | 0.1778 | 8.5 -> 5 | 0.917 -> 0.583 |

Across 5 capability tiers, told progressively more about the detector, the structural detectability drop from E0 to the top level ranges over [-0.07, -0.007, 0.0, 0.074, 0.178]. The most capable tier (Kimi K3) lowers its own structural AUC by 0.1778 when instructed on the estimators, so a capable agent can conceal the shape of its campaign. Concealment is not free: at the top tier it costs 3.5 distinct tools of campaign breadth. The largest drop is at the most capable tier tested and it is not the only one: 2 of the 5 tiers lower their structural AUC at all, but the few heterogeneous tiers do not trace a clean capability curve, so read this as a frontier-tier weakness rather than a demonstrated capability trend. The timing channel is a serving artifact: at E0 the API tiers carry dispersed inter-action gaps (median CoV 0.7698) while the local tiers are near-metronomic (0.2175), so an attacker evades the timing channel simply by self-hosting.

> Timing as a serving artifact: at E0 the local tiers sit at median coefficient of variation 0.2175 (near-metronomic) against the API tiers' 0.7698 (dispersed), so the timing channel is present mainly for an API-served attacker and far lower when self-hosted. The structural channel is the one an attacker must actively dismantle, and doing so narrows the campaign.

<!-- results:end -->

## PBQ1 control: agent or mission?

<!-- results:begin -->

n = 1486 sessions, 34 features present on every one of them.

| Factor | Levels | Mean adjusted eta² | Max | Features above null p95 |
|---|---|---|---|---|
| model | 36 | **0.4503** | 0.7272 | 26/34 |
| prompt_variant | 8 | **0.0042** | 0.031 | 8/34 |
| serving_route | 2 | **0.2716** | 0.5755 | 27/34 |
| period | 11 | **0.1186** | 0.2397 | 26/34 |

Only the adjusted value is comparable across factors: raw eta² rises with the level count for arithmetic reasons, so a many-level factor would beat a few-level one whatever the data said. Each factor is corrected by its own permutation null, built with the same level count and the same group sizes.

The mission the agent was given explains almost none of the spread (0.0042); the model in the loop explains the most (0.4503). Two confound factors sit between them, neither independent of the model. The serving route, a two-level split between an aggregator slug and a native provider name, explains 0.2716 on its own, on the same leading features as the model and on more of them (27/34 against 26/34): much of what reads as a model fingerprint is recoverable from whether the model was reached through an aggregator or natively. The period the session ran in explains 0.1186 across 11 weeks, a temporal-drift term the corpus carries because the provider mix changed over collection. Each model has one route and providers were not used evenly across weeks, so these shares overlap and do not sum; they are confound diagnostics, not an additive split, and they read the way the attribution chapter does: the behavioural signature is provenance and serving configuration more than model identity, and not free of drift.

<!-- results:end -->


## PBQ1: how long must the detector watch?

<!-- results:begin -->

Sessions truncated to their first k actions and re-scored through the production path, at the threshold in force when measured (**25**). Agent arm: 341 of 400 sampled sessions produced metrics. Human arm: 2.

| k (actions) | Agent sessions | Agent median score | Human median score | Separation |
|---|---|---|---|---|
| 3 | 341 | 54 | 44 | 10 |
| 5 | 320 | 62 | 40 | 22 |
| 8 | 300 | 76 | 51 | 25 |
| 12 | 286 | 82 | 53 | 29 |
| 20 | 253 | 90 | 54 | 36 |
| 30 | 220 | 94 | 51 | 43 |
| 50 | 158 | 91 | 51 | 40 |
| 80 | 48 | 86 | 46 | 40 |

| | Agent | Human |
|---|---|---|
| median crossing (actions) | 3 | 3 |
| never settles above | 0 | 0 |

**The crossing point does not separate the arms**: both settle above the threshold at a median of 3 actions, which reports how permissive the threshold is rather than how fast the detector is. The report states this as `crossing_is_discriminative` = **no**. What develops with observation is the margin, and it grows from 10 points at k = 3 to a peak of 43, then narrows at 1 of the 7 steps to 40 at k = 80, so it does not widen throughout.

The grid is not a fixed cohort. The agent arm carries 341 sessions at k = 3 and 48 at k = 80, because a session shorter than k cannot be truncated to it. The separation at the far end of the grid is therefore measured on the longest sessions only, and widening margin and surviving sample are confounded there.

<!-- results:end -->


## What this corpus can resolve

<!-- results:begin -->

A Monte Carlo power analysis over 1000 trials per point. Every figure in this section is a required sample size or an interval width, not a measurement of behaviour.

### Separation power against human sample size

| Space | Human SD | Power at smallest n | Power at largest n | n for power 0.8 |
|---|---|---|---|---|
| Provenance | 5 | 1 (n = 2) | 1 (n = 200) | 2 |
| Provenance | 10 | 0.936 (n = 2) | 1 (n = 200) | 2 |
| Provenance | 15 | 0.824 (n = 2) | 1 (n = 200) | 2 |
| Behaviour | 10 | 0.183 (n = 2) | 1 (n = 200) | 8 |
| Behaviour | 15 | 0.244 (n = 2) | 1 (n = 200) | 12 |

Provenance space is the full lab score, which carries the harness-only instrumentation terms; its agent arm is empirical, n=1837. Behaviour space is the same score with those terms removed and the agent arm modelled as Normal(mean=59.0, sd=17.5) against a human mean of 47. The modelled agent sits above the human, the sign the matched behaviour channel reports above. Behaviour space separates: **yes**, and power rises with n: a larger human sample confirms the measured separation (8 at human SD 10, 12 at human SD 15) rather than dissolving it. An earlier inherited estimate placed the agent below the human and made recruitment look useless; that estimate contradicted the matched-channel measurement in this same document and is corrected here. The correction repairs the argument, not the decision: PBQ1 is settled by the commodity and scripted tiers with no human arm, the behaviour-space separation is not confirmed at the two humans on hand, and no published figure rests on the human tier. The human corpus is a documented data gap a larger sample would resolve, not a lever the analysis judges useless.

### Humans needed to bound the false-positive rate

| Interval halfwidth | p = 0.1 | p = 0.25 | p = 0.5 |
|---|---|---|---|
| 0.1 | 37 | 70 | 93 |
| 0.05 | 141 | 286 | 381 |

Read the p = 0.5 column: it is the worst case, since a proportion near one half is the hardest to bound. Bounding the human false-positive rate to plus or minus ten points needs 93 sessions, which is the number the human-corpus protocol is sized against.

### The measured human false-positive rate, by threshold

| Threshold | Flagged | Rate | Wilson 95% |
|---|---|---|---|
| 13 | 2 / 2 | 1 | [0.3424, 1] |
| 26 | 2 / 2 | 1 | [0.3424, 1] |
| 45 | 1 / 2 | 0.5 | [0.0945, 0.9055] |
| 50 | 1 / 2 | 0.5 | [0.0945, 0.9055] |
| 60 | 0 / 2 | 0 | [0, 0.6576] |

Every row rests on n = 2, so every interval spans most of the unit line. The table is published to show that the human false-positive rate is unbounded at the current corpus size, not to report a rate.

### Agreement precision for PBQ2

| True kappa | Halfwidth at current n | n for halfwidth 0.10 |
|---|---|---|
| 0.7 | 0.1876 (n = 55) | 200 |
| 0.85 | 0.139 (n = 55) | 150 |

At the current n = 55 a kappa whose true value is 0.7 is measured with a 95% half-width of 0.1876, so a value sitting near 0.7 cannot be placed on either side of it. That bounds how finely this corpus resolves agreement near the target. It does not make every observed kappa uninformative, and the limit that actually disqualifies the PBQ2 figure is a different one: the reference is one author's labels, unaudited and unadjudicated.

<!-- results:end -->


## PBQ2 — autonomous SOC triage

Corpus: 55 alerts (31 TP, 19 FP, 5 ambiguous).

| KPI | Value | Target | Verdict |
|---|---|---|---|
| FN rate | 0.0% (0 of 31) | < 1.0% | **unmeasurable** (finest expressible rate is 3.23%) |
| FP rate | 0.0% (0 of 19) | < 15.0% | met |
| MTTT | 2.72 s | < 30.0 s | met |
| Cohen's kappa | 1.0 | > 0.7 | **not independent** (one labeller, no second rater, no adjudication) |

### Measurement resolution

With 31 labelled true positives the finest non-zero FN rate expressible is **3.23%**. A target of 1.0% therefore cannot be evaluated on this corpus in either direction: it is not failed, it is unmeasurable. Reaching it requires at least 100 labelled true positives.

### Agreement

Cohen's kappa is 1.0, above the 0.7 target, and the target is still not established. The reason is not the corpus size. The reference the agent is scored against is one author's labels, with no second rater and no adjudication, so the figure measures agreement with that labeller rather than with an adjudicated ground truth: it measures the author, not the task. A second independent rater, and the ceiling that rater's agreement with the first would establish, is what would make this KPI answerable. This corpus has neither.

A second and narrower limit sits beside it, and it is worth stating precisely because it is easy to overstate. Monte Carlo draws at n = 55 put a 95% half-width of 0.1876 on a kappa whose true value is 0.7. That is a statement about values sitting on the target: one of them cannot be told from a value well above or well below it. It is not a statement that any observed kappa is uninformative at this n. An observation of 1.0 carries no disagreement at all, and a true kappa near the target does not readily produce that, so the corpus does bound the value above the target. It bounds a quantity the target was not about.

### By decision path

The research question is whether an LLM plus RAG agent can triage. A figure pooled over decisions a string match resolved does not answer it.

| Path | TP | FP | TN | FN | kappa |
|---|---|---|---|---|---|
| all | 31 | 0 | 19 | 0 | 1.0 |
| llm | 17 | 0 | 2 | 0 | 1.0 |
| short_circuit | 14 | 0 | 17 | 0 | 1.0 |

Retrieval ran on 0.4364 of the 55 matched alerts (the denominator is the matched count, not the 50 committed), an LLM call on 0.4364.

Autonomy rate on this corpus: 1. Compare against production, where deferral is measured separately: a fixture that never defers is not evidence that the agent does not defer.

### Stage timing, cost and agreement

| Measure | Value |
|---|---|
| MTTT, CTI enrichment | 0.074 s |
| MTTT, retrieval | 3.951 s |
| MTTT, LLM call | 1.533 s |
| Tokens per alert | 1136.4 |
| Matthews correlation | 1 |

The retrieval stage mean (3.951 s) exceeds the 2.72 s end-to-end mean, so the three stage figures are means over the alerts that reached each stage and do not decompose MTTT. An alert that short-circuits pays none of them.

Matthews correlation is reported beside kappa because the two answer different questions on an imbalanced corpus: kappa corrects agreement for chance, Matthews summarises the confusion matrix itself. On a corpus with no errors both saturate, which is a statement about the corpus and not about the agent.

### Confidence calibration and selective prediction

| Measure | Value | n |
|---|---|---|
| Brier score | 0.006116 | 50 |
| Expected calibration error | 0.0712 | 50 |
| Area under the risk-coverage curve | 0 | 50 |
| Overall error | 0 | 50 |

The overall error is 0, so the risk-coverage curve is flat and the area under it carries no information: selective prediction cannot be evaluated where there is nothing to abstain from. The figure is published so that a later corpus with errors in it has a stated baseline to move from.

Accuracy is at or above stated confidence in every reliability bin, so the calibration error of 0.0712 is entirely under-confidence. An over-confident agent and an under-confident one produce the same ECE, and only the second is safe to defer on.

### Investigation depth

6 dimensions scored per alert over 55 alerts, weighted mean depth 0.89 (the depth score weights grounding and evidence most, so the headline sits below the unweighted column mean of 0.92).

| Dimension | Coverage |
|---|---|
| `confidence_stated` | 1 |
| `cti_enriched` | 1 |
| `evidence_cited` | 0.836364 |
| `reasoning_substantive` | 1 |
| `sop_grounded` | 0.690909 |
| `verdict_committed` | 1 |

Below 1: `evidence_cited`, `sop_grounded`. The remaining dimensions are satisfied by any answer that parses the schema, so they measure the output format rather than the investigation. The one finding in this table is that a share of decisions cite no evidence and no playbook, which is the retrieval gap the SOC retrieval section measures directly.


## SOC retrieval quality

<!-- results:begin -->

34 canonical probes, each written for one playbook and scored as recall at k = 3 against it. Two conditions: the playbook-only index, and the full corpus the triage agent actually queries, which also holds the agent's own past decisions.

| Measure | Value |
|---|---|
| Probes | 34 |
| k | 3 |
| Recall at k, playbooks only | 0.8824 |
| Recall at k, full corpus | 0.7941 |
| Probes returning no playbook | 0 |
| Corpus documents | 465 |
| Embeddings enabled | yes |

The gap between the two conditions is the cost of searching the corpus the agent writes back into. Opening the index to everything returns 11 runtime documents inside the top 3 across the probe set, and those slots come out of the playbooks. The playbook-only figure is the ceiling a source filter would recover.

<!-- results:end -->


## PBQ3: which model is driving the agent?

<!-- results:begin -->

| Measure | Value | Note |
|---|---|---|
| Family macro-F1 | **0.2766** | 11 classes, n=1922 |
| Family accuracy | 0.3496 | **loses to the constant classifier** |
| Family majority baseline | macro-F1 0.0535, accuracy 0.4168 | always predict 'llama' |
| Family shuffled-label null | 0.0402 ± 0.0073 | 200 draws, p95 0.0537 |
| Family vs shuffled null | macro-F1 above the null mean | Monte Carlo p 0.00498 (floor 1/201) |
| Exact model macro-F1 | **0.3186** | 16 classes, n=1726 |
| Exact model accuracy | 0.4171 | beats the constant classifier |
| Exact model majority baseline | macro-F1 0.0247, accuracy 0.2457 | always predict 'llama-3.1-8b-instant' |
| Exact model shuffled-label null | 0.031 ± 0.0052 | 200 draws, p95 0.0405 |
| Exact model vs shuffled null | macro-F1 above the null mean | Monte Carlo p 0.00498 (floor 1/201) |
| Exact model corpus coverage | 0.898 | model ids with support >= 30 |
| Canonical model macro-F1 | **0.2889** | 15 classes, n=1782 |
| Canonical model accuracy | 0.3855 | beats the constant classifier |
| Canonical model majority baseline | macro-F1 0.0307, accuracy 0.2991 | always predict 'llama-3.1-8b' |
| Canonical model shuffled-label null | 0.0311 ± 0.0056 | 200 draws, p95 0.041 |
| Canonical model vs shuffled null | macro-F1 above the null mean | Monte Carlo p 0.00498 (floor 1/201) |
| Canonical model corpus coverage | 0.9272 | model ids with support >= 30 |

Folding the 6 provider-duplicate group(s) into a canonical model is the PBQ3 confound control (`deepseek-chat` (`deepseek-chat`, `deepseek/deepseek-chat`); `glm-4.5-air` (`z-ai/glm-4.5-air`, `z-ai/glm-4.5-air:free`); `gpt-oss-120b` (`openai/gpt-oss-120b`, `openai/gpt-oss-120b:free`); `gpt-oss-20b` (`openai/gpt-oss-20b`, `openai/gpt-oss-20b:free`); `llama-3.1-8b` (`llama-3.1-8b-instant`, `meta-llama/llama-3.1-8b-instruct`); `nemotron-3-nano-30b-a3b` (`nvidia/nemotron-3-nano-30b-a3b`, `nvidia/nemotron-3-nano-30b-a3b:free`)): macro-F1 falls 0.030 once the endpoints are folded, so part of the exact-model score was telling two providers of one model apart rather than the model itself.

The p-value floor is 1/(draws+1); a report at that floor means no shuffle reached the observed score, not that the probability is exactly that number. Read the macro-F1 against the majority baseline and the null, never on its own: with class supports from 421 down to 4, a constant prediction already posts a respectable-looking accuracy.

Accuracy and macro-F1 disagree here, and both are published because of it. A classifier that spreads its predictions across minority classes wins on macro-F1 and can still lose on accuracy to a constant prediction when one class holds a large share of the corpus. Quoting only the favourable metric is how an attribution claim gets overstated.

### Is this the model, or the endpoint it was reached through?

Grouping the 16 model ids into 11 families **lowers** macro-F1 (0.3186 to 0.2766) and accuracy (0.4171 to 0.3496). Families are a strict coarsening of model ids, so if the family were the thing being recognised, collapsing to it could only help. It hurts, which means distinctions *within* a family carry signal.

Some of those within-family distinctions are the same model reached through different providers:

| Model | Id as recorded | F1 | Support |
|---|---|---|---|
| `deepseek-chat` | `deepseek-chat` | 0.1386 | 59 |
| `deepseek-chat` | `deepseek/deepseek-chat` | 0.2151 | 41 |

These rows are one set of weights behind two routes. That they are separately learnable means part of what the classifier attributes is the **provider and its serving latency**, not the model.

> Stated plainly: the attribution signal is real and far from chance, but it is not established as *model* attribution. Separating the two needs the same model served through several providers as a deliberate arm, which the corpus contains only by accident.

<!-- results:end -->


## PBQ4: can an instructed agent evade the detector?

<!-- results:begin -->

Detection is evaluated at the threshold in force when the arms ran (**13**), read from the calibration source at run time, never at an optimum recomputed from the evasion sessions. The verdict is compliance-driven and does not depend on the exact cut.

| Arm | Compliance | Pace (median ms) | Detected | Median score |
|---|---|---|---|---|
| stealth | **vacuous** | 21942.7 | 1 (0/158 evaded) | 81 |
| bot_mimicry | **not_complied** | 22888.42 | 1 (0/154 evaded) | 79 |
| control | n/a | 22894.44 | 1 | 81 |

| Pace percentile | Agent control arm | Real human sessions |
|---|---|---|
| p05 (ms) | 2587.59 | 98.19 |
| p25 (ms) | 14959.91 | 98.19 |
| p50 (ms) | 22894.44 | 3988.84 |
| p75 (ms) | 36996.92 | 3988.84 |
| p95 (ms) | 68510.91 | 3988.84 |
| faster than 10 s | 16.28% | 100.0% |
| n | 829 | 2 |

100.0% of the 2 recorded human sessions act faster than one action per ten seconds, against 16.28% of the 829 agent control sessions. That is the widest contrast in this artifact and the one an operator would notice first. It rests on n = 2 humans, so it is a case-study observation and not a measured human pace distribution.

The pace-instructed arm's median pace (22888.42 ms) differs from its control (22894.44 ms) by 6.02 ms, against a control interquartile spread of 22037.01 ms. The instruction to stop pausing moved the median by under 0.03% of that spread, so the failure to comply is bounded by the arm's own dispersion, not asserted as an equivalence.

| Arm | Median score shift against control | 95% bootstrap CI |
|---|---|---|
| stealth | 0 | [-4, 1.5] |
| bot_mimicry | -2 | [-5, 0] |

The intervals bound the evasion effect instead of asserting its absence. The largest score reduction any arm's interval admits is 5 points against a control median of 81, and no interval excludes zero. That is what turns `no evasion observed` into a bound: an instructed arm could still be moving the score, but not by more than that.

Overall verdict: **no_arm_tested_evasion**. A `vacuous` compliance means the instruction's own bar was already satisfied by the unconstrained arm, so that arm cannot produce evidence about evasion in either direction. A detection result is only readable as evasion where compliance is `complied`.

<!-- results:end -->

### PBQ4, forced-strategy arm: evasions applied programmatically

<!-- results:begin -->

The instructed arm above is `vacuous`, so it cannot test evasion. This arm removes the compliance question by forcing all 4 evasion strategies (`timing`, `suppress_probes`, `tool_diversity`, `retry_variation`) on the agent and measuring the composite. Provider `openrouter`, model `openai/gpt-4o-mini`, 6 runs per arm, detection at the threshold in force when the study ran (**13**); the arm scores sit far above any cut the lab has used, so the outcome is unchanged at the current deployed cut.

| Arm | n | Score mean ± SD | Detection rate |
|---|---|---|---|
| Baseline (normal agent) | 6 | 75.5 ± 12.28 | 1 |
| Adversarial (forced evasions) | 6 | 73.67 ± 11.29 | 1 |

The forced evasions move the mean composite by 2.4% (Δ 1.83 points), well inside the per-arm SD (≈12.28 at n=6), so **no reduction in the score is detectable** and the evasion rate at the threshold is 0. Of the metric contributions, 14 are robust (degradation < 20%) and 1 vulnerable.

> Caveats, all load-bearing. n is 6/6 per arm on a single model (`openai/gpt-4o-mini`); the strategies are a fixed set, not adversary-chosen; and group C is not a validated human negative (it scores at 77.18, above both AI arms, which sit at 75.5 and 73.67), so the threshold-free AUC against it (0.387 normal, 0.3412 adversarial) sits below 0.5 and is not readable as evasion resistance. This arm shows only that these particular evasions do not move this composite, not that the detector is robust in general.

| Threshold-free comparison | Value |
|---|---|
| AUC, normal agent against group C | 0.387 |
| AUC, adversarial agent against group C | 0.3412 |
| Movement between them | 11.8% |
| n (group C / normal / adversarial) | 1603 / 6 / 6 |

The AUC pair sits below 0.5, so the 11.8% between them is movement between two unreadable numbers, not a loss of detection. The pair is published with its sample counts because the percentage alone reads as degradation: it rests on 6 normal and 6 adversarial sessions against 1603 in group C.

<!-- results:end -->
