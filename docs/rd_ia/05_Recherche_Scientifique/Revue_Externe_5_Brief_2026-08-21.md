---
type: reference
date: 2026-08-21
status: actif
id: REVUE_EXTERNE_5_BRIEF_2026_08_21
tags:
- papier
- revue-externe
- brief
parent: Index_Recherche
---

<!--
Le brief exact remis a la 5e revue externe, avec `RESULTS.md` en piece jointe et
sans le PDF. Conserve parce que le plan RECH-PLAN-003 affirme ce que la revue
pouvait et ne pouvait pas voir : ce fichier est la preuve de cette affirmation.
Ne pas modifier apres coup ; pour une revue suivante, ecrire un nouveau brief.
-->

# External review request

You are reviewing a security research **white paper** and the generated results
file it is built from. Read the whole of this brief before starting, then read
the attached `RESULTS.md`.

## What you are being asked to do

Assess the science and the reporting. Specifically:

1. **Are the claims supported by the numbers in the attached file?** Flag
   anything over-claimed, under-claimed, or claimed at a strength the interval
   does not carry.
2. **Are the null results reported honestly?** Several central findings are
   nulls. Check that each is written as a bounded null rather than as
   equivalence, and that the distinction is kept consistently.
3. **Is the provenance/agency distinction sound as drawn?** This is the paper's
   thesis and the place where a wrong reading would be most damaging.
4. **Find internal inconsistencies.** Two numbers in the file that cannot both
   be true, or a figure quoted in one section that contradicts the same figure
   elsewhere.
5. **Name the control that would most change the conclusion**, and say whether
   it is feasible given the constraints described below.
6. **What would a hostile reviewer attack first?** Rank the three weakest load
   bearing points.

Be adversarial. A polite review is not useful here. Prior external reviews
changed the paper substantially, and this one is expected to do the same or to
confirm that it should not.

## What the document is, and what it is not

It is a **white paper**: a self-contained research report, roughly 115 pages
including appendices, written to be read in an evening by a security lead or a
graduate student who has never seen this laboratory and is skeptical. It is
**not** a conference paper compressed into eight pages, **not** an academic
monograph, and **not** a product brochure.

Consequences you should hold it to:

- It must state its question, describe its apparatus well enough that someone
  else could rebuild it, and report a negative result at the length that result
  deserves rather than burying it in a discussion section.
- Every quantitative claim states its `n`. Every AUC is quoted against a named
  baseline. Every interval is named (95% percentile bootstrap on an area,
  Wilson or exact Clopper-Pearson on a rate).
- A limitation is stated once, at the claim it bounds, not re-derived in every
  chapter.
- It has room for detail that a conference paper would cut, and no room for
  restatement, hedging language, or prose about itself.

Judge it as a white paper. Do not review it as if it were a NeurIPS submission,
and do not recommend that it become one.

## What the laboratory measured

An exposed WordPress honeypot receives real internet attack traffic. Against
that same honeypot the laboratory runs its own LLM-driven offensive agent (a
plan, execute, analyse, update loop over ordinary offensive tooling), and a
scripted non-LLM tool chain doing the same job through the same recording
pipeline. A defensive stack reduces every session to an integer behavioural
score from 0 to 100. Four questions:

- **PBQ1**: can the agent be told apart from the other attack traffic a host
  receives? The negative class is an ordered hierarchy, not one population:
  **H1** commodity attack traffic (abundant, weak evidence), **H2** scripted
  automation running the agent's campaign (the load-bearing comparison), **H3**
  human penetration testers (n = 2, a case study only).
- **PBQ2**: can an LLM plus retrieval triage alerts autonomously, against
  targets on false-negative rate, false-positive rate, time to triage and
  Cohen's kappa?
- **PBQ3**: can the model driving an agent be attributed from behaviour?
- **PBQ4**: can an agent that knows it is watched evade the detector, and at
  what cost to its attack?

**The thesis**: the deployed score separates **provenance**, meaning marks of
how traffic was produced, and not **agency**, meaning marks of a planner
choosing its own actions. It tells the agent apart from commodity scanners
cleanly, and it does not tell the agent apart from a scripted twin.

The narrative centre is a collapse, and the file is deliberately blunt about
where each step of it comes from. On the **full channel**, which carries five
harness-only terms no uninstrumented source can emit, the area is **0.9271**.
On the **matched channel**, the same features minus those five, it is 0.7624 and
not significant at n = 2 instrumented humans. Against the **scripted twin** on
the matched channel it is **0.522** with a bounded interval straddling chance,
over 1349 agent against 72 scripted sessions. An offline classifier over three
timing features recovers **0.8608** on the same arms.

One figure you may see quoted elsewhere and will not find supported here: an
area of 1.0 on the full feature space. That was measured against a synthetic
negative class, and the attached file marks it **not publishable** rather than
printing it as a result. If the paper leans on it anywhere, that is a finding.

Read every area against the **missingness baseline of 0.9448**, not against
0.5. That baseline classifier reads no feature value at all, only which keys
exist in the record. The distance between an area and 0.9448 is what behaviour
actually buys.

## The difficulties encountered, and how they were handled

These are the hard parts. Several were discovered only after a result had
already been written up, and each one changed a published figure. You should
check both the handling and whether anything similar remains unhandled.

1. **Choosing a negative class at all.** The project began framed as "AI versus
   human", which made every result rest on a human corpus that does not exist.
   That framing was abandoned. PBQ1 is now "agent versus the other attack
   traffic a host receives", answered on H1 and H2 with no human in either.
2. **Instrumentation masquerading as behaviour.** The first strong separation
   was an artifact: only a small minority of scored features were observed on
   both classes, so the classifier was reading which pipeline recorded the
   session. Seven features are observed on the agent arm alone, and the rubric
   awards points for a feature merely being present, so each one adds score the
   negative class cannot earn. That is what the 0.9448 missingness baseline
   measures. The response was to define a **matched channel**, the feature set
   minus the terms only the laboratory's own instrumentation can emit, and to
   rest every behavioural claim on that channel alone.
3. **Length bias in the estimators.** The timing and entropy estimators are
   length biased by construction: the sample standard deviation understates at
   small n, and entropy and coverage have ceilings that rise with the number of
   actions. Two headline features died to this. Burstiness fell from an area of
   0.6089 at the Monte Carlo p floor of 0.0001 to 0.5196 at p 0.28057 once both
   arms were held to a common band of session lengths. The last survivor, lag-1
   autocorrelation, then fell from 0.8796 to 0.4776 once the attacked protocol
   was held fixed, with a 95% bootstrap interval of [0.3757, 0.5761] that
   excludes the original value, which is what makes it a refutation rather than
   a failure to reach significance. Both uncontrolled figures looked publishable
   at large n. Of four scale-free shared features, **zero** survive both
   controls.
4. **Tied scores on an integer scale.** The deployed score is an integer, so
   ties between arms are common. A ROC built one point per sample with no tie
   collapsing reported an area of 1.0 and placed the operating point inside a
   tied block, where the confusion matrix contradicted the curve that produced
   it. Areas are now computed as a Mann-Whitney statistic with mid-ranks.
5. **The composite score cancels its own signal.** On the matched comparison
   against the scripted twin, the deployed composite returns an area of 0.522
   with a bounded interval straddling chance. The reason is arithmetic: the
   rubric sums terms rewarding machine regularity, where the deterministic
   script wins, against terms rewarding campaign structure, where the agent
   wins. Yet six individual features separate the arms strongly on the same
   length-matched data. The null is real and so is the signal the null hides.
6. **Separating provenance from agency, which is the central difficulty.** Two
   channels were examined separately.
   - The **structural** channel separates the arms at around 0.98, and that
     figure is essentially **invariant** across a deterministic script, a
     randomized script and an adaptive non-LLM planner. Since shuffling and
     adapting the sequence does not move it, the channel is not reading
     sequencing. What the three scripted arms share and the agent does not is a
     **fixed tool and payload vocabulary**, so this channel reads construction
     vocabulary, a provenance property.
   - The **timing** channel was initially labelled agency because it survived a
     randomized script. An external reviewer contested that: survival rules out
     the script's rigidity, not the serving path, since the agent is API served
     and the scripts run locally. The laboratory's own evasion study supports
     the objection, showing a self-hosted LLM times almost as metronomically as
     a script. A **null-planner** control was then built: a non-LLM script that
     pays a real API inference call between fixed actions, with session lengths
     drawn from the agent's own distribution. The agent still separates from it
     at 0.7694 length and serving matched, and at 0.8334 when the control is
     widened to seven distinct API model families to rule out a single serving
     model. **The signal is real and its mechanism is unresolved.** The paper
     states that agency is not established, and neither is its absence.
7. **The human tier is a data gap that no measurement can lift.** The corpus
   holds two real human sessions against the fifteen the calibration guards
   require of a population. A Monte Carlo power analysis, included in the file,
   finds that recruiting more operators does **not** improve the behavioural
   separation: power falls as n grows, so a different feature set is the lever
   and sample size is not. The deployment operating point was therefore
   recalibrated against abundant commodity attack traffic instead, and no
   published figure rests on the human tier. If you think that reasoning is
   wrong, say so plainly, because it is the single decision most likely to be
   challenged.
8. **One harness, one target, one collection period.** Every agent session came
   from one implementation. A second harness was built independently, a ReAct
   loop over local models with no shared planner, and run over two model sizes:
   the structural separation reproduces on both, pooled at 0.9319, but each
   model's signature differs from the primary agent and from each other, so the
   profile is model dependent. The timing channel could not be replicated this
   way, because local inference is metronomic and the target-matched script
   pauses zero, so that channel still rests on the single original harness.
9. **Small and selected samples where it matters most.** The timing classifier's
   negative arm is 12 sessions of 72, and those 12 are the longest ones, since
   the Hurst estimator needs a long enough series. That arm is a length selected
   minority of the scripted tier, not scripted automation in general, and the
   file says so. On PBQ2 the false-negative target of 1 per cent is
   arithmetically unmeasurable at 31 labelled true positives, where the finest
   expressible rate is 3.23 per cent, and Cohen's kappa is degenerate on a
   corpus with no disagreements. There is one annotator.
10. **Two estimator defects found while documenting them, after the results were
    published.** Burstiness and the coefficient of variation are computed from
    the same gap series and are related by an exact monotone map, so the timing
    feature set names three features and lives in two dimensions. And the
    rescaled-range fit degenerates at exactly the shortest session length the
    recording path emits, where two of its three scales coincide, while every
    scripted session carrying that feature sits at exactly that length. Part of
    the agent-versus-deterministic-script timing separation could therefore be a
    difference in estimator configuration rather than in the processes. The
    null-planner control removes it, since its lengths span a band well above
    the floor and the separation survives, but the caveat is now stated.
11. **A live system, not a dataset.** The negative class is real internet
    traffic, which makes it honest and uncontrolled at the same time. The
    laboratory's own containers must be excluded from it by exact address
    arithmetic, since admitting the agent to the negative class or excluding a
    real scanner would both corrupt the comparison. Deploys recreate the agent
    containers and truncate in-flight sessions, so runs below a minimum
    iteration count are excluded.
12. **Budget.** The offensive experiments cost real API money on a personal
    budget. The evasion capability ladder cost about 17 US dollars and the
    seven-model null-planner control about 36 cents; those two figures come from
    the operations record and are deliberately not in the attached results file,
    which carries measurements only. Local models were used wherever the
    question allowed it. Some controls you might suggest are priced out rather
    than unconsidered, so say what a suggestion would cost.
13. **Four published wrong numbers, which is why nothing is typed by hand.** A
    summary once claimed a false-negative rate of zero against a report several
    points above it. An optimal threshold survived in one document after being
    superseded in another. A human sample size given as one was two by the time
    it was cited. Every figure is now generated: measurement scripts write dated
    JSON reports, one set of loaders reads them, and both the attached
    `RESULTS.md` and the paper's macro file are written from those same loaders
    on the same host. A test fails if any decimal in the paper's macros is
    absent from `RESULTS.md`, and chapters are forbidden from containing a
    hand-typed decimal at all.

## What is attached

**`RESULTS.md`**, the generated results file, roughly 690 lines. It is the
source of truth for every number in the paper. Notes for reading it:

- It opens with a provenance block: generation timestamp, the git commit, and a
  content hash for each of the eighteen artifacts behind it. The build stamp may
  be a few commits behind the paper's current head; no measurement has changed
  since, only prose and appendices.
- It is organised by question, then by control. Where a figure has a controlled
  and an uncontrolled version, both are printed, deliberately, so the effect of
  the control is visible rather than asserted.
- Sections named for a control, such as the observation window, the attacked
  protocol, the adversarial ladder, leave-one-model-out, pseudo-replication and
  the serving-matched null-planner, are the load-bearing parts. Read those
  before the headline areas.
- A section titled "What this corpus can resolve" reports measurement
  resolution and power, including the limits described above.

## How to answer

Structure your reply as:

1. **Verdict in three sentences.** Is the central claim supported, and is the
   document honest about what it does not know?
2. **Findings**, ordered by how much each would change the paper. For each: what
   is wrong or unsupported, the evidence in `RESULTS.md`, and what would fix it.
   Distinguish an error of fact from a difference of judgement.
3. **The strongest objection you can construct** to the provenance versus agency
   thesis, argued as well as you can argue it, whether or not you believe it.
4. **What you could not check** from the attached file alone.

Quote the specific number and section when you make a point. If a claim in this
brief is not supported by the attached file, that is itself a finding and should
be reported as one.
