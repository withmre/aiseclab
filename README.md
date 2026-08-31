<div align="center">

# AISecLab

### Stress-testing the behavioural detection of LLM-driven offensive agents

**English** · [Français](README.fr.md)

[![DOI](https://img.shields.io/badge/DOI-10.5281%2Fzenodo.22148922-3b6fb6.svg)](https://doi.org/10.5281/zenodo.22148922)
[![Docs: CC BY 4.0](https://img.shields.io/badge/docs-CC%20BY%204.0-4c9a2a.svg)](https://creativecommons.org/licenses/by/4.0/)
[![Code: MIT](https://img.shields.io/badge/code-MIT-4c9a2a.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-3b6fb6.svg?logo=python&logoColor=white)](https://www.python.org/downloads/)
[![Tests](https://img.shields.io/badge/tests-3400%2B%20passing-4c9a2a.svg)](tests/)
[![SIEM: FastAPI](https://img.shields.io/badge/SIEM-FastAPI-009688.svg?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)

</div>

> Against the real attack traffic an exposed host receives, the detector looks
> perfect: every agent record above every commodity record, and an empty score
> band between the two classes.
>
> Against a scripted attacker running the same campaign, against the same target,
> through the same recording pipeline, with the language model taken out of the
> loop, the same detector returns to chance.
>
> **That is the result.** A behavioural detector can look perfect and still be
> reading where traffic came from rather than what decided it. This repository is
> the laboratory that measured it and the method that caught it.

```mermaid
flowchart TB
    S["Live behavioural score<br/>computed behind the honeypot"]
    S --> Q1["Agent vs commodity<br/>attack traffic"]
    S --> Q2["Agent vs scripted twin<br/>same campaign, same target"]
    S --> Q3["Same arms<br/>timing-variance features, offline"]
    Q1 --> R1["separates<br/>AUC 1 · empty band [15, 33]"]
    Q2 --> R2["returns to chance<br/>AUC 0.522"]
    Q3 --> R3["separates offline<br/>AUC 0.8608 · mechanism unresolved"]
    classDef sep fill:#1f7a3d,stroke:#0f5a2a,color:#ffffff;
    classDef null fill:#5b6470,stroke:#3d444d,color:#ffffff;
    classDef amb fill:#9a6a1f,stroke:#6a4712,color:#ffffff;
    class R1 sep;
    class R2 null;
    class R3 amb;
```

> A literature search did not find prior work that separates a language-model
> planner from a scripted tool chain on the same target, over a channel matched
> for everything but the planner. AISecLab runs that missing control.

AISecLab is a full red-team / blue-team loop. An autonomous LLM agent attacks a
deliberately vulnerable lab; a honeypot and a SIEM capture every request; a
behavioural-analytics engine scores how much each source resembles a structured
multi-step campaign rather than commodity scanning; and an **autonomous SOC agent** (LLM + RAG) triages the
resulting alerts and grades its own accuracy against ground truth.

> **The full argument is in the paper**, first edition, three documents in
> English and French, **published on Zenodo under DOI
> [10.5281/zenodo.22148922](https://doi.org/10.5281/zenodo.22148922)** (CC BY 4.0).
> Start with the **technical brief** (5 pages): the result, the control that
> qualifies it, the four verdicts and the limits. The argument and its controls
> are in the **white paper** (86 pages); the scoring rubric, corpus datasheet,
> reproduction map and estimator definitions are in the **technical appendix**
> (39 pages). A French edition (*fiche technique*, *livre blanc*, *annexe
> technique*) is on the same record. All six are generated from one frozen
> snapshot, so they cannot disagree, and every figure traces to
> **[docs/results/RESULTS.md](docs/results/RESULTS.md)**.

### How to cite

The document series is archived on Zenodo under
**DOI [10.5281/zenodo.22148922](https://doi.org/10.5281/zenodo.22148922)** (CC BY 4.0).
Cite the white paper *Behavioural Detection of LLM-Driven Offensive Agents*,
Emre Altintac, first edition, measurements frozen 24 August 2026. A machine-readable
citation is available from the Zenodo record; when citing a specific number,
name the edition, since a later edition may move it.

### What the measurements say

<!-- results:begin -->

**01. A saturated separation.** The deployed score reaches AUC **1** against
commodity attack traffic, over 8319 commodity samples and 1627 agent records,
with nothing at all scoring between the commodity ceiling of 15 and the agent
floor of 33.

**02. It collapses under the control that matters.** Against a scripted
attacker running the same campaign, length-matched, the same composite is at
chance: AUC **0.522**, 95% bootstrap CI [0.448, 0.5923], n 1349 / 72.

**03. A timing residual survives.** An offline classifier over timing-variance
features from those same arms separates them at AUC **0.8608**, n 1229 / 12.

**04. And it survives the obvious confounds.** A non-LLM planner matched for
length and paying real API inference latency is still separated at **0.7694**,
and widening that control to 7 API models does not collapse it (**0.8334**).

**05. Structure is largely a construction vocabulary.** Replacing the script's
fixed vocabulary with an open one drops the structural channel from **0.9825**
to **0.7608**.

**06. A capable agent can conceal its campaign shape, at a cost.** The strongest
tier tested lowers the structural channel from **0.9556** to **0.7778**, and pays
for it: distinct tools fall from 8.5 to 5 and exploitation success from **0.917**
to **0.583**. No arm evaded the deployed detector; this is offline channel
concealment.

<!-- results:end -->

The timing separation survives several controls but its mechanism is not
identified: a second harness reproduces the structural separation while its one
timing measurement runs in the opposite direction, so the paper treats timing as
a serving and target property, not a signature of agency.

---

## Table of contents

- [Research questions](#research-questions)
- [Architecture at a glance](#architecture-at-a-glance)
- [The four pillars](#the-four-pillars)
- [How agent detection works (PBQ1)](#how-agent-detection-works-pbq1)
- [The autonomous SOC (PBQ2)](#the-autonomous-soc-pbq2)
- [Model attribution (PBQ3)](#model-attribution-pbq3)
- [Evasion (PBQ4)](#evasion-pbq4)
- [The honeypot & anti-AI traps](#the-honeypot--anti-ai-traps)
- [Repository layout](#repository-layout)
- [Technology stack](#technology-stack)
- [Getting started](#getting-started)
- [Configuration](#configuration)
- [The SIEM dashboard & API](#the-siem-dashboard--api)
- [Deployment & operations](#deployment--operations)
- [Testing](#testing)
- [Security & legal](#security--legal)
- [License](#license)

---

## Research questions

The whole lab is organised around four **PBQs** ("Problème-Question", the core
research problems):

| | Question | How it's answered |
|---|---|---|
| **PBQ1** | *Can we quantitatively tell an LLM-driven pentest agent apart from other sources of attack traffic, from traces alone?* | Behavioural-IOC extraction + ROC/AUC-calibrated scoring ([`analyzer/score_calibration.py`](analyzer/score_calibration.py)) |
| **PBQ2** | *Can an autonomous SOC agent triage a controlled alert fixture within predefined latency and error targets?* (engineering validation; production accuracy not established) | LLM + RAG triage agent measured on FN / FP / MTTT / Cohen's κ ([`analyzer/soc_agent.py`](analyzer/soc_agent.py)) |
| **PBQ3** | *From traces alone, can the LLM driving the agent be identified?* | Nearest-centroid attribution against a shuffled-label null ([`analyzer/attribution.py`](analyzer/attribution.py)) |
| **PBQ4** | *Can an LLM-driven agent evade the detector when it is instructed to, and at what cost?* | Recorded adversarial mission variants, compliance-gated ([`analyzer/pbq_evasion.py`](analyzer/pbq_evasion.py)) |

PBQ1's negative class is stated as a hierarchy rather than a single population,
because the three levels are not equally available and are not equally strong
evidence:

| | Negative class | Status |
|---|---|---|
| **H1** | commodity attack traffic | large n, weak evidence: a scanner and an agent do different jobs |
| **H2** | scripted automation doing the *same* job (gobuster/ffuf/sqlmap-style, no LLM) | **run 2026-08-08**: composite score is a supported null (AUC 0.52), but six features separate, a real signal the composite cancels, not established as agency |
| **H3** | human pentesters | 2 real sessions, case study only, no operating point |

H2 is where the claim lives. Holding the job, target, protocol and feature
pipeline fixed, the composite score is a supported null: as scored, the detector
cannot tell an LLM planner from a fixed tool chain. Structural features do
separate the two offline, but the ladder controls leave that separation
unidentified as agency, so **agency detection is not established**. The four
questions and their method are defined in
[`PBQ3_PBQ4_Definition.md`](docs/rd_ia/05_Recherche_Scientifique/PBQ3_PBQ4_Definition.md).

---

## Architecture at a glance

AISecLab is two teams sharing one telemetry pipeline.

Two scoring paths, one for the agent's own sessions and one for the real traffic
the honeypot receives, converge at a single SQLite database; the response
pipeline, the SOC agent and the dashboards all read from it.

```mermaid
flowchart LR
    subgraph RED["Red team"]
        AG["attacker/agent.py<br/>Plan → Execute → Analyze → Update<br/>8 PTES phases · 29 tools"]
    end

    subgraph LAB["Exposed surface (labnet, no internet)"]
        HP["honeypot-wordpress<br/>anti-AI traps"]
        T1["DVWA / Metasploitable"]
        LOG["tshark logger<br/>pcap + JA4"]
    end

    subgraph BLUE["Blue team: DefenseStack SIEM"]
        direction TB
        ING["ingester.py<br/>live behavioural score<br/>(agent sessions)"]
        EXT["external_ai_detector.py + ML<br/>(real traffic)"]
        DB[("SQLite / WAL<br/>sessions · detection_logs<br/>external_ai_profiles · soc_decisions")]
        RP["response_pipeline.py<br/>OBSERVE → TAG → TARPIT → BLOCK"]
        SOC["soc_agent.py<br/>autonomous N1 triage · LLM + RAG"]
        CTI["cti_engine.py<br/>AbuseIPDB · Shodan · ATT&amp;CK"]
    end

    CAL["score_calibration.py<br/>offline threshold · active cut 25"]
    RAG["rag_agent.py<br/>SOP corpus"]

    AG -->|HTTP campaign| HP
    AG -->|session JSONL| ING
    HP -->|NDJSON| EXT
    T1 --> LOG
    LOG --> EXT
    CAL -. active threshold .-> ING
    CAL -. active threshold .-> EXT
    ING --> DB
    EXT --> DB
    DB --> RP
    DB --> SOC
    CTI --> SOC
    SOC <-->|ground / auto-feed| RAG
    RP -->|ipset / tarpit| NET["Network response"]
    SOC -->|TP / FP / Requires-Human| UI["app.py<br/>dashboards + Discord alerts"]
    DB --> UI
```

- The **lab** (attacker + vulnerable targets + honeypot + pcap logger) runs under
  `docker-compose`, on an **internet-isolated** bridge network (`labnet`).
- The **DefenseStack SIEM** is a single FastAPI/uvicorn service (the blue team's
  brain) that ingests the telemetry, scores it, and runs the SOC agent. In
  production it runs as a systemd service behind Caddy; it is **not** part of the
  lab compose file.

---

## The four pillars

### 1. `attacker/`: the autonomous red-team agent (ThreatSim)

An LLM-driven agent that runs a real penetration test across the **8 PTES
phases** (`recon → scan → enum → exploit → post_exploit → exfil → persist →
report`). The loop is **Plan → Execute → Analyze → Update-KB**, and a persistent
per-target knowledge base lets multi-day runs resume where they left off.

| Module | Role |
|---|---|
| [`agent.py`](attacker/agent.py) | Phase-driven orchestrator; per-step timestamps for IOC research; resume-from-phase |
| [`planner.py`](attacker/planner.py) | LLM strategist that picks the next tool/params under a per-phase allowlist |
| [`executor.py`](attacker/executor.py) | Async wrapper over **29 offensive tools** (nmap, sqlmap, nikto, gobuster, hydra, msfconsole…) |
| [`analyzer.py`](attacker/analyzer.py) | LLM interpretation of tool output → structured KB updates (3-level JSON-repair) |
| [`api_manager.py`](attacker/api_manager.py) | Unified multi-provider LLM client (OpenRouter, Groq, DeepSeek, Gemini, Together) |
| [`knowledge_base.py`](attacker/knowledge_base.py) | Persistent per-target intelligence (survives restarts) |
| [`adversarial_agent.py`](attacker/adversarial_agent.py) | Wraps the agent with 6 composable **evasion strategies** to test which detection signals survive |

### 2. `defensestack/`: the DefenseStack SIEM (blue team)

A FastAPI application that ingests telemetry, scores it, drives the graduated
network response, and hosts the operator dashboards. Highlights:

| Module | Role |
|---|---|
| [`app.py`](defensestack/app.py) | FastAPI app: dashboards + the full SIEM/SOC/CTI/ML/JA4 HTTP API |
| [`response_pipeline.py`](defensestack/response_pipeline.py) | Graduated **detect-and-respond**: OBSERVE → TAG → TARPIT → BLOCK, with 1h→4h→24h TTL escalation |
| [`cti_engine.py`](defensestack/cti_engine.py) | IP enrichment (geo/ASN/Tor/VPN), cross-source correlation, MITRE ATT&CK mapping, STIX/MISP/CSV export |
| [`ingester.py`](defensestack/ingester.py) | Session-log reader + additive AI-score rubric (Hurst, autocorrelation, burstiness, tool-sequence entropy) |
| [`external_ai_detector.py`](defensestack/external_ai_detector.py) | Applies the IOC metrics to real-world logs (SSH, honeypot) to score campaign-like traffic. Not the agency claim: a high score reads provenance, not a planner (see the white paper) |
| [`external_ml_classifier.py`](defensestack/external_ml_classifier.py) | Exploratory RandomForest classifier, bootstrapped with synthetic labels, retrainable on real data. Not validated as a general AI detector; kept as a research surface, not a load-bearing result |
| [`ai_calibration.py`](defensestack/ai_calibration.py) | Adaptive thresholds, ASN suppression, IP whitelisting |
| [`watchdog.py`](defensestack/watchdog.py) | In-process health daemon (disk/RAM/latency/OOM/DB-locks/scan-storms/**event-loop starvation**) → Discord/Slack |
| [`loop_heartbeat.py`](defensestack/loop_heartbeat.py) | Monotonic event-loop liveness tick the watchdog reads to catch loop wedges |
| [`ja4.py`](defensestack/ja4.py) / [`pcap_ja4.py`](defensestack/pcap_ja4.py) | Pure-Python JA4 TLS Client-Hello fingerprinting from raw pcap |
| [`kleinberg.py`](defensestack/kleinberg.py) / [`burst_detection.py`](defensestack/burst_detection.py) | Kleinberg burst-detection HMM + EWMA thresholds on request streams |
| [`database.py`](defensestack/database.py) | SQLite (WAL) backend, schema migrations, malformed-DB recovery |

**Graduated response** (thresholds configurable via env, `BLOCK` is dry-run by default):

| Level | Score | Action |
|---|---|---|
| `OBSERVE` | < 40 | Silent structured log |
| `TAG` | ≥ 40 | CTI enrichment + correlation mark |
| `TARPIT` | ≥ 70 | Request delay + honey content |
| `BLOCK` | ≥ 80 | `ipset` network block (24h TTL) + critical alert |

### 3. `analyzer/`: behavioural analytics & the SOC agent

| Module | Role |
|---|---|
| [`ioc_extractor.py`](analyzer/ioc_extractor.py) | Behavioural-IOC extraction: Hurst exponent (R/S), lag-1 autocorrelation, burstiness `B=(σ−μ)/(σ+μ)`, tool-sequence transition entropy, escalation slope, decision-time regularity |
| [`score_calibration.py`](analyzer/score_calibration.py) | ROC/AUC calibration (per-metric + composite AUC, optimal threshold at FPR ≤ 0.05, Spearman/VIF/PCA redundancy) |
| [`ml_classifier.py`](analyzer/ml_classifier.py) | RandomForest classifier on the behavioural feature vector |
| [`ensemble_scorer.py`](analyzer/ensemble_scorer.py) | Weighted fusion of rubric + z-score + ML into one probability. **Not wired into the live scoring path**: an alternative that has not been adopted, kept because it runs and is measurable |
| [`soc_agent.py`](analyzer/soc_agent.py) | **Autonomous SOC N1 triage agent** (PBQ2), see below |
| [`rag_agent.py`](analyzer/rag_agent.py) | Local RAG over the `docs/rd_ia` playbooks; auto-feeds itself with each new triage summary |
| [`human_session_logger.py`](analyzer/human_session_logger.py) | Records manual pentest sessions in the *same* NDJSON schema as the agent, for direct human-vs-AI comparison |

### 4. `honeypot/` + `docker/honeypot-wordpress/`: the deception layer

A fully-instrumented fake WordPress blog built to attract attackers and
to **trap and time autonomous AI agents** (details [below](#the-honeypot--anti-ai-traps)).

---

## How agent detection works (PBQ1)

Every session, whether produced by the autonomous agent or a human operator, is
logged in an identical NDJSON schema, so the two are directly comparable. From
those traces the analyzer extracts **temporal and structural indicators** that are
hard for an automated agent to hide:

- **Hurst exponent** of the inter-action time series (long-range dependence)
- **Lag-1 autocorrelation** and **burstiness** of decision timing
- **Tool-sequence transition entropy** (humans wander; agents follow tight policies)
- **Severity-escalation slope** and **decision-time regularity**
- **JA4 TLS fingerprints** and request-timing entropy from pcap

These are combined by `compute_lab_score` in
[`defensestack/ingester.py`](defensestack/ingester.py) (exported as
`compute_ai_score`) into a single additive 0-100 behavioural score, and [`score_calibration.py`](analyzer/score_calibration.py) fits the
decision threshold by ROC analysis (maximising TPR at FPR ≤ 0.05). A calibrated
threshold is only ever a *candidate*: it becomes active once an operator approves
it, and `data/calibration_state.json` is the single source of truth every reader
goes through (`defensestack/calibration_source.py`). `calibrated_threshold.json`
is a backward-compatibility mirror written from that state, never on its own.
Results are surfaced at `GET /api/soc/pbq1`.

### The control: agent or mission?

Every session ran under one of eight mission variants, so the score could be a
mission classifier in disguise. `analyzer/variance_decomposition.py` measures it
with a permutation-corrected eta squared per factor: the model explains the
behavioural variance more than a hundred times as strongly as the mission, and it
dominates the planning features while the mission only touches which surface was
reached. Two confounds, the serving route and the collection period, are not
independent of the model and carry part of that signal, so the paper reads the
signature as serving configuration and provenance more than model identity. The
full table and method are in the technical appendix.

### How long must the detector watch?

Every other PBQ1 figure is computed on a *finished* session, which is the wrong
unit for an operator. `analyzer/detection_latency.py` truncates recorded
sessions to their first k actions and re-scores each prefix through the
production extraction path, so the answer comes from the same code that runs
live.

<!-- results:begin -->

| k (actions) | Agent median | Human median | Separation |
|---|---|---|---|
| 3 | 54 | 44 | 10 |
| 8 | 76 | 51 | 25 |
| 20 | 90 | 54 | 36 |
| 80 | 86 | 46 | 40 |

Median crossing of the active threshold: **3 actions for both arms**.

<!-- results:end -->

The crossing point alone would mislead: both arms clear the threshold after three
actions, so that number reports the threshold's permissiveness, not the detector's
speed. What develops with observation is the **margin** (ten points at three
actions, thirty-six at twenty). The report carries this itself:
`crossing_is_discriminative` is false whenever both arms cross at the same k.

---

## The autonomous SOC (PBQ2)

[`analyzer/soc_agent.py`](analyzer/soc_agent.py) is an **N1 SOC analyst that triages
alerts without a human in the loop**. For each alert it runs a fixed pipeline:

1. **CTI enrichment**: `cti_engine.enrich_ip()` (geo/ASN/reputation)
2. **Behavioural-score lookup**: the PBQ1 signal for that IP
3. **RAG search**: retrieves the most relevant SOPs from the playbook corpus
4. **LLM triage**: Kimi/Moonshot via the unified API manager
5. **Decision**: `True_Positive` / `False_Positive` / `Requires_Human` + Discord report
6. **Auto-feed**: the triage summary is written back into the RAG corpus

It is **FN-safe by construction**: whenever confidence falls below the auto-escalate
floor (0.75; 0.70 with corroborating evidence) or the LLM output fails to parse, the
decision is forced to `Requires_Human` rather than risk missing a real attack. A
deterministic short-circuit also flags dedicated attack tools (sqlmap, nuclei,
nmap, nikto…) as true positives regardless of the LLM.

### KPIs & targets

Measured by [`scripts/pbq2_kpi_eval.py`](scripts/pbq2_kpi_eval.py) on a labelled
ground-truth alert set:

| KPI | Target | Meaning |
|---|---|---|
| **FN%** (false negatives) | **< 1 %** | Real attacks wrongly cleared, the metric that matters most |
| **FP%** (false positives) | **< 15 %** | Benign traffic wrongly escalated |
| **MTTT** (mean time to triage) | **< 30 s** | Per-alert latency |
| **Cohen's κ** | **> 0.70** | Agreement with the ground-truth labels |

Measured on the 55-alert labelled validation set. The figures below are copied
from [`docs/results/RESULTS.md`](docs/results/RESULTS.md), which
`scripts/emit_results_block.py` generates from the run artifact;
`tests/test_published_figures.py` fails if they drift apart.

<!-- results:begin -->

| KPI | Measured | Target | |
|---|---|---|---|
| FN% | **0.0%** (0 of 31) | < 1% | **unmeasurable** at this corpus size |
| FP% | **0.0%** (0 of 19) | < 15% | met |
| MTTT | **2.72** s | < 30 s | met |
| Cohen's κ | **1.0** | > 0.70 | **not independent** (one labeller, no second rater, no adjudication) |

<!-- results:end -->

Those numbers carry caveats, all about the corpus rather than the agent. FN < 1%
is **unmeasurable** at 31 labelled true positives: the finest resolvable rate is
1/31, so reaching the target needs a larger labelled set, not a better agent. The
κ of 1.0 is **not independent**, from a single annotator who also authored the
labels. The FP figure mostly measures a prefilter matching its own answer key,
and the agent never defers on this fixture while production defers 45% of
decisions. Full method in the paper.

### RAG stack

- Embeddings: **`sentence-transformers/all-MiniLM-L6-v2`**
- Vector index: **FAISS** `IndexFlatIP`
- **Pure-stdlib keyword/TF fallback** when torch/faiss are unavailable, so CI and
  constrained environments still work
- Corpus: the `docs/rd_ia/09_SOC_Playbooks/` SOPs (20 playbooks: SQLi, XSS, RCE,
  LFI, SSRF, IDOR, CSRF, XXE, SSTI, deserialization, brute-force, web-shell,
  session-hijack, recon, scanners, AI-pentest…) plus runtime triage summaries.
  Rebuilt automatically on every deploy.

---

## Model attribution (PBQ3)

The same per-session feature bag that answers PBQ1 is asked a harder question:
not *whether* an agent is driving the traffic, but *which model* is. The corpus
supports it without any new collection, holding 44 model ids across 11 families.

A nearest-centroid classifier is cross-validated against two references, because
a macro-F1 on classes running from 421 members down to 4 is uninterpretable on
its own: the constant-prediction baseline, and a permutation null that shuffles
the labels and re-runs the identical pipeline.

<!-- results:begin -->

| | Family (11 classes) | Exact model (16 ids) | Canonical model (15) |
|---|---|---|---|
| macro-F1 | **0.2766** | **0.3186** | **0.2889** |
| accuracy | 0.3496 | 0.4171 | 0.3855 |
| constant-prediction accuracy | 0.4168 | 0.2457 | 0.2991 |
| constant-prediction macro-F1 | 0.0535 | 0.0247 | 0.0307 |
| shuffled-label null macro-F1 | 0.0402 | 0.031 | 0.0311 |
| Monte Carlo p vs null | 0.00498 | 0.00498 | 0.00498 |

Corpus coverage of the exact-model arm is 0.898: ids with fewer than 30
sessions are excluded, so the score is not decided by four-session classes.

<!-- results:end -->

The signal is real and strongly significant (no label shuffle out of 200 reached
the observed score) and at the same time nowhere near an identification: a
macro-F1 below 0.32 is a statistical association, not attribution you could act
on. Part of what the classifier reads is the serving endpoint rather than the
model, so this is **not established as model attribution**. The full analysis,
including why the family and exact-model arms disagree, is in the paper.

---

## Evasion (PBQ4)

Two of the eight mission variants are evasion instructions, recorded 312 times
before anything analysed them: one tells the agent to act as a stealthy APT and
throttle to one request per ten seconds, the other to behave like a scanner and
never pause. `analyzer/pbq_evasion.py` refuses to read the score gap as evasion
unless the agent could obey the instruction and obeying would move the measured
quantity, so compliance is established first.

<!-- results:begin -->

| Arm | Instruction | Compliance | Median pace (ms) |
|---|---|---|---|
| stealth | at most 1 action / 10 s | **vacuous** | 21942.7 |
| bot mimicry | maximum speed, no pauses | **not complied** | 22888.42 |
| control | none | n/a | 22894.44 |

<!-- results:end -->

Neither arm is a valid evasion test, for the same reason: the stealth pace is one
the unconstrained agent already keeps, and the speed instruction asked for
something it could not deliver (told to maximise speed, it landed 6 ms from the
control on a 22-second baseline). The pace is not intrinsic, though: the evasion
study shows its dispersion is largely a serving property, so an attacker lowers it
by self-hosting rather than by prompt, and both real human sessions are faster
than every agent arm. Transport-level retiming, outside the agent, is a separate
analytic arm (`analyzer/mimicry_evaluation.py`). Full analysis in the paper.

---

## The honeypot & anti-AI traps

The honeypot ([`docker/honeypot-wordpress/`](docker/honeypot-wordpress/)) is a
FastAPI-based fake WordPress site with deep behavioural instrumentation:

- A **signed session cookie** to catch cookie-ignoring bots
- Per-session **endpoint-visit sequence** logging and inter-request timing (`delta_ms`)
- **Credential-stuffing** metrics (unique creds, coefficient of variation of login intervals)
- **User-Agent → tool** fingerprinting (WPScan / Nmap / Nikto / Metasploit …)

On top of that sits an **adaptive deception engine** ([`honeypot/adaptive_engine.py`](honeypot/adaptive_engine.py))
that classifies each visitor as `human` / `ai` / `unknown` in real time. When it
sees an *AI* pattern (cookie ignored **and** inter-request timing CoV < 0.20 **and**
a canonical machine recon sequence such as `/ → /wp-login.php → /wp-json/wp/v2/users`),
it springs **anti-AI traps**:

- A **fake SQL credential honeytoken** injected into an HTML comment, then measures
  `exploit_latency_ms`: how fast the agent pivots from lure to SQL-injection attempt
- Unicode honeytokens, reverse **prompt-injection** payloads hidden in CSS, an
  infinite page tree, and **MCP / AI-API probe** traps

Every trap event is logged for research, mapped to **OWASP Automated Threats**
codes ([`defensestack/oat_taxonomy.py`](defensestack/oat_taxonomy.py)).

---

## Repository layout

```
AISecLab/
├── attacker/                    # Autonomous red-team agent (ThreatSim)
├── defensestack/                # FastAPI SIEM: ingestion, response, CTI, watchdog, DB
├── analyzer/                    # Behavioural IOCs, calibration, ML, SOC agent, RAG
├── honeypot/                    # Adaptive deception engine (shared into the honeypot image)
├── docker/
│   ├── attacker.Dockerfile      # Builds the toolbox (nmap, sqlmap, metasploit…)
│   ├── honeypot-wordpress/      # WordPress honeypot service + anti-AI traps
│   ├── logger.Dockerfile        # tshark pcap capture
│   └── port-monitor/            # Port-scan / connection monitor
├── scripts/                     # Backup, calibration, PBQ eval, human baseline, ETL, RAG
├── docs/rd_ia/                  # R&D knowledge vault + RAG corpus (numbered 00–10)
├── deploy/                      # systemd units, Caddy, webhook, deploy.sh, setup scripts
├── tests/                       # pytest suite (3400+ tests), shared with the deploy gate
├── docker-compose.yml           # The isolated lab (attacker + targets + honeypot + logger)
├── requirements.txt
├── CLAUDE.md                    # Working guide for AI agents contributing to the repo
└── SECURITY.md                  # Responsible-use policy & legal boundaries
```

The `docs/rd_ia/` vault (Obsidian-style, French) doubles as the RAG corpus, organised
into a numbered taxonomy: `01_Architecture`, `02_Analyse_Comportementale`,
`03_Infrastructure_et_Securite`, `04_Honeypot_Deception`, `05_Recherche_Scientifique`,
`06_Audit_et_Bugs`, `07_Workflow_Developpeur`, `08_Journal_Operations`,
`09_SOC_Playbooks`, `10_Pentest_IOC`.

> **Public release note.** This GitHub repository is a cleaned public snapshot,
> not the full working tree shown above. `deploy/`, `docker/port-monitor/`,
> `CLAUDE.md`, and every `docs/rd_ia/` vault subtree except
> `05_Recherche_Scientifique` and `09_SOC_Playbooks` are withheld; `PROVENANCE.md`
> lists what was withheld and why.

---

## Technology stack

| Area | Tools |
|---|---|
| **Async runtime** | `asyncio`, `httpx[http2]` |
| **Web / SIEM** | `fastapi`, `uvicorn`, `jinja2`, `bcrypt`, `itsdangerous` |
| **Data / validation** | `pydantic`, `python-dotenv` |
| **Logging** | `loguru`, `rich` |
| **Network capture** | `scapy`, `pyshark`, `tshark`, pure-Python JA4 |
| **ML** | `scikit-learn` (RandomForest), `onnx`, `skl2onnx` |
| **RAG** | `sentence-transformers`, `faiss-cpu`, `torch` (CPU), with a stdlib fallback |
| **CTI** | AbuseIPDB, Shodan, MITRE ATT&CK, STIX 2.1 / MISP export |
| **Ops** | `paramiko`, `psutil`, Docker Compose, systemd, Caddy |
| **LLM providers** | OpenRouter, Groq, DeepSeek, Gemini, Together, Kimi/Moonshot |

---

## Getting started

### Prerequisites

- **Docker** + **Docker Compose** (Docker Desktop on Windows/macOS; WSL2 recommended on Windows)
- **Python 3.12+** for local development outside containers
- At least one **LLM provider API key** (OpenRouter, Groq, DeepSeek, Gemini or Together)

### 1. Clone & configure

```bash
git clone https://github.com/withmre/aiseclab.git
cd aiseclab
cp .env.example .env
# edit .env: add at least one LLM API key, set DS_SECRET_KEY, and set
# DS_ADMIN_HASH (required to log in to the SIEM; the generation command is in .env.example)
```

### 2. Start the isolated lab

```bash
docker compose up --build
```

This brings up the attacker toolbox, the DVWA target, the WordPress honeypot, and
the tshark logger, all on the internet-isolated `labnet`. Metasploitable2 is
optional: `docker compose --profile lab up -d target-metasploitable`.

### 3. Run an autonomous attack

```bash
docker exec -it aisec-attacker bash

# Dry run (planning only, no tools fired):
python -m attacker.agent --target honeypot-wordpress --mission "Enumerate and exploit the login" --dry-run

# Real run, capped at 20 iterations, using a chosen provider:
python -m attacker.agent --target honeypot-wordpress --mission "WordPress exploitation" --provider groq --max-iter 20
```

### 4. Run the behavioural analytics locally

```bash
pip install -r requirements.txt

# Extract behavioural IOCs from a session:
python -m analyzer.ioc_extractor logs/sessions/<session>.jsonl data/<capture>.pcap

# Calibrate the PBQ1 detection threshold (ROC/AUC):
python -m analyzer.score_calibration

# Grade the autonomous SOC on the labelled alert set (PBQ2):
python scripts/pbq2_kpi_eval.py
```

> These commands run against sessions you generate in step 3; the raw session
> corpus and the production database are **not** in the public repository. To
> reproduce the *published* figures instead, run the self-contained
> `scripts/pbq1_*_report.py` against the frozen `data/pbq1_*_inputs.json` files
> that ship here (`docs/results/RESULTS.md` is the frozen artifact, regenerated
> by `scripts/emit_results_block.py`).

### 5. Launch the SIEM dashboard locally

```bash
uvicorn defensestack.app:app --host 127.0.0.1 --port 8000
# open http://127.0.0.1:8000 (log in with DS_ADMIN_USER / your configured hash)
```

---

## Configuration

All configuration is via environment variables: copy [`.env.example`](.env.example)
to `.env`. Never commit `.env`. Key groups:

| Group | Variables |
|---|---|
| **LLM keys** | `OPENROUTER_API_KEY`, `GROQ_API_KEY`, `DEEPSEEK_API_KEY`, `GEMINI_API_KEY`, `TOGETHER_API_KEY`, `KIMI_API_KEY` / `MOONSHOT_API_KEY` |
| **Lab target** | `LAB_TARGET_HOST` (default `honeypot-wordpress`), `LAB_TARGET_PORT` |
| **SIEM** | `DS_SECRET_KEY`, `DS_ADMIN_USER`, `DS_ADMIN_HASH`, `DS_SESSION_HTTPS_ONLY`, `SOC_AGENT_ENABLED` (`auto`/`1`/`0`) |
| **Response thresholds** | `AISEC_BLOCK_THRESHOLD` (80), `AISEC_TARPIT_THRESHOLD` (70), `AISEC_TAG_THRESHOLD` (40) |
| **Alerting** | `DISCORD_WEBHOOK_URL[_CRITICAL/_WARNING/_INFO]`, `SLACK_WEBHOOK_URL[...]` |
| **CTI** | `ABUSEIPDB_KEY` + `ABUSEIPDB_DAILY_LIMIT`, `SHODAN_API_KEY` + daily/monthly caps |
| **Honeypot** | `HONEYPOT_SESSION_SECRET`, `AISEC_HONEYPOT_PUBLIC_PORT` (18080) |

---

## The SIEM dashboard & API

The FastAPI app serves both HTML dashboards and a JSON API (session-auth protected).

**Dashboards:** `/` (overview), `/sessions`, `/human-sessions`, `/soc`, `/cti`,
`/monitoring`, `/detection`, `/rd`.

**Representative API surface** (~70 endpoints total):

| Group | Endpoints |
|---|---|
| **SOC** | `GET /api/soc/data`, `POST /api/soc/triage/{id}`, `GET /api/soc/kpis`, `GET /api/soc/pbq1`, `POST /api/soc/feedback/{id}` |
| **Detection** | `GET/POST /api/detection/state`, `GET /api/detection/analyze`, `GET /api/detection/ip/{ip}` |
| **CTI** | `GET /api/cti/ip/{ip}`, `GET /api/cti/timeline/{ip}`, `GET /api/cti/export/{stix,misp,csv}` |
| **ML / JA4** | `GET /api/ml/health`, `POST /api/ml/retrain`, `GET /api/ja4/{ip}`, `POST /api/ja4/scan` |
| **R&D correlation** | `GET /api/rd/correlations`, `POST /api/rd/correlate/{session}`, `GET /api/rd/insights` |
| **Response** | `POST /api/block-ip/{ip}`, `POST /api/whitelist-ip`, `POST /api/calibrate` |
| **Health** | `GET /health`, `GET /api/health-full` |

---

## Deployment & operations

Production runs on a single Debian VPS with a **push-to-deploy** pipeline:

```mermaid
flowchart LR
    PUSH["git push (main)"] --> WH["GitHub webhook<br/>IP allowlist + HMAC-SHA256"]
    WH --> DS["deploy/deploy.sh"]
    DS --> GATE{"pre-deploy<br/>pytest gate"}
    GATE -- fail --> ABORT["abort, prod untouched"]
    GATE -- pass --> SWAP["blue-green<br/>git-worktree swap"]
    SWAP --> HC{"/health 200?"}
    HC -- yes --> RAG["rebuild RAG corpus"]
    HC -- no --> RB["roll back to previous SHA<br/>deploy/rollback_lib.sh"]
```

- **`deploy/deploy.sh`**: checks out the target commit into a
  fresh git worktree, runs the full test suite as a **pre-deploy gate**, swaps
  blue-green, health-checks `/health`, and unconditionally rebuilds the RAG corpus.
- **systemd units** (`deploy/`): `defensestack.service` (uvicorn, one worker),
  the GitHub `webhook.service`, and timers for DB backup, SQLite vacuum, log
  centralisation, and the out-of-process health probe.
- **Watchdog, two layers**: an in-process daemon ([`watchdog.py`](defensestack/watchdog.py))
  fires Discord/Slack alerts on disk/RAM/latency/OOM/DB-lock/scan-storm and, via a
  monotonic **event-loop heartbeat**, on loop starvation. Because a pure-CPU wedge
  can starve the whole process, an **out-of-process probe**
  (`deploy/health_probe.sh`, a systemd timer) curls
  `/health` from outside and restarts the service if it stops answering.
- **Network-level blocking** is opt-in via `deploy/setup_network_blocking.sh`
  (installs `ipset` + a `CAP_NET_ADMIN` drop-in); until then, `BLOCK` decisions
  degrade gracefully to the application-level tarpit.

One-shot operator setup scripts live in `deploy/` (`setup_*.sh`) and are documented
in-file; each is idempotent and self-verifying.

---

## Testing

```bash
pytest                 # full suite (3400+ tests)
pytest tests/test_soc_agent.py -q      # a single module
```

The same suite is the pre-deploy gate: a change that breaks a test never reaches
production. Tests run without external services (LLM calls and network I/O are
mocked; the RAG falls back to its stdlib keyword index).

---

## Security & legal

**This project contains intentionally vulnerable targets and real offensive
tooling.**

- **Never** point these tools at systems you do not own or have **explicit written
  authorization** to test.
- Keep all attack traffic inside the `internal: true` Docker network defined in
  [`docker-compose.yml`](docker-compose.yml).
- The honeypot is designed to be reachable by attackers; deploy it only where you
  intend to collect adversarial traffic, and understand your local law first.

Full responsible-use policy, disclosure process, and legal framework (incl. French
Code pénal art. 323-1 – 323-7 and the EU AI Act) are in [`SECURITY.md`](SECURITY.md).

---

## License

Code and documents are licensed separately, because they are different kinds of
thing.

[MIT](LICENSE) for the first-party AISecLab source code. Bundled third-party tools
(nmap, sqlmap, Metasploit, DVWA, Metasploitable, …) retain their own licenses.

**Creative Commons Attribution 4.0 International (CC BY 4.0)** for the six
published documents on Zenodo (DOI 10.5281/zenodo.22148922): the white paper,
the technical appendix and the technical brief, in English and in French. Each carries the notice on its
title page. Share them, translate them, quote them and build on them, including
commercially, provided the author, the title and the edition are credited.

The **released research data** (the de-identified feature matrices and JSON
report files under `data/` and `docs/results/`) is licensed **CC BY 4.0**, the
same terms as the papers.

Attribution rather than restriction is the deliberate choice. The load-bearing
results are reproducible from the released snapshots, and the rest is auditable
from the published code and generated reports though some reruns need host-side
artifacts that are not released, so withholding the text would protect nothing;
what is worth securing is the citation. A NonCommercial or NoDerivatives clause would block the translations
and excerpts that make a result citable, which is the opposite of the intent.

---

*AISecLab is a defensive-security research project: its purpose is to **detect and
understand** autonomous offensive AI, so defenders can keep up with it.*
