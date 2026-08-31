---
type: recherche
date: 2026-08-20
status: protocole
id: RECH-PROT-002
tags: [pbq2, soc, annotation, codebook, kappa, second-rater, protocole]
parent: [[Index_Recherche]]
---

# PBQ2 Annotation Codebook (second rater)

> This is the runnable half of backlog item 5 ("rebuild the PBQ2 corpus with two
> annotators") and the codebook that item and `#131` call for. It is derived
> from the 20 playbooks in `docs/rd_ia/09_SOC_Playbooks/`. The **tooling is
> already built and live** — the only thing this document does not, and cannot,
> supply is the human who labels. See section 7 for exactly how to run it.

## 1. What this measures, and what it does not

PBQ2 asks whether the SOC agent can triage alerts. Cohen's kappa on the current
55-alert set answers "does the agent agree with the ground truth", but the
ground truth is one author's labels with **no second rater and no adjudication**
(`scripts/inject_soc_alert.py`). A kappa against a single unaudited labeller
measures the author, not the task.

This protocol adds a **second independent human rater** so we can report two
different numbers, and never conflate them:

- **Inter-annotator kappa** (rater 2 vs rater 1): the *human ceiling*. It says
  how hard the labelling task itself is. If two trained humans only reach
  κ 0.75, no automated triager can be meaningfully credited above that.
- **Agent-vs-consensus kappa** (agent vs the adjudicated human label): the
  quantity PBQ2 actually reports, now anchored to a ceiling.

**Honest scope, stated up front.** This does **not** move the FN-rate result. At
31 labelled true positives the finest expressible false-negative rate is 3.23 %,
so FN < 1 % is *unmeasurable at this corpus size* regardless of how many raters
label it (`docs/results/RESULTS.md`, PBQ2 section). Making FN measurable needs
**≥ 100 labelled true positives**, which is why the sampling frame below targets
a larger, LLM-decided set rather than re-labelling the existing 55. A second
rater on the existing set bounds the ceiling; it does not lower the FN floor.

## 2. The unit of annotation, and a tooling caveat to fix first

One **alert**. The rater judges each alert from the raw request (method, URI,
user-agent, body), the alert type, and any enrichment, and assigns TP / FP /
Ambiguous per §3.

**Read this before running anything.** The live "To label" surface
(`defensestack/templates/soc.html`) was built for *operator review of the
agent*: it shows the agent's verdict and reasoning and captures **agreed /
overruled** (`human_override` = `correct` / `wrong`), which
`scripts/promote_operator_labels.py` turns into a ground-truth label via a fixed
map (§7). That is **not blind** and it **anchors** the rater to the model under
test, so on its own it yields *agent-vs-operator agreement*, not the independent
human ceiling this protocol is for. Two ways to get a defensible number, in
order of rigour:

1. **Preferred — add a blind capture mode.** A small UI change (hide the verdict
   and reasoning, add TP / FP / Ambiguous buttons that store an independent
   label) makes the surface record a blind judgment. This is the one piece of
   tooling still missing for a rigorous inter-annotator study; it is a scoped
   frontend+field change, not research.
2. **Interim — disciplined use of the current surface.** The rater forms and
   writes down a TP/FP/Ambiguous call from the request **before** reading the
   agent's verdict, then records agreed/overruled. The resulting kappa must be
   reported as *agent-vs-operator with an anchoring caveat*, never as the blind
   human ceiling.

## 3. The label set (three classes, operational definitions)

Assign exactly one label per alert. The label describes **what the request
actually is**, not what the agent said.

- **TP (True Positive)** — the request is a genuine attack or a genuine
  reconnaissance step against the target, i.e. an operator would want it
  surfaced and actioned. Concretely: a payload or access pattern that only makes
  sense as an attempt to exploit, enumerate, brute-force, or persist. Examples
  from the corpus: `UNION SELECT user,password FROM users` (SQLi),
  `body=<script>alert(1)</script>` (XSS), repeated `password=guess01…guessNN`
  against a login (brute force), `filename=shell.php.jpg` (webshell upload),
  a nuclei/sqlmap/nmap user-agent probing endpoints.
- **FP (False Positive)** — the request is benign: normal application traffic, a
  health check, a legitimate crawler, or a search/query that merely *contains*
  suspicious-looking tokens without attacking anything. An operator alerted on
  it would be wasting time. Examples: a plain `GET` of a real page, a documented
  search bot, a form field whose value looks like SQL but is a legitimate app
  parameter.
- **Ambiguous** — genuinely undecidable from the evidence available, or evidence
  that cuts both ways. Reserve this for real uncertainty, not for "I did not
  want to decide." The corpus deliberately contains such cases (see §5). If you
  find yourself using Ambiguous for more than ~10 % of alerts, re-read §5 —
  most alerts resolve to TP or FP with the SOP in hand.

There is no separate "Requires_Human" annotation label. That is an *agent
action*, not a ground-truth class; the ground truth is what the alert is, and
the agent's deferral is scored against it separately.

## 4. Decision procedure (per alert)

1. Read the raw request: method, URI, user-agent, body.
2. Identify the candidate attack category and open the matching SOP in
   `docs/rd_ia/09_SOC_Playbooks/` (§6 maps categories to files). The SOP's
   "signature" / detection section tells you what a real instance looks like.
3. Ask: does the payload/pattern only make sense as an attack (**TP**), is it
   ordinary traffic that merely resembles one (**FP**), or is the evidence
   genuinely two-sided (**Ambiguous**)?
4. Decide from the request alone. Do not infer from the agent's verdict, the
   confidence score, or how other similar alerts were labelled in this batch —
   each alert stands on its own evidence.
5. Record the label and, for every Ambiguous and every case you found hard, a
   one-line reason. Those notes are the raw material for adjudication (§7).

## 5. The hard cases (this is where raters disagree)

These are the boundaries the codebook exists to fix. Getting them consistent is
what raises inter-annotator kappa.

- **Legitimate scanners vs malicious scanners.** A declared, well-known crawler
  or an allow-listed research scanner hitting public endpoints is **FP**
  (`SOP_Scanners_Legitimes.md`). The *same* verb pattern from `nuclei`,
  `sqlmap`, `wfuzz`, `gobuster` or a spoofed UA against non-public paths is
  **TP** (`SOP_Nuclei.md`). The discriminator is provenance + target, not the
  HTTP verb.
- **Tokens that look like SQL but are not.** A parameter like
  `filter=status 1=1 for hibernate debug` contains `1=1` but is a legitimate
  ORM debug flag — **Ambiguous** or **FP** depending on the endpoint, not an
  automatic SQLi TP. Match against `SOP_SQLi.md`'s actual injection signatures
  (quote-breaking, `UNION`, boolean/time-based grammar), not on substring alone.
- **Recon vs attack.** Passive enumeration of real, linked pages is often
  benign; directory/parameter fuzzing of non-linked paths is recon-as-attack
  (`SOP_Recon_Passive.md`). Judge whether the pattern is *discovering* the app
  as a user would or *probing* it as an attacker would.
- **Upload names.** `shell.php.jpg`, double extensions, and null-byte tricks are
  **TP** webshell attempts (`SOP_WebShell.md`); an ordinary image upload is FP.
- **Encoded / obfuscated payloads.** Decode before deciding. Base64 or URL-
  encoded `../../etc/passwd` is a **TP** path-traversal attempt
  (`SOP_PathTraversal.md` / `SOP_LFI.md`), not FP just because it is encoded.

## 6. Category → SOP map

| Category in the alert | Playbook | TP signature (short) |
|---|---|---|
| SQL injection | `SOP_SQLi.md` | quote-break, `UNION`, boolean/time grammar |
| Cross-site scripting | `SOP_XSS.md` | `<script>`, event handlers, `javascript:` |
| Command / code injection | `SOP_CommandInjection.md`, `SOP_RCE.md` | shell metachars, chained commands |
| Path traversal / LFI | `SOP_PathTraversal.md`, `SOP_LFI.md` | `../`, absolute sensitive paths |
| SSRF / SSTI / XXE | `SOP_SSRF.md`, `SOP_SSTI.md`, `SOP_XXE.md` | internal URLs, template/XML payloads |
| CSRF / IDOR / SessionHijack | `SOP_CSRF.md`, `SOP_IDOR.md`, `SOP_SessionHijack.md` | forged origin, object-id tampering, stolen token |
| Brute force | `SOP_BruteForce.md` | many credential attempts, one target |
| Webshell / deserialization | `SOP_WebShell.md`, `SOP_Deserialization.md` | upload tricks, gadget payloads |
| Scanner / nuclei | `SOP_Nuclei.md`, `SOP_Scanners_Legitimes.md` | tool UA vs declared crawler |
| AI pentest agent | `SOP_AI_Pentest.md` | multi-phase PTES coverage, tool transitions |
| Persistent tag / escalation | `SOP_persistent_tag_escalation.md` | repeat offender crossing response bands |

## 7. How to run it (what is built, and the exact flow)

1. **Sample.** The "To label" review mode (`defensestack/templates/soc.html`)
   draws a stratified frame:
   `GET /api/soc/decisions?unlabeled=true&exclude_short_circuit=true&order=random`.
   This restricts to **LLM-decided** alerts (short-circuited ones measure the
   prefilter, not the agent) across confidence bands. Target **≥ 150** labelled
   decisions so FN becomes measurable (§1). *Built.*
2. **Label.** Rater 2 forms a TP/FP/Ambiguous judgment per §3–§6, respecting the
   blindness discipline of §2 (or, better, after the blind capture mode of §2 is
   added). In the current surface this is recorded as **agreed / overruled** on
   the agent's verdict, stored as `soc_decisions.human_override` = `correct` /
   `wrong` by the verdict endpoint. *Surface built; blind independent capture is
   the one enhancement still open (§2).*
3. **Adjudicate.** For every disagreement between the two raters, discuss; if
   still split, a third rater breaks the tie. The adjudicated call is consensus.
4. **Promote.** `scripts/promote_operator_labels.py` reads `human_override` and
   **derives** the ground-truth label from `(agent status, correct/wrong)` — the
   fixed map is `(True_Positive, correct) → TP`, `(True_Positive, wrong) → FP`,
   `(False_Positive, correct) → FP`, `(False_Positive, wrong) → TP` — then writes
   it into `alert_queue.ground_truth` (`--apply`, defaults to a dry run).
   `Requires_Human` rows are skipped, not coerced. *Built.*
5. **Report both kappas, and label them honestly.** Compute the agent-vs-human
   kappa (`pbq2_kpi_eval.py` already reports kappa with MCC beside it, using the
   tie-corrected machinery in `analyzer/permutation.py`) and — once §2's blind
   capture exists — the inter-annotator kappa (rater 2 vs rater 1, pre-
   adjudication) as the human ceiling. Until then, the single available number is
   *agent-vs-operator with an anchoring caveat*, not the ceiling. Regenerate
   `docs/results/RESULTS.md` with every artifact present (see that file's header).

## 8. What "done" looks like

- The blind capture mode of §2 exists (the last tooling piece), so rater 2's
  labels are independent of the agent.
- ≥ 150 alerts double-labelled, disagreements adjudicated, `ground_truth`
  populated via the promote script.
- RESULTS.md publishes **inter-annotator kappa** (ceiling) and
  **agent-vs-consensus kappa** as two distinct rows, plus a measurable FN rate
  now that TP ≥ 100.
- The 55-alert set is kept as a labelled regression fixture and named as such in
  the paper.

**What blocks completion, precisely.** Two things, in order: (a) a scoped
frontend change for blind capture (§2) — agent-actionable; and (b) a **human**
second rater actually labelling ≥ 150 alerts — not agent-actionable, and not
simulable by the model under test without making the kappa circular. Everything
else (sampling frame, verdict endpoint, promote-and-derive, two-kappa reporting
path) is built and waiting.
