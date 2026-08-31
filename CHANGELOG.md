# Changelog

Reader-facing history of AISecLab. This file is the short version; the
exhaustive, per-cycle record with full diagnosis and rationale is kept in the
maintainer's private working repository and is not part of this public release.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
The project ships continuously: every push to `main` runs the pytest gate and
auto-deploys, so there are no release tags. Entries are grouped by month.

## Unreleased

### Added
- **PBQ1 negative-class tier H2** (`attacker/scripted_attacker.py`,
  `analyzer/pbq1_h2_scripted.py`): the load-bearing comparison, run at last. A
  scripted non-LLM tool chain against the honeypot, 72 sessions, same job,
  target, HTTP and feature pipeline as the agent, the operator differs, so
  the comparison is on the full 35-feature matched channel. Two-part result. The
  composite matched score is a **supported null** (AUC 0.522, bootstrap CI
  [0.448, 0.592], n 1349/72): the detector as scored cannot tell an LLM planner
  from a fixed tool chain, so its separation from commodity traffic is not
  evidence of agency. But
  six features separate even length-matched: tool-sequence entropy (0.49 vs
  0.0), PTES coverage (1.0 vs 0.31), payload entropy (4.9 vs 2.3), plus
  timing-variance, a real signal the composite cancels by summing
  machine-regularity terms (favour the script) against structure terms (favour
  the agent). A classifier on those features separates the arms offline, but this
  is not established as agency: later ladder controls show the structural channel
  reads a fixed construction vocabulary (provenance, invariant S0/S1/S2) and the
  timing residual's mechanism stays unresolved (reframed 2026-08-19). The
  scripted arm
  makes real bounded HTTP to the honeypot with real timing and is isolated from
  calibration (ground_truth_label='scripted', which the loader drops).
- **PBQ1 negative-class tier H1** (`analyzer/pbq1_h1_baseline.py`): the agent
  against 7307 profiles of real commodity attack traffic, the first PBQ1
  negative class with n in the thousands rather than 2, and it needed no
  recruitment. The two pipelines share 6 of 35 matched-channel features, so the
  comparison sees 17% of the behavioural surface and says so next to every
  figure. **Result: no scale-free shared feature is established as separating
  the agent from commodity traffic** once the observation window and the
  attacked protocol are both held fixed. Two controls, each of which overturned
  a headline. Matching series length drops `burstiness` from AUC 0.6089 to
  0.5196 (p 0.281), because H1 profiles carry a median of 15 events against 35
  for sessions and these estimators are length-biased. Matching the attacked
  protocol drops the last survivor: the agent arm is entirely HTTP against the
  honeypot while the length-banded H1 arm is 92% SSH, and restricting H1 to the
  honeypot takes `lag1_autocorrelation` from AUC 0.8796 (p < 1e-4) to 0.4776
  (p 0.70), with a bootstrap interval of [0.3757, 0.5761] that excludes 0.8796,
  so small n is not the explanation. The negative class excludes the lab's own
  containers: `172.18.0.3` is the attacker (11 325 samples, AI score 79),
  `172.18.0.2` the honeypot, `127.0.0.1` the healthcheck. Rate features are reported but never
  counted: an H1 profile spans 29 hours against 11 minutes for a session.
- **PBQ3 (model attribution)** and **PBQ4 (evasion)**, both answered on the
  existing corpus with a stdlib Monte-Carlo permutation framework
  (`analyzer/permutation.py`). Attribution is a real, highly significant signal
  (z = 31 to 52) but far from an identification (macro-F1 < 0.32, accuracy and
  macro-F1 reported together because they disagree). Neither recorded evasion
  arm actually tested evasion: both return `vacuous` / `not_complied`, because
  the stealth instruction asked for a pace the agent already kept and the speed
  instruction asked for one it could not move.
- **PBQ1 channel discrimination** (`analyzer/pbq1_discrimination.py`): measures
  which channel each negative class lands on. The confirmed separation is
  provenance (AUC 0.93, p 0.03); the behavioural separation is under-powered at
  n=2 humans (AUC 0.76, p 0.24), and the matched channel spreads the AI
  sub-variants over 3 points, so it reads "AI through the honeypot", not
  "agent vs automation".
- **Power analysis** (`analyzer/power_analysis.py`): how much data each open
  measurement needs before it can conclude (2 humans prove the provenance gap,
  ~93 to bound the human false-positive rate, ~200 doubled alerts for PBQ2 kappa).
- Settings page (`/settings`): Discord/Slack webhooks, AI provider keys,
  detection thresholds and CTI quotas editable from the authenticated UI,
  persisted to the server `.env` through an allowlisted writer that masks
  secrets on read and never returns a stored value to the browser.
- Client-side translation catalogue (`window.t`) so strings built in JavaScript
  are localised, not just static template text.
- Favicon and a page description on both shells.
- Build identity (`commit`, `branch`, `committed_at`) in the startup log and in
  the authenticated `/api/health-full`.
- `CHANGELOG.md` and `CONTRIBUTING.md`.
- **The white paper, published.** A first edition of the research series: a white
  paper, a technical appendix and a five-page technical brief, in English and in
  French (six PDFs), generated from one frozen macro set so no two can disagree on
  a number. Licensed CC BY 4.0, archived on Zenodo under a reserved DOI, with
  `paper/CITATION.cff`, `paper/SHA256SUMS.txt` and a `paper/REPRODUCING.md` that
  now carries a command for every published surface (the adversarial ladder, the
  open-vocabulary control, the honeypot-served second harness and the evasion
  ladder were added).
- **A threat model in `SECURITY.md`**: the exposed surfaces, the assets, the
  adversaries considered, what is out of scope and the residual risks, written
  with no withheld operational literal.

### Changed
- **Agency verdict made consistent across every surface.** A third external
  review found the generated `RESULTS.md` still overclaiming agency where the
  paper said it was not established: the R1 reframe had reached one generator
  but not its sibling `scripts/pbq1_h2_report.py`, nor the agency-classifier
  report, three root docs and two chapter tables. All now carry the settled
  verdict (timing separates offline and survives its controls, agency not
  established, mechanism unresolved). No published number changed. A new
  `tests/test_agency_claim_consistency.py` scans every published surface and both
  JSON reports so the claim cannot drift back in.
- **UI: conditional colour moved out of `style` attributes into classes.** The
  score/abuse bars and the `.mini-value` cells now select a state class
  (`.is-danger` / `.text-danger` and friends) instead of writing a token into a
  `style` attribute; width stays inline as sanctioned computed geometry. Inline
  styles 189 to 167, with `test_inline_style_budget` ratcheting the count so it
  can only fall and `test_no_conditional_colour_in_a_style_attribute` banning the
  pattern.
- **UI: repeated markup collapsed into shared `_ui.html` macros.** The
  hand-written breadcrumb trail (14 copies), page header (11 copies) and KPI
  tile (the uniform `.stat-card` rails on four pages, 24 copies) now render from
  `crumb()`, `page_head()` and `tile()`, imported `with context` so `t()` still
  resolves. The stylesheet is untouched, so this is a no-visual-change refactor:
  a whitespace-normalized diff of the rendered pages before and after is
  identical. Divergent tiles (progress bars, value-first order, dynamic trends)
  stay inline on purpose. `test_no_js_writes_to_elements_that_do_not_exist` now
  parses the rendered DOM rather than the template source, so a macro-supplied
  `id` reads as declared.
- **UI: literal colour lifted out of five more `style` attributes into utility
  classes.** Pure single-property `style="color: var(--text-main|dim|danger)"`
  on static elements now use the existing `.text-main` / `.text-dim` /
  `.text-danger` classes, which apply the identical colour (verified by CSS
  specificity: no higher-specificity rule contends). The per-file inline-style
  ratchet drops accordingly (attacker_detail 55→53, detection 41→39,
  session_detail 12→11). The remaining inline styles are sanctioned computed
  geometry (`width:{{…}}%`) or varied compound styles that need a component
  class, not a utility swap.
- **PBQ1 reframed.** An LLM-driven agent is now told apart from **the other
  sources of attack traffic a host receives**, with a hierarchical negative
  class (H1 commodity traffic / H2 scripted automation on the same job / H3
  human pentesters, n=2 case study), not from "a human pentester" alone. The
  old phrasing rested the whole result on the single class the corpus lacks.
- The login page follows the operator's stored theme instead of hardcoding dark.
- **README redesigned, then tightened.** A centred masthead with a DOI badge, a
  result diagram (the AUC 1 to 0.522 to 0.86 collapse), corrected architecture and
  deploy diagrams, and a faithful French mirror (`README.fr.md`). A later pass cut
  the repetition, the emojis and the em dashes so it reads as a code README rather
  than a second copy of the paper.

### Fixed
- **SIEM UI, an accessibility and layout pass.** A revived orphaned CSS-nesting
  block restores the mobile card-table layout (dead since a breakpoint refactor);
  forced-colors opt-outs on the elements where colour is the datum (the AI-split
  bar, the service dots); four clipped detail-page tables wrapped so they scroll
  on mobile; the IP-modal close button raised to a 32px pointer target;
  `tabular-nums` on the large metric values; and a stray French confirm dialog
  put back to English.

## 2026-07

### Added
- AI Attacker page (`/attacker`): live tuning of the offensive R&D agent
  (pause/resume, cooldown, budget, temperature, max tokens, provider weights)
  with hot-reload, plus a guided bootstrap for running the attacker from a
  second VPS over the public internet.
- Global identity correlation (`/identities`): union-find clustering of
  cross-IP observations from cookies, device fingerprints and a
  JA4/UA/header triplet, with a guard against clustering on JA4 alone.
- Research page (`/research`) publishing the calibration and PBQ figures.
- Detection model card on the dashboard: score histogram, CoV/APM scatter and
  a client-side AUC (Mann-Whitney).
- French/English UI by `Accept-Language`, with a 724-key French catalogue.

### Changed
- Design refresh: single hand-written stylesheet rebuilt on theme tokens,
  Libre Franklin + IBM Plex Mono, two themes (dark default, light).
- Fonts and FontAwesome self-hosted; the CSP now allows `'self'` and nothing
  else, so the analyst console contacts no third-party origin.
- Honeypot HTTP surface de-branded and exposed through Caddy on port 80.
- Attacker Docker image dependencies pinned via a lock file.

### Fixed
- Network-level blocking was a silent no-op: the ipset existed but was never
  referenced by an iptables `--match-set` rule.
- Shell no longer flashes a fallback font on load; sidebar collapse animates on
  a single timeline.
- `/cti/attacker/{ip}` scanned 92M honeypot events synchronously on every click,
  freezing the single worker for seconds; now grep-before-parse and off-loop.
- Truncated AI sessions caused by provider rate limits are detected and excluded
  from calibration instead of poisoning the score distribution.
- SQLite corruption recovery bounded by a circuit breaker (3 restorations/hour)
  with a veto when the database is already healthy.

## 2026-05 / 2026-06

### Added
- Autonomous SOC agent (PBQ2): LLM triage over a RAG of standard operating
  procedures, with CTI enrichment and Discord escalation.
- Behavioural AI-agent detection (PBQ1): 0-100 score, ROC/AUC calibration, a
  progressive response pipeline (tag, tarpit, block) and an ML classifier.
- JA4 TLS fingerprinting, PCAP ingestion, CTI engine with MITRE/STIX export.
- Human-session tracking to build a non-AI baseline.
- Auto-deploy pipeline: GitHub webhook, pytest gate, blue-green swap, health
  poll and RAG rebuild.

### Fixed
- Repeated SQLite corruption and WAL lock storms under concurrent writers.
- Disk exhaustion from an O(n^2) session-sequence append and an archive cron
  writing to the wrong path.
