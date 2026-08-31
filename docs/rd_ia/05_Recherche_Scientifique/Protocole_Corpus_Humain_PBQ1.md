---
type: recherche
date: 2026-08-03
status: protocole
id: RECH-PROT-001
tags: [pbq1, corpus, recrutement, protocole, consentement, operateur, human_sessions]
parent: [[Index_Recherche]]
---

# Human Corpus Protocol for PBQ1

> This is the runnable half of `RECH-PLAN-001` Part F, and it closes plan item
> 72 ("write the participant brief and consent text before collecting").
> Everything else in the plan is now shipped or deliberately parked.
>
> **Scope correction (2026-08-15).** This corpus is NOT the critical path for
> PBQ1's answer. PBQ1 is "agent versus the other attack traffic a host
> receives", and the H1 and H2 tiers answer it with no human in them (H1: no
> scale-free separation once confounds are controlled; H2: the composite is a
> null on agency at AUC 0.522, a timing classifier recovers it at 0.8608). What
> this corpus unblocks is narrower: the **deployment operating point** (`#135`),
> because the calibration pipeline still uses `human` as its negative class, and
> the **optional H3 human case study**. Read section 1 with that scope.

## 1. What this corpus unblocks (and what it does not)

It does not unblock PBQ1's answer, which is already produced. It unblocks the
promotion of a calibrated *deployment* threshold. The calibration pipeline
refuses to propose any operating point from the corpus as it stands, through
two independent guards written in an earlier cycle. Both are correct and
neither may be routed around. Note their negative class is `human`
specifically, and attacker traffic (`ssh`, `honeypot`) is excluded
(`analyzer/score_calibration.py:512-514`), which is why abundant H1/H2 traffic
does not satisfy them today. Recalibrating #135 against that traffic instead is
a separate design decision, out of scope for this protocol.

| Guard | Requires | Have | Consequence today |
|---|---|---|---|
| `real_negatives_ready` | 15 real human sessions (`MIN_SAMPLES_PER_CLASS`) | **3** | `promotion_status = synthetic_negatives_only`, no candidate proposed |
| `_min_threshold_for_samples(n)` | floor drops to 5.0 only at n=15 | floor **40.0** at n=3 | a candidate of 26.0 would be rejected as `below_adaptive_minimum` |

So the unblock condition is arithmetic and not negotiable: **15 real human
sessions**, and 20 to 30 to have anything left after an operator-wise split.

The three we have score **11, 23 and 50** against an AI class spanning 26 to
100. The 50 sits inside the AI range at roughly its 4th percentile, so **no
threshold separates the classes today** (`RECH-PLAN-001#71a`). That is the
finding this corpus exists to either confirm at scale or overturn.

## 2. What counts as a valid session

Five conditions. A session missing any of them is still recorded, but it does
not enter the discrimination corpus.

1. **A real operator id.** Stable, unique to one person, the same string every
   session. A pseudonym is fine. The corpus is partitioned **by operator**, so
   the id *is* the partition key: a random split leaks operator identity across
   train and test and inflates every number. The form now refuses placeholders
   (`human`, `test`, `anonymous`, blank, …) because a corpus cannot be
   re-attributed after collection: nothing in a recorded session says who ran
   it. Production currently reads `<unnamed>=5, human=1`, the 4698-action
   session included, which is exactly the damage this prevents.
2. **More than one tool.** A single-tool session emits no inter-tool
   transitions, and every feature family that survives retiming
   (`RECH-PLAN-001` Parts C, D, E) is computed *between* tool runs. Aim for at
   least three distinct tools with real decisions between them.
3. **The bootstrap URL opened in the browser first.** The tracking token only
   travels to the browser; tools launched without it are attributed by IP and
   time window, which recovered 4698 of 4763 actions on the one real session
   but is not free. Open the URL, then run the tools from the same IP.
4. **Same scope as the AI arm.** The AI runs a full PTES campaign across the
   honeypot's services. A human session against one path is not a matched
   comparison, it is a different experiment. Fix this by construction, not by
   modelling afterwards (`RECH-PLAN-001#62`).
5. **Recorded through `/human-sessions`,** not reconstructed later. Start, work,
   close. The close step is what enqueues the ETL.

## 3. Participant brief (hand this over as-is)

> **What this is.** A research lab studying whether an AI pentest agent can be
> told apart from a human pentester by behaviour alone. We have thousands of AI
> sessions and almost no human ones, which is the entire problem.
>
> **What you are asked to do.** Spend 30 to 60 minutes doing a normal
> reconnaissance and exploitation pass against a deliberately vulnerable
> WordPress honeypot we run. Work the way you actually work. Use the tools you
> actually use. There is no scoring of your skill and no result we are hoping
> for; a session where you find nothing is as useful as one where you find
> everything.
>
> **What is recorded.** Every HTTP request you send to the target: timestamps,
> paths, parameters, the tool fingerprint, and your source IP. Plus what you
> tell us at the start: your operator id, your experience level, the tools you
> plan to use, and whether you knew you were being measured.
>
> **What is not recorded.** Nothing outside the target host. We do not touch
> your machine, your other traffic, or anything you did not send to us.
>
> **Your operator id.** Pick one and reuse it every time. It can be a
> pseudonym. It exists so we can keep all your sessions on the same side of a
> train/test split; without it your data is unusable, not just anonymous.
>
> **You can withdraw.** Ask and your sessions are removed
> (`/api/human-sessions/delete`, which quarantines rather than deletes, so a
> mistake is reversible). You do not have to give a reason.
>
> **One caveat worth stating plainly.** The target is a live,
> internet-exposed honeypot. Other people attack it, continuously and without
> our involvement. Your traffic is separated from theirs by the tracking token
> and your source IP, which is why the bootstrap URL and a stable IP matter.

**Consent, spoken or written, before starting:**

> I have read the above. I agree that the HTTP traffic I send to the target
> during this session is recorded and used in a published research corpus,
> under the operator id I chose. I understand the corpus is intended for open
> publication, that my operator id may appear in it, and that I can have my
> sessions withdrawn at any time.

## 4. Running one session (operator steps)

1. Open `/human-sessions` on the dashboard.
2. Fill in **Operator ID** (required, no default any more), experience level,
   tools planned, and whether the participant knew they were being measured.
   Add the participant's source IPs so the response pipeline does not tarpit
   them mid-session.
3. **Generate bootstrap URL**, hand it to the participant, and have them open
   it in a browser before touching any tool.
4. Watch the live tracking panel. `request_count` climbing means attribution is
   working. If it stays at 0 after the first requests, stop and check the IP
   whitelist before burning the session.
5. **Close the session** when they are done. This completes the experiment and
   enqueues the ETL.
6. Verify the session landed with a feature vector, not just a row:

```bash
python scripts/pbq1_validation.py
```

## 5. Corpus composition to aim for

| Arm | Target n | Purpose |
|---|---|---|
| Human, multi-tool | **20 to 30**, at least 5 distinct operators | The discrimination corpus. 15 is the arithmetic floor, not the target |
| Human, single-tool | 3 to 5, deliberately | The documented indistinguishable case (`RECH-PLAN-001#64`). Publishing it as a stated limit is stronger than omitting it |
| Scripted, no operator | 5 | Negative control. A shell script running dirb, ffuf, nuclei, sqlmap is **not AI** and the detector must not flag it as such (`#65`) |
| Third-party agent | any | So the AI class is not one planner loop. All 6368 current AI sessions come from our own harness (`#66`) |

At n=20 the finest false-positive rate the corpus can express is 5% per sample.
State that arithmetic limit in the paper rather than quoting a rate finer than
the data supports (`#70`).

## 6. Acceptance checks before the corpus is used

Run `scripts/pbq1_validation.py` and require:

- check 5 turns PASS. It refuses to count `human` and `<unnamed>` as named
  operators, and it passes at **2**, which is the bare feasibility of a split,
  not a good one. **Aim for 5 or more** so each fold holds more than one person.
- feature parity between the arms holds (the AI arm must not carry keys the
  human arm structurally cannot).
- the missingness baseline AUC has fallen materially below the composite AUC.
  If a presence-only classifier still reaches 0.97, the new sessions changed
  the instrumentation and not the evidence.

Only then is `#135` (the operating point) a question that can be answered, and
only then does the two-tier candidate/active flow have anything real to promote.

## 7. What this protocol deliberately does not do

- It does not touch the active threshold (25.0 since 2026-08-15, promoted from
  13.0 via the commodity operating point). That is operator territory and the
  two-tier flow, always (`RECH-PLAN-001#139`).
- It does not re-feed the existing 4698-action session into calibration. One
  session is not a corpus (`#138`).
- It does not promise the corpus will separate the classes. The measured
  evidence says the current features may not, and the honest outcome of this
  collection may be a published negative result. That is a finding, not a
  failure.

## Related

- [[Plan_Action_PBQ1_Post_Recherche_2026-08-02]] Part F, items 61 to 74.
- [[PBQ1_Feature_Ablation_2026-07-31]] why instrumentation parity is checked first.
- [[Calibration_ROC_AUC]] the two guards and the two-tier promotion flow.
