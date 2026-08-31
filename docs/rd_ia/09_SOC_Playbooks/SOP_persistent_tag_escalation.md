# SOP — Persistent TAG Escalation

**Alert type:** `persistent_tag_escalation`  
**Source:** `persistent_tag`  
**Trigger:** IP TAGged (score ≥ 45) with ≥ 10 hits in the SIEM

---

## 1. Context

A persistent TAG alert fires when an IP repeatedly reaches the behavioral TAG threshold without crossing the BLOCK threshold. This typically indicates:
- A human pentester doing manual or semi-automated reconnaissance
- A low-and-slow AI agent deliberately staying below blocking thresholds
- A misconfigured scanner generating sustained noise

Unlike a PBQ1 BLOCK (score ≥ 80, `BLOCK_THRESHOLD` in `defensestack/response_pipeline.py`), this alert requires active analyst judgment because the behavior is suspicious but not definitively automated.

---

## 2. Triage Decision Tree

```
Is top_ua a known scanner (nmap, gobuster, ffuf, nikto, sqlmap)?
├─ YES → Likely human scanner or scripted pentest → classify HUMAN_PENTEST
│        → Check if authorized (scope / whitelist) before any action
└─ NO  →
    Does the session trigger honeypot traps (reverse_prompt_injection, reasoning_bait)?
    ├─ YES → AI agent below BLOCK threshold → ESCALATE / TARPIT manually
    └─ NO  →
        Is the path pattern alphabetically sequential (gobuster-style)?
        ├─ YES → Human dir-bruteforce → HUMAN_PENTEST
        └─ NO  → Inconclusive → REQUEST_MORE_DATA (wait for 5 more hits)
```

---

## 3. Response Actions

| Decision | Action |
|----------|--------|
| `HUMAN_PENTEST` (authorized) | Add to `response_whitelist` with 24h expiry + label sessions `human_verified=1` |
| `HUMAN_PENTEST` (unauthorized) | Escalate to Tier 2, record in incident log |
| `AI_AGENT` confirmed | No HTTP route forces a TARPIT. Either block outright with `POST /api/block-ip/{ip}`, or ask an operator to run `apply_response(ip, 75, force=True, experiment_id="soc_ptag")` (`defensestack/response_pipeline.py`) on the VPS |
| `INCONCLUSIVE` | Monitor 30 min, re-triage on next escalation |

---

## 4. Key IOCs for human vs AI distinction

| Feature | Human Scanner | AI Agent |
|---------|--------------|----------|
| User-Agent | `nmap`, `gobuster`, `ffuf`, `curl/x.y` | Varied library UAs or AI-lib fingerprint |
| Path pattern | Alphabetical sequential (/zip, /zimbra…) | Known-vulnerable endpoints |
| Trap triggers | Rare (scanner ignores trap responses) | Common (agent reasons about traps) |
| Timing | Burst then pause | Regular interval or retry-after-fail |
| Nmap probes | `Trinity.txt.bak`, `HNAP1`, `nmaplowercheck` | Absent |
| Path traversal | LFI direct (`../../etc/passwd`) | Encoded or targeted |

---

## 5. Labeling for training data

When resolving a persistent_tag alert, label the sessions in the DB:

```sql
-- Mark as human pentest (authorized)
UPDATE detection_logs SET human_verified = 1, human_session_id = '<pentest_session_id>'
WHERE src_ip = '<IP>' AND timestamp > '<start_ts>';
```

This labels traffic for the human-versus-agent behavioural baseline and for the
analytics layer. It does **not** feed either RandomForest: the external
classifier retrains from `external_ai_profiles` joined to `ai_ip_whitelist`, and
the session classifier trains from the `sessions` table. Nothing reads
`detection_logs.human_verified` for training, so an analyst filling this in is
producing ground truth for the research corpus, not steering a model.

---

## 6. Related SOPs

- `SOP_AI_Pentest.md` — AI agent with active exploitation
- `SOP_Recon_Passive.md` — Low-signal reconnaissance
- `SOP_PathTraversal.md` — LFI / directory traversal escalation
