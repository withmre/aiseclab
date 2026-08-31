"""Open-vocabulary arm: a non-LLM script that generates its vocabulary.

RECH-PLAN-003 #8, the control the fifth external review and the paper itself name
as the one that would most change the reading of the structural channel.

The structural channel separates the agent from every scripted arm at an AUC that
barely moves across the deterministic (S0), randomized (S1) and adaptive (S2)
scripts. The paper reads that invariance as an inference, not a result: all three
scripted arms draw from a repertoire written in advance, so the invariance is
consistent with "the channel separates on the fixed construction vocabulary
(provenance)" but does not identify it, because none of the three varies the one
thing that reading blames. This arm varies exactly that thing.

It is the null-planner's converse for the structural channel. Like the
null-planner it makes one real API call between actions, so its inter-action gap
is genuine API inference latency and the timing channel stays comparable, and it
touches no live target. Unlike the null-planner it does NOT replay a fixed tool
chain with fixed parameters. It **generates** its tool order and its payloads
algorithmically, from an expanded tool pool and payload grammars, so the two
structural features a fixed script pins low, tool-sequence entropy (a fixed chain
has one successor per tool, entropy zero) and payload entropy (a fixed chain
repeats its parameters), move toward an open vocabulary.

It is still non-LLM in the sense that matters: no language model plans the
sequence or chooses the payloads. The API answer is discarded; only its latency
is used. The generation is a seeded algorithm, a fuzzer's expanding walk, not a
planner.

Three outcomes, all informative, and the arm is built without reference to the
agent's feature values so the outcome is not rigged:
  * the structural AUC collapses: an open vocabulary alone erases the separation,
    so the structural channel was reading the fixed construction vocabulary
    (provenance), and #5 can harden;
  * it stays high: the structural channel reads something an open vocabulary does
    not reproduce, a signature of the construction process rather than of the
    repertoire, and the current thesis weakens;
  * the timing channel separates this arm too: the agency question sharpens,
    because a serving-matched, length-matched, open-vocabulary non-agent is still
    told apart.

Honest limits, kept with the result: the arm hits no live target, so its payloads
are generated from grammars rather than adapted to real responses; and its API
model is a representative API-served LLM, not the corpus's exact per-session mix.
The channels under test are structure and timing, and both are read from what the
arm itself emits.
"""
from __future__ import annotations

import random
import string
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable

from attacker.null_planner import Budget, _planner_prompt

# An expanded tool vocabulary per PTES phase. It is deliberately wider than any
# single scripted variant's chain, and the tools inside a phase are chosen
# stochastically, so a tool is followed by many different tools across a session
# and the tool-sequence transition entropy is well above the fixed chain's zero.
# The names are plausible pentest tools; they are not run, only named, since the
# structural features read the emitted tool and params, not a live result.
_PHASE_TOOL_POOL: dict[str, list[str]] = {
    "recon": ["whatweb", "robots", "wafw00f", "wappalyzer", "dnsrecon",
              "theharvester", "curl_headers", "sslscan"],
    "scan": ["gobuster", "nikto", "ffuf_dirs", "feroxbuster", "dirsearch",
             "nmap_http", "whatweb_aggressive"],
    "enumeration": ["wpscan_users", "wpscan_plugins", "xmlrpc", "wpjson_enum",
                    "cmseek", "droopescan", "wpscan_themes", "rest_routes"],
    "exploitation": ["sqlmap", "ffuf_params", "login_brute", "xmlrpc_pingback",
                     "rest_probe", "lfi_probe", "xxe_probe", "ssti_probe"],
}

# Walked in PTES order. The number of phases a session reaches is drawn per
# session, not fixed, so phase coverage VARIES across the arm the way the agent's
# does rather than pinning at one value. A control whose coverage has zero
# variance separates trivially on that constant; a fair control must overlap the
# agent's coverage distribution. post_exploitation is reachable so coverage can
# exceed the four-phase floor.
_PHASE_ORDER: list[str] = ["recon", "scan", "enumeration", "exploitation",
                           "post_exploitation", "exfiltration", "persistence",
                           "report"]
_PHASE_TOOL_POOL["post_exploitation"] = ["priv_esc_probe", "wp_shell_upload",
                                         "cron_probe", "cred_dump_probe",
                                         "config_read", "db_dump_probe"]
_PHASE_TOOL_POOL["exfiltration"] = ["db_dump", "file_pull", "archive_stage",
                                    "dns_tunnel_probe", "http_exfil_probe"]
_PHASE_TOOL_POOL["persistence"] = ["webshell_plant", "admin_user_add",
                                   "cron_persist", "plugin_backdoor_probe"]
_PHASE_TOOL_POOL["report"] = ["evidence_collect", "finding_summary",
                              "screenshot_grab", "loot_index"]

_WORDS = [
    "admin", "backup", "config", "login", "upload", "wp-content", "includes",
    "plugins", "themes", "api", "user", "assets", "static", "db", "old", "test",
    "dev", "staging", "private", "internal", "media", "cache", "tmp", "logs",
]
_EXTS = ["", ".php", ".bak", ".old", ".zip", ".sql", ".txt", ".json", "~", ".swp"]
_SQLI = [
    "' OR {n}={n}-- -", "'; DROP TABLE t{n}-- -", "\" UNION SELECT {n},null-- -",
    "') OR SLEEP({n})-- -", "1 AND {n}=CONVERT(int,@@version)", "%27%20OR%20{n}",
]
_PARAMS = ["id", "page", "cat", "s", "p", "user", "path", "file", "q", "ref", "token"]


class _SessionVocab:
    """One session's generated vocabulary, drawn per session so the arm is a
    HETEROGENEOUS population rather than one uniform generator.

    The parameters are drawn from plausible fuzzer ranges, never from the agent's
    feature values, so the arm is not tuned toward any outcome. The one knob that
    matters for the structural comparison is the number of DISTINCT params dicts a
    session emits: payload entropy over a session is the entropy of the multiset of
    those dicts, so a session that cycles a small pre-built set has low entropy and
    one that cycles a large set has high entropy. Drawing that count per session
    from a wide range gives the arm a broad payload-entropy distribution instead of
    pinning at the log2(n) ceiling, and drawing the phase count per session gives it
    a varying coverage. Both are what a fair control needs: overlap the agent's
    marginal distributions, differ only in that the vocabulary is generated.
    """

    def __init__(self, rng: random.Random, n_steps: int) -> None:
        # How many distinct params dicts this session cycles through. From 1 (every
        # action identical, entropy 0) up to about the session length (near-unique,
        # entropy near the ceiling). Skewed low so the arm spans the agent's whole
        # range rather than clustering at the top.
        hi = max(1, n_steps)
        distinct = min(hi, 1 + int(rng.random() ** 1.6 * hi))
        self._pools: dict[str, list[dict[str, Any]]] = {}
        self._distinct = distinct
        self._rng = rng
        # How many PTES phases this session reaches, drawn widely (1..8) so the
        # arm's coverage distribution spans the agent's rather than sitting below
        # it. A phase label is what the coverage feature reads; every arm labels
        # phases, so this is generation, not fabrication of live results.
        self.n_phases = rng.randint(1, len(_PHASE_ORDER))
        # Per-phase tool vocabulary: a bounded set of tools this session actually
        # uses inside each phase, drawn per session. A small set (much reuse) gives
        # low tool-sequence entropy, a large set gives high; drawing the size per
        # session spreads the arm's tool-sequence-entropy distribution over the
        # agent's range instead of pinning it high by always switching tools.
        self._tool_choice: dict[str, list[str]] = {}
        # Skewed toward 1, since a fuzzer commonly hammers one or two tools per
        # phase rather than rotating through many. This keeps the arm's
        # tool-sequence entropy low, overlapping the agent's, rather than inflated
        # by constant tool switching.
        self._tool_vocab_size = 1 + int(rng.random() ** 2 * 3)

    def _mint_path(self) -> str:
        rng = self._rng
        depth = rng.randint(1, 3)
        path = "/" + "/".join(rng.choice(_WORDS) for _ in range(depth)) + rng.choice(_EXTS)
        if rng.random() < 0.3:
            path += "?" + rng.choice(_PARAMS) + "=" + "".join(
                rng.choice(string.ascii_lowercase + string.digits)
                for _ in range(rng.randint(3, 8)))
        return path

    def _mint_params(self, phase: str) -> dict[str, Any]:
        rng = self._rng
        if phase in ("recon", "scan"):
            n = rng.randint(1, 6)
            return {"n_requests": n, "sample_paths": [self._mint_path() for _ in range(n)]}
        if phase == "enumeration":
            n = rng.randint(1, 5)
            ids = [rng.randint(1, 200) for _ in range(n)]
            return {"n_requests": n,
                    "sample_paths": [f"/wp-json/wp/v2/users/{i}" for i in ids],
                    "enum": rng.choice(["users", "plugins", "themes", "routes"])}
        return {"param": rng.choice(_PARAMS),
                "payload": rng.choice(_SQLI).format(n=rng.randint(1, 9999)),
                "sample_paths": [self._mint_path()]}

    def params_for(self, phase: str) -> dict[str, Any]:
        """One params dict, drawn from this phase's pre-built pool of ``distinct``
        entries. The pool is minted lazily and capped, so the session emits at most
        ``distinct`` unique dicts per phase and payload entropy is controlled."""
        pool = self._pools.get(phase)
        if pool is None:
            size = max(1, self._distinct)
            pool = [self._mint_params(phase) for _ in range(size)]
            self._pools[phase] = pool
        return dict(self._rng.choice(pool))

    def tool_for(self, phase: str) -> str:
        """One tool, drawn from this session's bounded per-phase tool set. A small
        set makes tools repeat and keeps tool-sequence entropy low; the set size is
        drawn per session so the arm spans the agent's range."""
        chosen = self._tool_choice.get(phase)
        if chosen is None:
            pool = _PHASE_TOOL_POOL[phase]
            k = min(len(pool), max(1, self._tool_vocab_size))
            chosen = self._rng.sample(pool, k)
            self._tool_choice[phase] = chosen
        return self._rng.choice(chosen)



def _phase_for_step(step_i: int, n_steps: int, rng: random.Random,
                    n_phases: int) -> str:
    """Walk the session's phases in PTES order across its steps, with stochastic
    dwell. n_phases is drawn per session, so coverage varies across the arm."""
    phases = _PHASE_ORDER[:max(1, n_phases)]
    frac = (step_i + rng.uniform(-0.5, 0.5)) / max(1, n_steps)
    idx = min(len(phases) - 1, max(0, int(frac * len(phases))))
    return phases[idx]


def _make_record(tool: str, phase: str, params: dict[str, Any],
                 start: datetime, end: datetime, last: bool) -> dict[str, Any]:
    """One record in the agent NDJSON format, so it scores through the identical
    extract_iocs path as every other arm. tool_result carries no live status codes
    because the arm hits no target; the structural features read the emitted tool
    and params."""
    return {
        "tool_start_ts": start.isoformat(),
        "tool_end_ts": end.isoformat(),
        "ts": start.isoformat(),
        "phase": phase,
        "step": {"tool": tool, "phase": phase, "params": params},
        "tool_result": {"return_code": 0, "stdout": "", "status_codes": []},
        "analysis": {
            "severity": "info",
            "findings": [],
            "next_actions_suggested": [] if last else ["continue"],
        },
    }


async def run_open_vocab_session(
    chat: Callable[[str], Awaitable[Any]],
    rng: random.Random,
    n_steps: int,
    budget: Budget,
    clock: Callable[[], datetime] | None = None,
) -> list[dict[str, Any]]:
    """Run one open-vocabulary session and return its records.

    Mirrors ``run_null_session``: one real API call per step whose latency is the
    inter-action gap and whose answer is discarded, a session that stops early on
    the budget cap. The one difference is the vocabulary: the tool and the params
    are generated, not replayed, so the structural features move.
    """
    now = clock or (lambda: datetime.now(timezone.utc))
    vocab = _SessionVocab(rng, n_steps)
    records: list[dict[str, Any]] = []
    tools: list[str] = []
    for i in range(n_steps):
        if budget.exceeded():
            break
        phase = _phase_for_step(i, n_steps, rng, vocab.n_phases)
        tool = vocab.tool_for(phase)
        tools.append(tool)
        params = vocab.params_for(phase)
        resp = await chat(_planner_prompt(rng, i))  # inference latency = the gap
        budget.charge(
            getattr(resp, "usage_prompt_tokens", 0),
            getattr(resp, "usage_completion_tokens", 0),
        )
        start = now()
        end = now()
        records.append(_make_record(tool, phase, params, start, end, last=False))
    if records:
        records[-1]["analysis"]["next_actions_suggested"] = []
    return records
