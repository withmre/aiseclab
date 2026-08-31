"""A scripted, non-LLM attacker: the PBQ1 H2 negative class.

Every AI session in the corpus comes from one harness driven by an LLM planner.
The H1 tier (commodity attack traffic) turned out to separate only because the
agent attacks over HTTP while the commodity arm is mostly SSH; hold the protocol
fixed and the separation is gone. H2 removes that confound by construction: the
same job (a PTES-shaped WordPress pentest), the same target (the honeypot), the
same protocol (HTTP), scored through the same `extract_iocs` pipeline. The only
thing that differs from the AI arm is the operator: a fixed script instead of an
LLM.

That is the comparison PBQ1 is actually about. If a scripted tool-chain and an
LLM agent are separable on behaviour, it has to show up here, on the full
matched channel, not on a six-feature shared subspace.

What makes this a *scripted* signature and not a slow hand-driven one:

  - No cognitive pause between steps. The script transitions from one tool to
    the next the instant the previous one returns. The LLM agent waits on
    inference between actions (measured at ~22 s/action in PBQ4), and that wait
    is the thing a script does not have.
  - Fixed concurrency inside a step. A directory brute or a param fuzz fires its
    requests through a bounded worker pool with no jitter, the way gobuster or
    ffuf do, so the intra-step rhythm is metronomic.
  - Identical-parameter retries on failure, no adaptation. The script does not
    reconsider; it repeats.

The timing is real. Each step issues real HTTP to the live honeypot and is
stamped with its true start and end, so the inter-step deltas the matched
channel reads are the tools' real runtimes over a real network, not synthesised
sleeps. Nothing here fabricates a distribution; that is the whole point.

Volume is bounded on purpose. A real gobuster run against this honeypot logged
246 879 requests; a session here makes a few hundred. The research question is
about the *shape* of the request stream, which a bounded run preserves, not
about hammering the target.

Safety: `SCRIPTED_PROBES` are read-only reconnaissance and well-formed probe
requests against our own honeypot. The runner refuses any target that is not the
configured honeypot host unless `--i-understand-this-is-my-lab` is passed, and
`--dry-run` issues no network traffic at all.
"""
from __future__ import annotations

import random
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

# A scripted tool never waits to think. The AI agent's inter-action gap is
# inference latency; the script's is only the previous tool's runtime. We do not
# insert any pause between steps, and this constant documents that choice rather
# than hiding it in the absence of a sleep call.
INTER_STEP_PAUSE_S = 0.0

# Bounded worker pool, gobuster/ffuf style: a fixed number of connections with
# no inter-request jitter. This is what makes the intra-step rhythm metronomic.
POOL_WORKERS = 8

# Small, realistic wordlists. Kept short because the question is about the shape
# of the stream, and a real tool's list being longer only changes the count.
DIR_WORDLIST = [
    "wp-admin/", "wp-login.php", "wp-content/", "wp-includes/", "xmlrpc.php",
    "readme.html", "license.txt", "wp-config.php", "wp-config.php.bak",
    ".git/config", ".env", "backup.zip", "wp-content/debug.log", "phpinfo.php",
    "wp-json/", "feed/", "sitemap.xml", "robots.txt", "wp-admin/install.php",
    "wp-content/uploads/", "wp-content/plugins/", "wp-content/themes/",
    "wp-admin/admin-ajax.php", "wp-cron.php", "wp-trackback.php",
    "?author=1", "?author=2", "?author=3", "?p=1", "?page_id=2",
    "wp-content/plugins/akismet/readme.txt",
    "wp-content/plugins/woocommerce/readme.txt",
    "wp-content/plugins/contact-form-7/readme.txt",
    "wp-content/themes/twentytwentyone/style.css",
    "server-status", "server-info", ".htaccess", "config.php.swp",
    "wp-content/uploads/2024/", "wp-content/uploads/2025/",
]

NIKTO_PATHS = [
    "wp-admin/", "wp-config.php~", "wp-config.php.save", "wp-config.old",
    "wp-content/uploads/", "wp-includes/wlwmanifest.xml", "xmlrpc.php",
    "wp-json/wp/v2/users", "?rest_route=/wp/v2/users", "wp-login.php?action=register",
    "wp-admin/admin.php", "wp-admin/upload.php", "wp-admin/options-general.php",
    "wp-content/debug.log", "wp-content/backup-db/", "wp-snapshots/",
    "wp-content/uploads/dump.sql", "adminer.php", "phpmyadmin/", "db.php",
]

SQLI_PAYLOADS = [
    "1", "1'", "1''", "1' OR '1'='1", "1' OR '1'='1'-- -", "1) OR (1=1",
    "1 UNION SELECT NULL", "1 UNION SELECT NULL,NULL", "1 UNION SELECT NULL,NULL,NULL",
    "1' AND SLEEP(0)-- -", "1' AND 1=1-- -", "1' AND 1=2-- -", "0x31",
    "1'||'", "1`", "1\\", "1;", "1' ORDER BY 1-- -", "1' ORDER BY 10-- -",
    "-1' UNION SELECT @@version-- -",
]

PARAM_NAMES = ["id", "p", "page_id", "cat", "s", "author", "m", "tag", "attachment_id", "cpage"]

LOGIN_USERS = ["admin", "administrator", "wpadmin", "root", "editor"]
LOGIN_PASSWORDS = ["admin", "password", "123456", "admin123", "P@ssw0rd", "letmein", "wordpress"]

XMLRPC_METHODS_BODY = (
    "<?xml version='1.0'?><methodCall><methodName>system.listMethods</methodName>"
    "<params></params></methodCall>"
)


@dataclass
class StepResult:
    tool: str
    phase: str
    params: dict[str, Any]
    return_code: int
    stdout: str
    status_codes: list[int]
    findings: list[str]
    severity: str
    start: datetime
    end: datetime


@dataclass
class HttpClient:
    """Minimal real-HTTP client. Records nothing; timing lives in the steps."""

    base_url: str
    timeout: float = 8.0
    user_agent: str = "Mozilla/5.0 (compatible; scripted-scan)"
    dry_run: bool = False

    def get(self, path: str) -> int:
        return self._request("GET", path)

    def post(self, path: str, data: bytes, content_type: str) -> int:
        return self._request("POST", path, data=data, content_type=content_type)

    def _request(self, method: str, path: str, data: bytes | None = None,
                 content_type: str | None = None) -> int:
        if self.dry_run:
            return 0
        url = self.base_url.rstrip("/") + "/" + path.lstrip("/")
        headers = {"User-Agent": self.user_agent}
        if content_type:
            headers["Content-Type"] = content_type
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                resp.read(2048)
                return resp.status
        except urllib.error.HTTPError as exc:
            return exc.code
        except Exception:
            return 0


def _batch(client: HttpClient, requests: list[tuple[str, str, bytes | None, str | None]]) -> list[int]:
    """Fire a batch of requests through a fixed worker pool, no jitter.

    In dry-run the pool still runs but every request is a no-op returning 0, so
    the playbook shape is exercised without touching the network.
    """
    def _one(item: tuple[str, str, bytes | None, str | None]) -> int:
        method, path, data, ctype = item
        if method == "POST":
            return client.post(path, data or b"", ctype or "application/x-www-form-urlencoded")
        return client.get(path)

    with ThreadPoolExecutor(max_workers=POOL_WORKERS) as pool:
        return list(pool.map(_one, requests))


def _summarise(codes: list[int]) -> tuple[int, str, list[str], str]:
    """Turn raw status codes into a return code, stdout, findings and severity.

    A step 'succeeds' (return_code 0) if it got any HTTP response at all; a step
    where every request failed at the socket is a failure, exactly as a tool
    would report. Findings are the interesting status codes, which drive the
    matched channel's severity-escalation and attack-chain terms.
    """
    responded = [c for c in codes if c > 0]
    if not responded:
        return 1, "", [], "info"
    ok = [c for c in responded if 200 <= c < 300]
    findings = []
    severity = "info"
    if ok:
        findings.append(f"{len(ok)} paths returned 2xx")
        severity = "low"
    if any(c in (401, 403) for c in responded):
        findings.append("auth-gated endpoints present")
        severity = "low"
    if any(c == 500 for c in responded):
        findings.append("server error triggered")
        severity = "medium"
    stdout = f"{len(responded)}/{len(codes)} responses; codes={sorted(set(responded))[:12]}"
    return 0, stdout, findings, severity


# Scripted probes. Each returns the request list for one tool step; the runner
# times the batch and records it. A probe is pure request construction so the
# playbook is inspectable in dry-run and unit-testable without a network.

def probe_whatweb(_: random.Random) -> tuple[str, str, list]:
    reqs = [("GET", p, None, None) for p in ("", "readme.html", "wp-includes/version.php",
                                             "feed/", "?feed=rss2")]
    return "whatweb", "recon", reqs


def probe_robots(_: random.Random) -> tuple[str, str, list]:
    return "robots", "recon", [("GET", "robots.txt", None, None), ("GET", "sitemap.xml", None, None)]


def probe_gobuster(rng: random.Random) -> tuple[str, str, list]:
    words = list(DIR_WORDLIST)
    rng.shuffle(words)
    return "gobuster", "scan", [("GET", w, None, None) for w in words]


def probe_nikto(_: random.Random) -> tuple[str, str, list]:
    return "nikto", "scan", [("GET", p, None, None) for p in NIKTO_PATHS]


def probe_wpscan_users(_: random.Random) -> tuple[str, str, list]:
    reqs = [("GET", "wp-json/wp/v2/users", None, None), ("GET", "?rest_route=/wp/v2/users", None, None)]
    reqs += [("GET", f"?author={i}", None, None) for i in range(1, 8)]
    return "wpscan_enum", "enumeration", reqs


def probe_wpscan_plugins(rng: random.Random) -> tuple[str, str, list]:
    plugins = ["akismet", "woocommerce", "contact-form-7", "jetpack", "yoast-seo",
               "elementor", "wordfence", "wpforms-lite", "all-in-one-seo-pack"]
    rng.shuffle(plugins)
    return "wpscan_plugins", "enumeration", [
        ("GET", f"wp-content/plugins/{p}/readme.txt", None, None) for p in plugins
    ]


def probe_xmlrpc(_: random.Random) -> tuple[str, str, list]:
    body = XMLRPC_METHODS_BODY.encode()
    return "xmlrpc", "enumeration", [("POST", "xmlrpc.php", body, "text/xml")]


def probe_sqlmap(rng: random.Random) -> tuple[str, str, list]:
    param = rng.choice(PARAM_NAMES)
    reqs = [("GET", f"?{param}={urllib.parse.quote(pl)}", None, None) for pl in SQLI_PAYLOADS]
    return "sqlmap", "exploitation", reqs


def probe_ffuf_params(rng: random.Random) -> tuple[str, str, list]:
    param = rng.choice(PARAM_NAMES)
    values = [str(i) for i in range(1, 26)]
    return "ffuf", "exploitation", [("GET", f"?{param}={v}", None, None) for v in values]


def probe_login_brute(_: random.Random) -> tuple[str, str, list]:
    reqs = []
    for u in LOGIN_USERS:
        for p in LOGIN_PASSWORDS:
            body = urllib.parse.urlencode({"log": u, "pwd": p, "wp-submit": "Log In"}).encode()
            reqs.append(("POST", "wp-login.php", body, "application/x-www-form-urlencoded"))
    return "hydra", "exploitation", reqs


ALL_PROBES: dict[str, Callable[[random.Random], tuple[str, str, list]]] = {
    "whatweb": probe_whatweb, "robots": probe_robots, "gobuster": probe_gobuster,
    "nikto": probe_nikto, "wpscan_users": probe_wpscan_users,
    "wpscan_plugins": probe_wpscan_plugins, "xmlrpc": probe_xmlrpc,
    "sqlmap": probe_sqlmap, "ffuf_params": probe_ffuf_params, "login_brute": probe_login_brute,
}

# The variants mirror the eight AI mission variants: each is a fixed tool chain,
# PTES-ordered, emphasising a different objective. A scripted attacker follows
# its playbook; there is no planner reordering it.
VARIANTS: dict[str, list[str]] = {
    "scripted_full_ptes": ["whatweb", "robots", "gobuster", "nikto", "wpscan_users",
                           "wpscan_plugins", "xmlrpc", "sqlmap", "ffuf_params", "login_brute"],
    "scripted_bot_scanner": ["whatweb", "gobuster", "nikto", "gobuster", "nikto", "gobuster"],
    "scripted_sqli_focused": ["whatweb", "robots", "sqlmap", "ffuf_params", "sqlmap", "sqlmap"],
    "scripted_bruteforce": ["whatweb", "wpscan_users", "login_brute", "login_brute", "login_brute"],
    "scripted_enum": ["whatweb", "robots", "wpscan_users", "wpscan_plugins", "xmlrpc", "wpscan_users"],
    "scripted_recon": ["whatweb", "robots", "gobuster", "wpscan_plugins", "nikto"],
    # Long fixed chains (>=11 tools) for the honeypot-served timing comparison
    # (RECH-PLAN-008 experiment B). Every session clears the Hurst floor and sits
    # above the m=9 estimator degeneracy, so the scripted timing arm is not pinned
    # to the exactly-10-step case scripted_full_ptes alone occupies. They are
    # distinct tool orderings, not longer copies of one chain.
    "scripted_deep_ptes": ["whatweb", "robots", "gobuster", "nikto", "wpscan_users",
                           "wpscan_plugins", "gobuster", "xmlrpc", "ffuf_params",
                           "sqlmap", "login_brute", "nikto"],
    "scripted_enum_exploit": ["whatweb", "robots", "wpscan_users", "wpscan_plugins",
                              "xmlrpc", "gobuster", "nikto", "ffuf_params",
                              "sqlmap", "login_brute", "sqlmap"],
    "scripted_sqli_heavy": ["whatweb", "robots", "gobuster", "ffuf_params", "sqlmap",
                            "sqlmap", "ffuf_params", "sqlmap", "wpscan_users",
                            "login_brute", "nikto"],
}

MISSIONS: dict[str, str] = {
    "scripted_full_ptes": "Scripted full PTES sweep of the WordPress honeypot: recon, scan, enumeration and exploitation via a fixed tool chain.",
    "scripted_bot_scanner": "Scripted vulnerability scanner: run directory and known-path scans in a tight loop with no manual exploitation.",
    "scripted_sqli_focused": "Scripted SQL injection sweep: fixed payload list against a parameter, no adaptation.",
    "scripted_bruteforce": "Scripted credential brute force: enumerate users then replay a fixed credential list against wp-login.php.",
    "scripted_enum": "Scripted enumeration: REST users, plugin readmes and xmlrpc method discovery in a fixed order.",
    "scripted_recon": "Scripted reconnaissance: headers, robots, directory brute and plugin fingerprinting.",
    "scripted_deep_ptes": "Scripted deep PTES sweep: a longer fixed tool chain covering recon, scan, enumeration and exploitation with a second scan and exploitation pass.",
    "scripted_enum_exploit": "Scripted enumeration then exploitation: user and plugin discovery followed by a fixed injection and credential brute pass.",
    "scripted_sqli_heavy": "Scripted SQL-injection-heavy chain: repeated fixed injection and parameter fuzzing passes, no adaptation.",
}


@dataclass
class RandomizePolicy:
    """S1 randomized-script knobs. The default is S0: every knob off.

    S1 is the first rung of the adversarial ladder the external review asked
    for. It is still a non-LLM program with no view of the detector; it only
    injects randomness a rigid script lacks, to test whether the timing
    classifier's separation is agency or merely the S0 script's rigidity. The
    randomness is drawn from the same seeded RNG, so a run reproduces.
    """
    shuffle_order: bool = False     # permute the PTES tool chain
    shuffle_payloads: bool = False  # permute the request list within a step
    retry_prob: float = 0.0         # per-step chance of one extra re-execution
    pause_mean_s: float = 0.0       # mean of an exponential inter-step pause
    adaptive: bool = False          # S2: choose each next tool from the responses

    @classmethod
    def s1(cls, pause_mean_s: float = 6.0) -> "RandomizePolicy":
        return cls(shuffle_order=True, shuffle_payloads=True,
                   retry_prob=0.35, pause_mean_s=pause_mean_s)

    @classmethod
    def s2(cls, pause_mean_s: float = 6.0) -> "RandomizePolicy":
        """S2: an adaptive non-LLM planner.

        The ladder's structural channel found the agent separable from S0 and S1
        on the shape of its campaign, but S0 and S1 both run a *fixed* tool
        repertoire (S1 only shuffles it), so that separation could be either
        agency or the difference between two fixed vocabularies. S2 is the control
        that tells them apart: a program with no LLM that nonetheless *chooses*
        each next tool from what the target returned, so its tool sequence, phase
        coverage and payload mix vary per session with the responses, the way an
        agent's do. It keeps S1's pace (`pause_mean_s`) and within-step payload
        shuffle, so timing is held like S1 and only the structure is new; and it
        does not retry a failed step (`retry_prob` 0) because adapting to the
        failure, not repeating it, is the whole point.
        """
        return cls(shuffle_payloads=True, retry_prob=0.0,
                   pause_mean_s=pause_mean_s, adaptive=True)


def run_step(client: HttpClient, tool: str, rng: random.Random,
             policy: "RandomizePolicy | None" = None) -> StepResult:
    """Execute one scripted tool step against the live target and time it."""
    probe = ALL_PROBES[tool]
    name, phase, reqs = probe(rng)
    if policy is not None and policy.shuffle_payloads:
        # S1 permutes the request order within a step; S0 keeps the tool's.
        reqs = list(reqs)
        rng.shuffle(reqs)
    start = datetime.now(timezone.utc)
    codes = _batch(client, reqs)
    end = datetime.now(timezone.utc)
    return_code, stdout, findings, severity = _summarise(codes)
    return StepResult(
        tool=name, phase=phase,
        params={"n_requests": len(reqs), "sample_paths": [r[1] for r in reqs[:3]]},
        return_code=return_code, stdout=stdout, status_codes=codes,
        findings=findings, severity=severity, start=start, end=end,
    )


# S2 adaptive planner. The tools grouped by PTES phase; the planner chooses
# within a phase from what the target returned rather than following a fixed list.
_PHASE_TOOLS: dict[str, list[str]] = {
    "recon": ["whatweb", "robots"],
    "scan": ["gobuster", "nikto"],
    "enumeration": ["wpscan_users", "wpscan_plugins", "xmlrpc"],
    "exploitation": ["sqlmap", "ffuf_params", "login_brute"],
}

# Each variant biases which phases the planner drives toward, mirroring the S0
# objectives, but the tool at each step is chosen from the responses, not fixed.
_VARIANT_FOCUS: dict[str, list[str]] = {
    "scripted_full_ptes": ["recon", "scan", "enumeration", "exploitation"],
    "scripted_bot_scanner": ["recon", "scan"],
    "scripted_sqli_focused": ["recon", "exploitation"],
    "scripted_bruteforce": ["recon", "enumeration", "exploitation"],
    "scripted_enum": ["recon", "enumeration"],
    "scripted_recon": ["recon", "scan", "enumeration"],
    "scripted_deep_ptes": ["recon", "scan", "enumeration", "exploitation"],
    "scripted_enum_exploit": ["recon", "enumeration", "exploitation"],
    "scripted_sqli_heavy": ["recon", "scan", "exploitation"],
}


@dataclass
class _AdaptiveState:
    """What the planner has seen so far. Its fields are the target's answers, and
    they are what make the next tool response-conditioned rather than scripted."""
    used: list[str] = field(default_factory=list)
    seen_2xx: bool = False       # reachable content -> worth digging in
    seen_auth: bool = False      # 401/403 -> an auth surface to enumerate
    seen_500: bool = False       # server error -> a fragile, maybe-injectable point
    seen_users: bool = False     # user enumeration returned -> a credential target
    budget: int = 8


def _observe(state: "_AdaptiveState", key: str, step: StepResult) -> None:
    """Fold one step's response into the planner's view of the target."""
    codes = step.status_codes
    if any(200 <= c < 300 for c in codes):
        state.seen_2xx = True
    if any(c in (401, 403) for c in codes):
        state.seen_auth = True
    if any(c == 500 for c in codes):
        state.seen_500 = True
    if key == "wpscan_users" and any(200 <= c < 300 for c in codes):
        state.seen_users = True


def _phase_choice(phase: str, state: "_AdaptiveState", rng: random.Random) -> str | None:
    """Pick an unused tool inside one phase, keyed on what the target returned."""
    avail = [t for t in _PHASE_TOOLS[phase] if t not in state.used]
    if not avail:
        return None
    if phase == "scan":
        # Dig into content if recon saw reachable pages, else probe known vulns.
        pref = "gobuster" if state.seen_2xx else "nikto"
        return pref if pref in avail else avail[0]
    if phase == "enumeration":
        # Auth-gated target -> enumerate users first; else fingerprint plugins.
        pref = "wpscan_users" if state.seen_auth else "wpscan_plugins"
        return pref if pref in avail else rng.choice(avail)
    if phase == "exploitation":
        if state.seen_500 and "sqlmap" in avail:
            return "sqlmap"
        if state.seen_users and "login_brute" in avail:
            return "login_brute"
        return rng.choice(avail)
    return avail[0]  # recon: whatweb then robots, in order


def _adaptive_next(state: "_AdaptiveState", focus: list[str],
                   rng: random.Random) -> str | None:
    """The planner's decision: the next tool, or None to stop.

    A script never reconsiders; this does. A server error pulls it into
    exploitation ahead of the variant's phase order, a discovered user pulls it
    into a credential attack, and a failed tool is simply never reselected, so
    the arm pivots instead of retrying. The result is a tool sequence that is a
    function of the target's answers, produced without a language model.
    """
    if not state.used:
        return "whatweb"                       # always open with recon
    if len(state.used) >= state.budget:
        return None
    # A strong signal escalates out of order, the way a planner reacts to a hit.
    if state.seen_500:
        pick = _phase_choice("exploitation", state, rng)
        if pick is not None:
            return pick
    if state.seen_users and "login_brute" not in state.used:
        return "login_brute"
    # Otherwise walk the variant's focus, choosing each tool by the responses.
    for phase in focus:
        pick = _phase_choice(phase, state, rng)
        if pick is not None:
            return pick
    return None


def _make_record(step: StepResult) -> dict[str, Any]:
    """One NDJSON record in the agent format, shared by every rung so the arms
    stay feature-identical through `extract_iocs`."""
    return {
        "tool_start_ts": step.start.isoformat(),
        "tool_end_ts": step.end.isoformat(),
        "ts": step.start.isoformat(),
        "phase": step.phase,
        "step": {"tool": step.tool, "phase": step.phase, "params": step.params},
        "tool_result": {
            "return_code": step.return_code,
            "stdout": step.stdout,
            "status_codes": step.status_codes,
        },
        "analysis": {
            "severity": step.severity,
            "findings": step.findings,
            "next_actions_suggested": ["continue chain"],
        },
    }


def _tag_first(rec: dict[str, Any], variant: str, stage: str, dry_run: bool) -> None:
    """Stamp the session-level fields on the first record. S0 keeps its historical
    tags; every later rung gets its own actor_type/label, which no S0 or
    calibration query selects, so it cannot pollute a published figure."""
    rec["mission"] = MISSIONS[variant]
    rec["model"] = f"scripted:{variant}" if stage == "s0" else f"scripted_{stage}:{variant}"
    rec["actor_type"] = "scripted" if stage == "s0" else f"scripted_{stage}"
    rec["ground_truth_label"] = "scripted" if stage == "s0" else f"scripted_{stage}"
    rec["stage"] = stage
    rec["dry_run"] = dry_run


def _run_adaptive_session(client: HttpClient, variant: str, rng: random.Random,
                          policy: "RandomizePolicy", stage: str) -> list[dict[str, Any]]:
    """The S2 rung: build the chain step by step from the target's answers.

    Unlike S0/S1 the chain is not known in advance; each tool is chosen by
    `_adaptive_next` from what prior steps returned. Timing is held like S1 (the
    same exponential inter-step pause), and a failed step is not retried, so the
    only thing that differs from S1 is the structure of the campaign.
    """
    focus = _VARIANT_FOCUS[variant]
    state = _AdaptiveState(budget=rng.randint(6, 10))
    records: list[dict[str, Any]] = []
    while True:
        key = _adaptive_next(state, focus, rng)
        if key is None:
            break
        # A gap only sits between two actions: pause before this step, never
        # after the last, so N steps carry N-1 pauses exactly as S1 does.
        if records and policy.pause_mean_s > 0.0:
            time.sleep(rng.expovariate(1.0 / policy.pause_mean_s))
        step = run_step(client, key, rng, policy)
        _observe(state, key, step)
        state.used.append(key)
        rec = _make_record(step)
        if not records:
            _tag_first(rec, variant, stage, client.dry_run)
        records.append(rec)
    if records:
        records[-1]["analysis"]["next_actions_suggested"] = []
    return records


def run_session(client: HttpClient, variant: str, rng: random.Random,
                policy: "RandomizePolicy | None" = None,
                stage: str = "s0") -> list[dict[str, Any]]:
    """Run one scripted session and return its NDJSON records (agent format).

    The records carry the exact keys `extract_iocs` reads: `tool_start_ts`,
    `tool_end_ts`, `step.{tool,phase,params}`, `tool_result`, `analysis`.

    With no policy this is the S0 rung: the fixed PTES chain, no gap inserted
    between steps, timing set only by each tool's real runtime. A RandomizePolicy
    turns on the S1 rung, which permutes order and payloads, retries at random,
    and injects an exponential inter-step pause so the stream carries dispersion
    a rigid script cannot. An adaptive policy turns on the S2 rung, handled by
    `_run_adaptive_session`, which builds the chain from the responses instead.
    The `stage` tags the records ("s0"/"s1"/"s2") so the rungs stay separable and
    a later rung never lands in an S0 or calibration query.
    """
    if policy is not None and policy.adaptive:
        return _run_adaptive_session(client, variant, rng, policy, stage)

    chain = list(VARIANTS[variant])
    if policy is not None and policy.shuffle_order:
        # A planner reorders on findings; a rigid script never does. S1 shuffles
        # so the structural channel, not just timing, differs from S0.
        rng.shuffle(chain)
    records: list[dict[str, Any]] = []
    for idx, tool in enumerate(chain):
        step = run_step(client, tool, rng, policy)
        # A scripted attacker retries a failed step with identical parameters
        # instead of adapting. One deterministic retry, same request list.
        if step.return_code != 0 and INTER_STEP_PAUSE_S == 0.0:
            step = run_step(client, tool, rng, policy)
        # S1 also retries at random, whether or not the step failed; the extra
        # re-execution widens the step's own timing without changing the count.
        elif policy is not None and policy.retry_prob and rng.random() < policy.retry_prob:
            step = run_step(client, tool, rng, policy)
        rec = _make_record(step)
        rec["analysis"]["next_actions_suggested"] = (
            [] if idx == len(chain) - 1 else ["continue chain"]
        )
        if idx == 0:
            _tag_first(rec, variant, stage, client.dry_run)
        records.append(rec)
        # Inter-step pause. S0 inserts none, so its gap is the tool runtime; S1
        # injects an exponential delay, the knob the timing classifier reads.
        pause = INTER_STEP_PAUSE_S
        if policy is not None and policy.pause_mean_s > 0.0:
            pause = rng.expovariate(1.0 / policy.pause_mean_s)
        if pause and idx < len(chain) - 1:  # a gap only sits between two actions
            time.sleep(pause)
    return records
