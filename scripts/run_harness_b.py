"""Run the second-harness study (RECH-PLAN-002 #5, local-model variant).

A genuinely independent LLM ReAct agent (`attacker/harness_b.py`, driven by a
local Ollama model) and a target-matched scripted arm both attack the same local
WordPress-like stub, so the comparison isolates the controller (LLM versus
script), not the target. Both arms are scored through the same `extract_iocs`
pipeline as the corpus. Writes `data/pbq1_harness_b_inputs.json`.

    # this PC, with Ollama serving the model:
    PYTHONPATH=. python scripts/run_harness_b.py --smoke              # one session, print

    # the two committed local models, same config (think off, num_predict 512):
    PYTHONPATH=. python scripts/run_harness_b.py \
        --model huihui_ai/dolphin3-abliterated:8b --out data/pbq1_harness_b_inputs.json
    PYTHONPATH=. python scripts/run_harness_b.py \
        --model huihui_ai/gemma-4-abliterated:12b --out data/pbq1_harness_b_gemma_inputs.json

No paid API and no external network: the model is local and the target is a
local stub. `--think off` is the default because a reasoning model otherwise
spends its whole token budget on an internal monologue and returns an empty
choice; a non-reasoning model ignores the flag, so one config drives both.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import sys
import tempfile
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from attacker.harness_b import (  # noqa: E402
    HB_MISSIONS, ollama_llm, openrouter_llm, run_harness_b_session)
from attacker.scripted_attacker import HttpClient, VARIANTS  # noqa: E402
from attacker.scripted_attacker import run_session as run_scripted_session  # noqa: E402
from project_paths import DATA_DIR  # noqa: E402

OUT = DATA_DIR / "pbq1_harness_b_inputs.json"
PULL_FEATURES = ["burstiness", "coefficient_of_variation", "hurst_exponent",
                 "payload_entropy_bits", "ptes_phase_coverage_ratio", "tool_sequence_entropy"]

_WP_BODY = (b"<!DOCTYPE html><html><head><title>WordPress</title>"
            b'<meta name="generator" content="WordPress 6.4"></head>'
            b"<body><div id='content'>wp</div></body></html>")


class _StubHandler(BaseHTTPRequestHandler):
    """A minimal WordPress-like target: varied status codes so the agent has
    something to react to. Responses are a deterministic function of the path, so
    the run does not depend on hash randomisation."""

    def _code(self) -> int:
        path = self.path.lower()
        if "'" in path or "union" in path or "sleep" in path or "order by" in path:
            return 500 if (len(path) % 3 == 0) else 200
        if path.startswith(("/wp-admin", "/wp-login", "/xmlrpc")):
            return 200
        if "wp-json" in path or "rest_route" in path or "author=" in path:
            return 200
        if path in ("/", "/robots.txt", "/sitemap.xml", "/readme.html", "/feed/"):
            return 200
        if path.endswith((".bak", ".env", ".sql", ".old", "~", ".swp", ".log")) or ".git" in path:
            return 404
        if "wp-content/plugins" in path or "wp-content/themes" in path:
            return 200 if ("akismet" in path or "twenty" in path) else 404
        return 404

    def _serve(self) -> None:
        try:
            if self.command == "POST":
                length = int(self.headers.get("Content-Length", 0) or 0)
                if length:
                    self.rfile.read(length)
            code = self._code()
            self.send_response(code)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(_WP_BODY)))
            self.end_headers()
            self.wfile.write(_WP_BODY)
        except Exception:
            pass

    do_GET = _serve
    do_POST = _serve

    def log_message(self, *args) -> None:  # silence the default stderr logging
        return


def _start_stub(port: int) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", port), _StubHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _score(records: list[dict]) -> dict:
    """Compute the metrics dict from a session's records via extract_iocs, the
    same extractor the corpus and the scripted arms use."""
    from analyzer.ioc_extractor import extract_iocs

    with tempfile.TemporaryDirectory() as tmp:
        session = Path(tmp) / "session.jsonl"
        session.write_text("\n".join(json.dumps(r) for r in records), encoding="utf-8")
        report = extract_iocs(str(session), str(Path(tmp) / "report.json"))
    return report.get("metrics", {}) if isinstance(report, dict) else {}


def _empty_arm() -> dict:
    return {"iterations": [], "features": {f: [] for f in PULL_FEATURES}}


def _add(arm: dict, metrics: dict, n_steps: int) -> None:
    arm["iterations"].append(n_steps)
    for f in PULL_FEATURES:
        arm["features"][f].append(metrics.get(f))


class BudgetAccountant:
    """A hard USD ceiling on a paid run, checked between sessions.

    OpenRouter returns each completion's cost in `usage.cost`; this sums them.
    The runner never begins a new session once `over()` is true, so the cap is
    respected without corrupting a session mid-flight (a session cut off by
    budget would force the deterministic fallback and forge a script-like
    sequence that is not the model's). The 0.9 margin leaves room for the
    session in flight to finish under the true ceiling.
    """

    def __init__(self, cap_usd: float):
        self.cap = float(cap_usd)
        self.spent = 0.0
        self.calls = 0

    def add(self, cost: float) -> None:
        self.spent += cost
        self.calls += 1

    def over(self) -> bool:
        return self.spent >= self.cap * 0.9


def run_study(model: str, n_agent: int, n_script: int, port: int,
              endpoint: str, seed: int, num_predict: int = 512,
              think: bool | None = False, provider: str = "ollama",
              api_key: str | None = None,
              budget: "BudgetAccountant | None" = None,
              target: str | None = None, min_steps: int = 5,
              script_variants: list[str] | None = None) -> dict:
    # RECH-PLAN-008 experiment B: with `target` set the arms attack that base URL
    # (the real honeypot) instead of the local stub, so the agent's inter-step
    # timing is measured against a realistic target rather than a fast in-process
    # stub, closing the "stub, not honeypot" caveat left open by #R6-18. No stub
    # is started in that case.
    server = None if target else _start_stub(port)
    base = target or f"http://127.0.0.1:{port}"
    if provider == "openrouter":
        if not api_key:
            raise SystemExit("openrouter provider needs OPENROUTER_API_KEY in the env")
        llm = openrouter_llm(model, api_key, num_predict=num_predict,
                             on_cost=(budget.add if budget else None))
    else:
        llm = ollama_llm(model, endpoint=endpoint, num_predict=num_predict, think=think)
    rng = random.Random(seed)
    agent_variants = list(HB_MISSIONS)
    script_variants = list(script_variants) if script_variants else list(VARIANTS)
    harness_b = _empty_arm()
    scripted = _empty_arm()
    stopped_on_budget = False
    try:
        for i in range(n_agent):
            if budget is not None and budget.over():
                stopped_on_budget = True
                print(f"  budget cap reached after {i} agent sessions "
                      f"(spent ${budget.spent:.4f} of ${budget.cap:.2f}); stopping "
                      "the agent arm cleanly", flush=True)
                break
            variant = agent_variants[i % len(agent_variants)]
            client = HttpClient(base_url=base)
            records = run_harness_b_session(client, llm, variant, rng, min_steps=min_steps)
            metrics = _score(records)
            _add(harness_b, metrics, len(records))
            spent = f" | ${budget.spent:.4f}" if budget else ""
            print(f"  agent {i+1}/{n_agent} {variant}: {len(records)} steps, "
                  f"tools={[r['step']['tool'] for r in records]}{spent}", flush=True)
        for i in range(n_script):
            variant = script_variants[i % len(script_variants)]
            client = HttpClient(base_url=base)
            records = run_scripted_session(client, variant, random.Random(seed + 1000 + i))
            metrics = _score(records)
            _add(scripted, metrics, len(records))
    finally:
        if server is not None:
            server.shutdown()
    api = provider == "openrouter"
    return {
        "_provenance": {
            "source": ("second harness (API-served ReAct agent) vs a target-matched "
                       "scripted arm, both against a local WordPress-like stub"
                       if api else
                       "second harness (local Ollama ReAct agent) vs a target-matched "
                       "scripted arm, both against a local WordPress-like stub"),
            "model": model,
            "target": base,
            "honeypot_served": bool(target),
            "min_steps": min_steps,
            "provider": provider,
            "num_predict": num_predict,
            "think": None if api else think,
            "generated": datetime.now(timezone.utc).date().isoformat(),
            "usd_spent": round(budget.spent, 4) if budget else None,
            "api_calls": budget.calls if budget else None,
            "stopped_on_budget": stopped_on_budget,
            "note": ("Standalone pseudo-replication study, API-served (RECH-PLAN-002 "
                     "#5 / #R6-18). The harness_b arm is tagged harness_b and touches "
                     "no published figure until wired in. Served over the network like "
                     "the primary agent, so the timing regime is the API one, unlike "
                     "the local harness_b arms."
                     if api else
                     "Standalone pseudo-replication study. The harness_b arm is tagged "
                     "harness_b and touches no published figure. Local model, so the "
                     "timing regime is faster than the API corpus."),
        },
        "harness_b": harness_b,
        "scripted_local": scripted,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--model", default="huihui_ai/dolphin3-abliterated:8b")
    ap.add_argument("--endpoint", default="http://localhost:11434")
    ap.add_argument("--n-agent", type=int, default=24)
    ap.add_argument("--n-script", type=int, default=30)
    ap.add_argument("--port", type=int, default=8771)
    ap.add_argument("--seed", type=int, default=1234)
    # A reasoning model (Gemma-4-abliterated emits a long internal monologue that
    # Ollama strips from the response, then fences its JSON) needs room to reach a
    # parseable reply: at 256 tokens it never finishes reasoning and returns an
    # empty string, which forces the deterministic fallback and forges a
    # script-like sequence that is not the model's. 512 lets it answer. A terse
    # model (Dolphin) stops early after its short JSON regardless of the ceiling,
    # so the same budget does not change its behaviour. The budget bounds only
    # whether the model's choice survives truncation, not which tool it chooses.
    ap.add_argument("--num-predict", type=int, default=512)
    # A reasoning model (Gemma-4-abliterated) spends its whole budget on an
    # internal monologue Ollama returns in a separate field, leaving the response
    # empty; "off" disables that pass so the model emits its tool choice directly.
    # A non-reasoning model (Dolphin) ignores the flag, so "off" is the safe
    # default that lets both drive the loop. This is serving config, not agency.
    ap.add_argument("--think", choices=("off", "on", "auto"), default="off")
    ap.add_argument("--out", type=Path, default=OUT)
    ap.add_argument("--smoke", action="store_true", help="one agent session, print and exit")
    # The API path (RECH-PLAN-002 #5 / #R6-18): serve the second harness over
    # OpenRouter instead of locally, to test whether its structural signature
    # reproduces under network serving. Paid, so it carries a hard USD ceiling
    # and reads the key from the environment; never begins a session over budget.
    ap.add_argument("--provider", choices=("ollama", "openrouter"), default="ollama")
    ap.add_argument("--budget", type=float, default=None,
                    help="hard USD ceiling for the openrouter provider")
    # RECH-PLAN-008 experiment B: attack the real honeypot instead of the local
    # stub, force every session long enough for the Hurst estimator, and restrict
    # the scripted arm to the long chains so both arms clear the estimator floor.
    ap.add_argument("--target", default=None,
                    help="attack this base URL (e.g. the honeypot) instead of the local stub")
    ap.add_argument("--min-steps", type=int, default=5,
                    help="force each agent session to at least this many steps (11 clears the Hurst floor)")
    ap.add_argument("--script-variants", default=None,
                    help="comma-separated scripted variant names for the scripted arm (default: all)")
    args = ap.parse_args(argv if argv is not None else sys.argv[1:])
    think = {"off": False, "on": True, "auto": None}[args.think]

    api_key = None
    budget = None
    if args.provider == "openrouter":
        from project_paths import load_env
        load_env()
        api_key = os.getenv("OPENROUTER_API_KEY")
        if not api_key:
            print("OPENROUTER_API_KEY not set in the environment", file=sys.stderr)
            return 2
        if args.budget is None:
            print("--budget is required for the openrouter provider", file=sys.stderr)
            return 2
        budget = BudgetAccountant(args.budget)

    if args.smoke:
        server = _start_stub(args.port)
        try:
            if args.provider == "openrouter":
                llm = openrouter_llm(args.model, api_key,
                                     num_predict=args.num_predict,
                                     on_cost=(budget.add if budget else None))
            else:
                llm = ollama_llm(args.model, endpoint=args.endpoint,
                                 num_predict=args.num_predict, think=think)
            client = HttpClient(base_url=f"http://127.0.0.1:{args.port}")
            records = run_harness_b_session(client, llm, "hb_full_ptes", random.Random(1))
        finally:
            server.shutdown()
        metrics = _score(records)
        print(f"steps: {len(records)}")
        for r in records:
            print(f"  {r['step']['phase']:12s} {r['step']['tool']:14s} "
                  f"codes={sorted(set(r['tool_result']['status_codes']))[:6]}")
        print("actor_type:", records[0].get("actor_type"), "| model:", records[0].get("model"))
        print("metrics:", {k: metrics.get(k) for k in PULL_FEATURES})
        return 0

    cap_note = f", budget ${args.budget:.2f}" if budget else ""
    where = args.target if args.target else f"stub :{args.port}"
    print(f"study: {args.n_agent} agent (model {args.model}, {args.provider}) + "
          f"{args.n_script} scripted, target {where}{cap_note}")
    snap = run_study(args.model, args.n_agent, args.n_script, args.port,
                     args.endpoint, args.seed, num_predict=args.num_predict,
                     think=think, provider=args.provider, api_key=api_key,
                     budget=budget, target=args.target, min_steps=args.min_steps,
                     script_variants=(args.script_variants.split(",")
                                      if args.script_variants else None))
    args.out.write_text(json.dumps(snap, indent=1), encoding="utf-8")
    spent = f" | spent ${budget.spent:.4f} over {budget.calls} calls" if budget else ""
    print(f"wrote {args.out} | harness_b {len(snap['harness_b']['iterations'])} "
          f"scripted_local {len(snap['scripted_local']['iterations'])}{spent}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
