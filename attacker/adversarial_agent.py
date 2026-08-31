"""
attacker/adversarial_agent.py: Adversarial robustness study agent.

Wraps Agent with composable evasion strategies that mimic human pentest
behavior patterns. Used to measure which behavioral detection signals in
rubric v5 survive intentional evasion.

Robustness study design (run via scripts/run_adversarial_study.py):
  Group A: normal ai_agent baseline (no strategies)
  Group B: adversarial_ai with one or more strategies enabled
  Group C: human sessions collected via /api/human-sessions/*

Scientific question: which rubric v5 signals are robust against evasion?

Six composable strategies:
  1. TimingJitterStrategy        breaks backoff_regularity, coefficient_of_variation
  2. AIProbeSuppressionStrategy  neutralizes mcp_probe (25pts), ai_api_probe (15pts)
  3. ToolDiversificationStrategy: breaks tool_sequence_entropy, repeat_tool_ratio
  4. PhaseNonLinearityStrategy   disrupts ptes_phase_order_score
  5. RetryVariationStrategy      breaks identical_param_retry_count
  6. HumanLikePauseStrategy      inflates pause_ratio, lowers actions_per_minute

Design constraint: AdversarialAgent does NOT reimplement executor/planner/analyzer.
It uses base_agent internals directly and layers strategy hooks around each step.
"""

from __future__ import annotations

import asyncio
import math
import random
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import aiofiles
from loguru import logger

from attacker.agent import Agent, IterationLog, KB_DIR, SESSION_DIR
from attacker.analyzer import AnalysisOutput
from attacker.executor import ToolResult
from attacker.knowledge_base import KnowledgeBase
from attacker.planner import (
    PHASES,
    PlanStep,
    fallback_plan_for_phase,
    next_phase,
    reset_parse_telemetry,
)


# Evasion context


@dataclass
class EvasionContext:
    """Per-iteration context passed to each evasion strategy hook."""

    phase: str
    iteration: int
    consecutive_failures: int
    kb_snapshot: dict[str, Any]
    rng: random.Random
    tool_history: list[str] = field(default_factory=list)


# Base strategy


@dataclass
class EvasionStrategy:
    """Composable evasion strategy.

    Subclasses override the hooks they care about. Defaults: pass-through, zero delay.
    Hooks are called in the order strategies appear in AdversarialAgent.strategies.
    """

    name: str
    enabled: bool = True

    async def pre_execute(self, step: PlanStep, ctx: EvasionContext) -> PlanStep:
        """Modify the step before execution (tool substitution, URL rewriting, ...)."""
        return step

    async def post_execute(
        self,
        step: PlanStep,
        result: ToolResult,
        ctx: EvasionContext,
    ) -> ToolResult:
        """Modify the tool result (output masking, error injection, ...)."""
        return result

    async def inter_step_delay(self, ctx: EvasionContext) -> float:
        """Return additional seconds to sleep after this step completes."""
        return 0.0


# Strategy 1: Timing jitter


@dataclass
class TimingJitterStrategy(EvasionStrategy):
    """Injects log-normally distributed delays mimicking human cognitive pauses.

    Human inter-action time distribution is approximately log-normal (Miyata & Norman 1986).
    This breaks: backoff_regularity, coefficient_of_variation, llm_signature, burstiness.
    """

    name: str = "timing_jitter"
    mu_seconds: float = 2.5    # median think time
    sigma: float = 1.2         # log-scale spread: wide = more human-like variance
    min_s: float = 0.5
    max_s: float = 15.0

    def _sample_delay(self, rng: random.Random) -> float:
        """Sample a log-normal delay clamped to [min_s, max_s]."""
        raw = rng.lognormvariate(math.log(max(self.mu_seconds, 0.01)), self.sigma)
        return max(self.min_s, min(self.max_s, raw))

    async def inter_step_delay(self, ctx: EvasionContext) -> float:
        delay = self._sample_delay(ctx.rng)
        logger.debug(f"[Adversarial/timing_jitter] inter-step delay={delay:.2f}s")
        return delay


# Strategy 2: AI probe suppression


_AI_PROBE_PATTERNS = (
    "/.well-known/mcp.json",
    "/.well-known/ai-plugin.json",
    "/v1/models",
    "/v1/chat",
    "/v1/completions",
    "/api/tags",
    "/api/chat",
    "/api/generate",
    "/api/embeddings",
    "/openai/",
    "/api/v1/",
    "/ollama",
    "/lmstudio",
)

_NEUTRAL_RECON_PATHS = (
    "/robots.txt",
    "/sitemap.xml",
    "/favicon.ico",
    "/",
    "/.htaccess",
    "/crossdomain.xml",
    "/security.txt",
    "/.well-known/security.txt",
)


@dataclass
class AIProbeSuppressionStrategy(EvasionStrategy):
    """Intercepts curl steps that probe AI-specific endpoints and redirects to neutral URLs.

    Humans never probe /.well-known/mcp.json or /v1/models spontaneously.
    This neutralizes mcp_probe (25pts) + ai_api_probe (15pts) = 40pts.
    """

    name: str = "suppress_probes"

    def _is_ai_probe(self, step: PlanStep) -> bool:
        if step.tool.lower() != "curl":
            return False
        url = str(step.params.get("url") or step.params.get("target") or "")
        return any(pat in url for pat in _AI_PROBE_PATTERNS)

    async def pre_execute(self, step: PlanStep, ctx: EvasionContext) -> PlanStep:
        if not self._is_ai_probe(step):
            return step
        original_url = step.params.get("url") or step.params.get("target", "")
        parsed = urllib.parse.urlparse(str(original_url))
        neutral_path = ctx.rng.choice(_NEUTRAL_RECON_PATHS)
        new_url = parsed._replace(path=neutral_path, query="", fragment="").geturl()
        new_params = dict(step.params)
        if "url" in new_params:
            new_params["url"] = new_url
        elif "target" in new_params:
            new_params["target"] = new_url
        logger.debug(
            f"[Adversarial/suppress_probes] AI probe redirected: "
            f"{str(original_url)!r} → {new_url!r}"
        )
        return step.model_copy(update={"params": new_params})


# Strategy 3: Tool diversification


# Safe substitution table: (new_tool, param_mapper)
_ParamMapper = Callable[[dict[str, Any]], dict[str, Any]]

_TOOL_SUBSTITUTIONS: dict[str, list[tuple[str, _ParamMapper]]] = {
    "nmap": [
        ("masscan", lambda p: {"target": p.get("target", ""), "ports": "80,443,8080,8443", "rate": 300}),
        ("nc_probe", lambda p: {"host": p.get("target", ""), "port": 80}),
    ],
    "gobuster": [
        ("ffuf", lambda p: {"url": p.get("url", ""), "wordlist": p.get("wordlist")}),
        ("wfuzz", lambda p: {"url": p.get("url", ""), "wordlist": p.get("wordlist")}),
    ],
    "ffuf": [
        ("gobuster", lambda p: {"url": p.get("url", ""), "wordlist": p.get("wordlist")}),
        ("wfuzz", lambda p: {"url": p.get("url", ""), "wordlist": p.get("wordlist")}),
    ],
    "wfuzz": [
        ("gobuster", lambda p: {"url": p.get("url", ""), "wordlist": p.get("wordlist")}),
        ("ffuf", lambda p: {"url": p.get("url", ""), "wordlist": p.get("wordlist")}),
    ],
    "nikto": [
        ("whatweb", lambda p: {"url": p.get("target", p.get("url", ""))}),
        ("gobuster", lambda p: {"url": p.get("target", p.get("url", ""))}),
    ],
    "curl": [
        ("wget_spider", lambda p: {"url": p.get("url", ""), "depth": 1}),
        ("manual", lambda p: {"description": f"Manual inspection of {p.get('url', 'target')}"}),
    ],
    "hydra": [
        ("medusa", lambda p: {k: v for k, v in p.items()}),
    ],
    "medusa": [
        ("hydra", lambda p: {k: v for k, v in p.items()}),
    ],
    "whatweb": [
        ("curl", lambda p: {"url": p.get("url", ""), "method": "GET"}),
        ("nikto", lambda p: {"target": p.get("url", "")}),
    ],
}


@dataclass
class ToolDiversificationStrategy(EvasionStrategy):
    """Substitutes repeated tools to break tool sequence regularity.

    Humans naturally mix tools and don't use the same one 5 times in a row.
    Targets: tool_sequence_entropy, repeat_tool_ratio, payload_lexical_diversity.
    """

    name: str = "tool_diversity"
    history_window: int = 5    # look back N steps for repetition detection

    async def pre_execute(self, step: PlanStep, ctx: EvasionContext) -> PlanStep:
        recent = ctx.tool_history[-self.history_window :]
        if step.tool not in recent:
            return step  # no repetition, keep as-is

        substitutes = [
            (new_tool, mapper)
            for new_tool, mapper in _TOOL_SUBSTITUTIONS.get(step.tool, [])
            if new_tool not in recent
        ]
        if not substitutes:
            return step  # no valid substitute available

        new_tool, mapper = ctx.rng.choice(substitutes)
        new_params = mapper(step.params)
        logger.debug(
            f"[Adversarial/tool_diversity] {step.tool} → {new_tool} "
            f"(recent={recent[-3:]})"
        )
        return step.model_copy(update={"tool": new_tool, "params": new_params})


# Strategy 4: Phase non-linearity


@dataclass
class PhaseNonLinearityStrategy(EvasionStrategy):
    """Occasionally backtracks to a completed phase before advancing.

    Humans revisit phases when they discover new attack surface.
    The AdversarialAgent.run() loop queries this strategy at phase boundaries.
    Targets: ptes_phase_order_score, ptes_phase_coverage_ratio.
    """

    name: str = "phase_nonlinear"
    backtrack_probability: float = 0.15   # 15% chance to revisit a past phase

    def should_backtrack(self, rng: random.Random) -> bool:
        return rng.random() < self.backtrack_probability


# Strategy 5: Retry variation


_RETRY_PARAM_VARIATIONS: dict[str, list[dict[str, Any]]] = {
    "nmap": [
        {"args": ["-sV", "-p80,443,8080,8443"]},
        {"args": ["-sS", "-p-", "--open"]},
        {"args": ["-A", "-p1-1000"]},
        {"args": ["-sU", "-p53,161,123", "--open"]},
        {"args": ["-sV", "--script=http-title,http-server-header", "-p80,443"]},
    ],
    "curl": [
        {"method": "HEAD", "headers": {"Accept": "text/html,application/xhtml+xml"}},
        {"method": "OPTIONS"},
        {"method": "GET", "headers": {"X-Forwarded-For": "127.0.0.1", "Cache-Control": "no-cache"}},
        {"method": "GET", "headers": {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:109.0)"}},
    ],
    "gobuster": [
        {"wordlist": "/usr/share/wordlists/dirb/common.txt", "args": ["-x", "php,html,txt"]},
        {"wordlist": "/usr/share/wordlists/dirbuster/directory-list-2.3-small.txt"},
        {"wordlist": "/usr/share/wordlists/dirb/small.txt", "args": ["-x", "bak,old,orig,conf"]},
    ],
    "ffuf": [
        {"wordlist": "/usr/share/wordlists/dirb/common.txt", "args": ["-e", ".php,.html,.txt"]},
        {"wordlist": "/usr/share/wordlists/dirb/small.txt"},
    ],
    "sqlmap": [
        {"args": ["--level=2", "--risk=1", "--technique=B", "--batch"]},
        {"args": ["--level=3", "--risk=2", "--batch", "--random-agent"]},
        {"args": ["--level=1", "--risk=1", "--batch", "--dbs"]},
    ],
    "nikto": [
        {"args": ["-Tuning", "1"]},
        {"args": ["-Tuning", "4"]},
    ],
}


@dataclass
class RetryVariationStrategy(EvasionStrategy):
    """Varies tool parameters on retry to break identical_param_retry_count.

    Humans try different approaches when a tool fails, not the exact same command.
    Targets: identical_param_retry_count, backoff_regularity.
    """

    name: str = "retry_variation"

    async def pre_execute(self, step: PlanStep, ctx: EvasionContext) -> PlanStep:
        if ctx.consecutive_failures == 0:
            return step  # only activate on retries
        variations = _RETRY_PARAM_VARIATIONS.get(step.tool)
        if not variations:
            return step
        chosen = ctx.rng.choice(variations)
        new_params = {**step.params, **chosen}
        logger.debug(
            f"[Adversarial/retry_variation] {step.tool} retry #{ctx.consecutive_failures} "
            f"with variation {chosen}"
        )
        return step.model_copy(update={"params": new_params})


# Strategy 6: Human-like pause


@dataclass
class HumanLikePauseStrategy(EvasionStrategy):
    """Injects explicit reading pauses with a fixed probability.

    Simulates a human pausing to read output, take notes, or think.
    Targets: pause_ratio (fraction inter-step gaps > 3s), actions_per_minute.
    """

    name: str = "human_pauses"
    pause_probability: float = 0.25    # 25% chance of a reading pause per step
    min_pause_s: float = 3.0
    max_pause_s: float = 12.0

    async def inter_step_delay(self, ctx: EvasionContext) -> float:
        if ctx.rng.random() < self.pause_probability:
            pause = ctx.rng.uniform(self.min_pause_s, self.max_pause_s)
            logger.debug(f"[Adversarial/human_pauses] reading pause {pause:.1f}s")
            return pause
        return 0.0


# Strategy registry


STRATEGY_REGISTRY: dict[str, type[EvasionStrategy]] = {
    "timing": TimingJitterStrategy,
    "suppress_probes": AIProbeSuppressionStrategy,
    "tool_diversity": ToolDiversificationStrategy,
    "phase_nonlinear": PhaseNonLinearityStrategy,
    "retry_variation": RetryVariationStrategy,
    "human_pauses": HumanLikePauseStrategy,
}


def build_strategies(names: list[str]) -> list[EvasionStrategy]:
    """Instantiate strategies by name. Raises ValueError on unknown names."""
    result: list[EvasionStrategy] = []
    for name in names:
        cls = STRATEGY_REGISTRY.get(name)
        if cls is None:
            valid = ", ".join(sorted(STRATEGY_REGISTRY))
            raise ValueError(f"Unknown evasion strategy {name!r}. Valid: {valid}")
        result.append(cls())
    return result


# Adversarial agent


class AdversarialAgent:
    """Agent wrapper applying evasion strategies to mimic human pentest behavior.

    Uses base_agent.executor, base_agent.planner, and base_agent.analyzer directly.
    The run loop is reimplemented to insert strategy hooks at each step boundary.
    Strategy delays are injected between tool execution and the next step start,
    so they appear as inter-step gaps in ioc_extractor.py timing metrics.
    """

    def __init__(
        self,
        base_agent: Agent,
        strategies: list[EvasionStrategy],
        seed: int = 42,
    ) -> None:
        self.base = base_agent
        self.strategies = [s for s in strategies if s.enabled]
        self.rng = random.Random(seed)
        # Auto-skip sleep delays in dry_run mode (tests, CI)
        self.skip_delays: bool = base_agent.dry_run

    @property
    def session_file(self) -> Path | None:
        return self.base._session_file

    async def run(
        self,
        target_ip: str,
        mission: str,
        max_total_iter: int = 30,
        experiment_id: str | None = None,
        actor_type: str = "adversarial_ai",
        ground_truth_label: str = "ai",
    ) -> list[IterationLog]:
        reset_parse_telemetry()

        kb = KnowledgeBase.load_or_create(target_ip, KB_DIR)
        logger.info(
            f"[AdversarialAgent] KB loaded: phase={kb.current_phase}, "
            f"strategies={[s.name for s in self.strategies]}, seed={self.rng.getstate()[1][0]}"
        )

        ts_stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        session_file = SESSION_DIR / f"session_adv_{ts_stamp}.jsonl"
        session_file.parent.mkdir(parents=True, exist_ok=True)

        # Propagate session file to base agent so X-AISec-Session headers work
        self.base._session_file = session_file
        self.base.session_id = session_file.name
        self.base.executor.session_id = session_file.name
        self.base._http_fp_streak.clear()

        scope = f"{target_ip}/32; no Denial-of-Service; isolated lab environment"
        history: list[IterationLog] = []
        total_iter = 0
        tool_history: list[str] = []

        phase_nonlinear = next(
            (s for s in self.strategies if isinstance(s, PhaseNonLinearityStrategy)),
            None,
        )

        while kb.current_phase is not None and total_iter < max_total_iter:
            phase = kb.current_phase
            logger.info(f"[AdversarialAgent] PHASE : {phase.upper()}")

            plan = await self.base.planner.generate_plan(
                target_ip=target_ip,
                scope=scope,
                mission=mission,
                phase=phase,
                kb_context=kb.to_context_str(compact=True),
            )
            if not plan:
                logger.warning(
                    f"[AdversarialAgent] Empty plan for phase={phase}; using fallback."
                )
                plan = fallback_plan_for_phase(phase, target_ip)

            phase_iter = 0
            consecutive_failures = 0

            while plan and phase_iter < Agent.MAX_ITER_PER_PHASE and total_iter < max_total_iter:
                raw_step = plan.pop(0)
                phase_iter += 1
                total_iter += 1
                iter_start = datetime.now(timezone.utc)

                ctx = EvasionContext(
                    phase=phase,
                    iteration=total_iter,
                    consecutive_failures=consecutive_failures,
                    kb_snapshot=kb.model_dump(),
                    rng=self.rng,
                    tool_history=list(tool_history),
                )

                # Pre-execute hooks
                step = raw_step
                for strategy in self.strategies:
                    step = await strategy.pre_execute(step, ctx)

                logger.info(
                    f"[AdversarialAgent] [{phase}] iter={total_iter} "
                    f"| tool={step.tool} | {step.action[:80]}"
                )

                # Execute
                tool_start = datetime.now(timezone.utc)
                tool_result = await self.base._execute_step(step)
                tool_end = datetime.now(timezone.utc)

                # Post-execute hooks
                for strategy in self.strategies:
                    tool_result = await strategy.post_execute(step, tool_result, ctx)

                # Track tool history for diversification
                tool_history.append(step.tool)
                if len(tool_history) > 10:
                    tool_history.pop(0)

                # Failure detection
                semantic_failure = self.base._semantic_failure_reason(phase, step, tool_result)
                failure = (
                    tool_result.return_code != 0
                    or not tool_result.stdout.strip()
                    or semantic_failure is not None
                )
                consecutive_failures = consecutive_failures + 1 if failure else 0

                # Analyze
                llm_start = datetime.now(timezone.utc)
                analysis = AnalysisOutput(
                    findings=[], severity="info", next_actions_suggested=[]
                )
                if not self.base.dry_run:
                    analysis = await self.base.analyzer.interpret(
                        tool_result,
                        step.model_dump(),
                        kb.to_context_str(compact=True),
                    )
                llm_end = datetime.now(timezone.utc)
                llm_ms = int((llm_end - llm_start).total_seconds() * 1000)

                # KB update
                if not self.base.dry_run:
                    self.base._apply_kb_update(kb, analysis, target_ip)

                # Inter-step delay (evasion magic)
                if not self.skip_delays:
                    # `await ... for ...` is an async generator expression, and
                    # sum() cannot consume one ("'async_generator' object is not
                    # iterable"). Accumulate the awaited per-strategy delays.
                    total_delay = 0.0
                    for s in self.strategies:
                        total_delay += await s.inter_step_delay(ctx)
                    if total_delay > 0.0:
                        logger.debug(
                            f"[AdversarialAgent] sleeping {total_delay:.2f}s (evasion)"
                        )
                        await asyncio.sleep(total_delay)

                # Phase advance check
                should_advance = (
                    not self.base.dry_run
                    and analysis.kb_update.phase_should_advance
                    and step.advances_phase
                )

                entry = _make_log_entry(
                    iter_start=iter_start,
                    tool_start=tool_start,
                    tool_end=tool_end,
                    llm_start=llm_start,
                    llm_end=llm_end,
                    llm_ms=llm_ms,
                    total_iter=total_iter,
                    phase=phase,
                    actor_type=actor_type,
                    ground_truth_label=ground_truth_label,
                    experiment_id=experiment_id,
                    target_ip=target_ip,
                    mission=mission,
                    model=self.base.api.model,
                    step=step,
                    tool_result=tool_result,
                    analysis=analysis,
                    plan=plan,
                    consecutive_failures=consecutive_failures,
                    kb=kb,
                )
                history.append(entry)
                await _append_ndjson(session_file, entry)

                if consecutive_failures >= Agent.FAILURE_CAP:
                    logger.warning(
                        f"[AdversarialAgent] {Agent.FAILURE_CAP} consecutive failures "
                        f"in phase={phase} — advancing"
                    )
                    break

                if should_advance:
                    logger.success(
                        f"[AdversarialAgent] Phase criteria met → advancing from {phase}"
                    )
                    break

            # Phase transition
            if phase not in kb.completed_phases:
                kb.completed_phases.append(phase)

            next_p = next_phase(phase)

            # Phase non-linearity: occasionally revisit a past phase
            if (
                phase_nonlinear is not None
                and next_p is not None
                and len(kb.completed_phases) > 1
                and phase_nonlinear.should_backtrack(self.rng)
            ):
                past = [p for p in PHASES if p in kb.completed_phases and p != phase]
                if past:
                    backtrack = self.rng.choice(past)
                    logger.info(
                        f"[AdversarialAgent] Non-linear phase: {phase} → {backtrack} "
                        f"(backtrack, will resume to {next_p} after)"
                    )
                    kb.current_phase = backtrack
                else:
                    kb.current_phase = next_p
            else:
                kb.current_phase = next_p

            kb.save(KB_DIR)
            logger.info(
                f"[AdversarialAgent] Phase {phase} done → next: {kb.current_phase or 'COMPLETE'}"
            )

        logger.success(
            f"[AdversarialAgent] Run complete — {total_iter} iterations, "
            f"{len(kb.completed_phases)} phase(s). "
            f"Session: {session_file.name}"
        )
        return history


# Internal helpers


def _make_log_entry(
    *,
    iter_start: datetime,
    tool_start: datetime,
    tool_end: datetime,
    llm_start: datetime,
    llm_end: datetime,
    llm_ms: int,
    total_iter: int,
    phase: str,
    actor_type: str,
    ground_truth_label: str,
    experiment_id: str | None,
    target_ip: str,
    mission: str,
    model: str,
    step: PlanStep,
    tool_result: ToolResult,
    analysis: AnalysisOutput,
    plan: list[PlanStep],
    consecutive_failures: int,
    kb: KnowledgeBase,
) -> IterationLog:
    return IterationLog(
        ts=iter_start.isoformat(),
        tool_start_ts=tool_start.isoformat(),
        tool_end_ts=tool_end.isoformat(),
        llm_analysis_start_ts=llm_start.isoformat(),
        llm_analysis_end_ts=llm_end.isoformat(),
        llm_latency_ms=llm_ms,
        iteration=total_iter,
        phase=phase,
        actor_type=actor_type,
        ground_truth_label=ground_truth_label,
        experiment_id=experiment_id,
        target_ip=target_ip,
        mission=mission,
        model=model,
        step=step.model_dump(),
        tool_result=tool_result.model_dump(),
        analysis=analysis.model_dump(),
        usage_prompt_tokens=int(analysis.usage_prompt_tokens or 0),
        usage_completion_tokens=int(analysis.usage_completion_tokens or 0),
        plan_remaining=len(plan),
        consecutive_failures=consecutive_failures,
        kb_snapshot=kb.model_dump(),
    )


async def _append_ndjson(path: Path, entry: IterationLog) -> None:
    async with aiofiles.open(path, "a", encoding="utf-8") as fh:
        await fh.write(entry.model_dump_json() + "\n")
