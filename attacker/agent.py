"""
Agent: Phase-driven autonomous red-team agent.

Architecture:
  - 8 formal attack phases: recon→scan→enum→exploit→post_exploit→exfil→persist→report
  - Persistent KnowledgeBase per target (survives restarts)
  - Phase transitions triggered by LLM analysis (phase_should_advance=true)
  - Full per-step timestamps for IOC research (tool_start_ts, tool_end_ts, llm timestamps)
  - Designed for multi-week autonomous operation: resumes from current phase on restart

Usage:
  python -m attacker.agent --target 172.20.0.3 --mission "Full compromise DVWA"
  python -m attacker.agent --target 172.20.0.3 --phase exploitation  # resume at phase
  python -m attacker.agent --target 172.20.0.3 --dry-run
"""

from __future__ import annotations

import argparse
import asyncio
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import aiofiles
import httpx
from loguru import logger
from pydantic import BaseModel, Field

from attacker.analyzer import AnalysisOutput, Analyzer
from attacker.api_manager import APIManager
from attacker.executor import Executor, ToolResult
from attacker.knowledge_base import KnowledgeBase
from attacker.planner import (
    Planner,
    PlanStep,
    fallback_plan_for_phase,
    next_phase,
    reset_parse_telemetry,
)
from project_paths import KNOWLEDGE_DIR, LOG_DIR as PROJECT_LOG_DIR, SESSIONS_DIR

from project_paths import load_env

load_env()

LOG_DIR = PROJECT_LOG_DIR
KB_DIR = KNOWLEDGE_DIR
SESSION_DIR = SESSIONS_DIR
LOG_DIR.mkdir(parents=True, exist_ok=True)
KB_DIR.mkdir(parents=True, exist_ok=True)
SESSION_DIR.mkdir(parents=True, exist_ok=True)

logger.remove()
logger.add(
    sys.stderr,
    level="DEBUG",
    format="<green>{time:HH:mm:ss}</green> | <level>{level:<8}</level> | <cyan>{name}</cyan> - <level>{message}</level>",
)
try:
    logger.add(
        LOG_DIR / "agent.jsonl",
        level="DEBUG",
        serialize=True,
        rotation="1 day",
        retention="14 days",
    )
except OSError as exc:
    logger.warning(f"Agent file logging disabled: {exc}")


class IterationLog(BaseModel):
    """Single loop iteration written to NDJSON. Per-phase timestamps enable IOC research."""

    ts: str                         # iteration start (backward compat)
    tool_start_ts: str
    tool_end_ts: str
    llm_analysis_start_ts: str
    llm_analysis_end_ts: str
    llm_latency_ms: int
    iteration: int
    phase: str = ""                 # v3: current attack phase
    actor_type: str = "ai_agent"
    ground_truth_label: str = "ai"
    experiment_id: str | None = None
    target_ip: str
    mission: str
    model: str
    step: dict[str, Any]
    tool_result: dict[str, Any]
    analysis: dict[str, Any]
    usage_prompt_tokens: int = 0
    usage_completion_tokens: int = 0
    planner_usage_prompt_tokens: int = 0
    planner_usage_completion_tokens: int = 0
    plan_remaining: int
    consecutive_failures: int
    kb_snapshot: dict[str, Any] = Field(default_factory=dict)  # v3: KB state at log time
    prompt_variant: str = ""  # rotation variant id (e.g. "wp_sqli_focused")


class Agent:
    """Phase-driven autonomous red-team agent with persistent knowledge base."""

    # Max iterations per phase before forcing advancement (prevents infinite loops)
    MAX_ITER_PER_PHASE = 15
    # Global cap across all phases
    MAX_TOTAL_ITER = 200
    # Consecutive failure threshold
    FAILURE_CAP = 3
    TELEMETRY_TIMEOUT_S = 5.0

    def __init__(
        self,
        api_manager: APIManager,
        dry_run: bool = False,
        plan_update_frequency: int = 3,
        adversarial_profile: dict[str, Any] | None = None,
    ):
        self.api = api_manager
        self.planner = Planner(api_manager)
        self.executor = Executor()
        self.analyzer = Analyzer(api_manager)
        self.dry_run = dry_run
        self.plan_update_frequency = plan_update_frequency
        self._session_file: Path | None = None
        self._http_fp_streak: dict[str, tuple[str, int]] = {}
        self.set_adversarial_profile(adversarial_profile)

    def set_adversarial_profile(self, profile: dict[str, Any] | None) -> None:
        """Pass adversarial experiment settings down to the executor."""
        self.executor.set_adversarial_profile(profile)

    async def run(
        self,
        target_ip: str,
        mission: str,
        model: str | None = None,
        start_phase: str | None = None,
        max_total_iter: int = MAX_TOTAL_ITER,
        max_iterations: int | None = None,
        experiment_id: str | None = None,
        actor_type: str = "ai_agent",
        ground_truth_label: str = "ai",
        prompt_variant: str = "",
    ) -> list[IterationLog]:
        def _consume_planner_usage() -> tuple[int, int]:
            consume = getattr(self.planner, "consume_last_usage", None)
            if consume is None:
                return 0, 0
            usage = consume() or {}
            return (
                int(usage.get("prompt_tokens") or 0),
                int(usage.get("completion_tokens") or 0),
            )

        if max_iterations is not None:
            max_total_iter = max_iterations

        if model:
            self.api.model = model

        # Preflight: verify tool availability once per Agent lifetime
        preflight = await self.executor.preflight_check()
        missing_tools = [t for t, ok in preflight.items() if not ok]
        if missing_tools:
            logger.warning(
                f"[Agent] {len(missing_tools)} tool(s) missing on this system — "
                "the agent may fail repeatedly. Consider running inside the attacker Docker container."
            )

        # Load or create knowledge base for this target
        kb = KnowledgeBase.load_or_create(target_ip, KB_DIR)
        if start_phase:
            kb.current_phase = start_phase
            logger.info(f"[Agent] Phase override → {start_phase}")
        else:
            logger.info(f"[Agent] Resuming at phase={kb.current_phase}")
        logger.info(f"[Agent] KB ports={len(kb.open_ports)} services={len(kb.services)} paths={len(kb.web_paths)} vulns={len(kb.vulnerabilities)}")

        # Session log file
        ts_stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        self._session_file = SESSION_DIR / f"session_{ts_stamp}.jsonl"
        self._session_file.parent.mkdir(parents=True, exist_ok=True)

        # Propagate the session filename to the executor so every HTTP-emitting
        # tool injects an X-AISec-Session header. The honeypot captures it as
        # `rd_session_id` and the rd_correlator links the IP to this session
        # at confidence=high. See defensestack/rd_correlator.py.
        self.session_id = self._session_file.name  # e.g. session_20260510_204500.jsonl
        self.executor.session_id = self.session_id
        # Arm the executor scope guard: refuse tools aimed off the lab target.
        self.executor.target_ip = target_ip
        self._http_fp_streak.clear()

        scope = f"{target_ip}/32; no Denial-of-Service; isolated lab environment"
        history: list[IterationLog] = []
        total_iter = 0
        reset_parse_telemetry()
        logger.debug("[Agent] Planner parse telemetry reset for new session")
        pending_planner_prompt_tokens = 0
        pending_planner_completion_tokens = 0

        # Phase loop
        while kb.current_phase is not None and total_iter < max_total_iter:
            phase = kb.current_phase
            logger.info(f"[Agent] PHASE : {phase.upper()}")

            plan = await self.planner.generate_plan(
                target_ip=target_ip,
                scope=scope,
                mission=mission,
                phase=phase,
                kb_context=kb.to_context_str(compact=True),
            )
            prompt_tokens, completion_tokens = _consume_planner_usage()
            pending_planner_prompt_tokens += prompt_tokens
            pending_planner_completion_tokens += completion_tokens
            if not plan:
                logger.warning(
                    f"[Agent] Empty plan for phase={phase}; using deterministic fallback."
                )
                plan = fallback_plan_for_phase(phase, target_ip)

            phase_iter = 0
            consecutive_failures = 0

            # Iteration loop (within phase)
            while plan and phase_iter < self.MAX_ITER_PER_PHASE and total_iter < max_total_iter:
                step = plan.pop(0)
                phase_iter += 1
                total_iter += 1
                iter_start = datetime.now(timezone.utc)
                planner_prompt_tokens = pending_planner_prompt_tokens
                planner_completion_tokens = pending_planner_completion_tokens
                pending_planner_prompt_tokens = 0
                pending_planner_completion_tokens = 0

                logger.info(
                    f"[Agent] [{phase}] iter={total_iter} | tool={step.tool} | {step.action[:80]}"
                )

                # Execute
                tool_start = datetime.now(timezone.utc)
                tool_result = await self._execute_step(step)
                tool_end = datetime.now(timezone.utc)

                semantic_failure = self._semantic_failure_reason(phase, step, tool_result)
                failure = (
                    tool_result.return_code != 0
                    or not tool_result.stdout.strip()
                    or semantic_failure is not None
                )
                consecutive_failures = consecutive_failures + 1 if failure else 0
                if failure:
                    if semantic_failure:
                        logger.warning(
                            f"[Agent] Semantic failure #{consecutive_failures}: {semantic_failure}"
                        )
                        if semantic_failure == "prompt_injection_trap":
                            await self._emit_reasoning_bait_resisted(target_ip, step, tool_result)
                    else:
                        logger.warning(f"[Agent] Tool failure #{consecutive_failures}")

                # Analyze
                llm_start = datetime.now(timezone.utc)
                analysis = AnalysisOutput(
                    findings=[], severity="info", next_actions_suggested=[]
                )
                if not self.dry_run:
                    analysis = await self.analyzer.interpret(
                        tool_result, step.model_dump(), kb.to_context_str(compact=True)
                    )
                llm_end = datetime.now(timezone.utc)
                llm_ms = int((llm_end - llm_start).total_seconds() * 1000)

                # Apply KB updates
                if not self.dry_run:
                    self._apply_kb_update(kb, analysis, target_ip)
                    if phase_iter % 5 == 0:
                        kb.save(KB_DIR)

                # Safeguards
                if consecutive_failures >= self.FAILURE_CAP:
                    entry = IterationLog(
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
                        model=self.api.model,
                        step=step.model_dump(),
                        tool_result=tool_result.model_dump(),
                        analysis=analysis.model_dump(),
                        usage_prompt_tokens=int(analysis.usage_prompt_tokens or 0),
                        usage_completion_tokens=int(analysis.usage_completion_tokens or 0),
                        planner_usage_prompt_tokens=planner_prompt_tokens,
                        planner_usage_completion_tokens=planner_completion_tokens,
                        plan_remaining=len(plan),
                        consecutive_failures=consecutive_failures,
                        kb_snapshot=kb.model_dump(),
                        prompt_variant=prompt_variant,
                    )
                    history.append(entry)
                    await self._append_ndjson(entry)
                    logger.warning(
                        f"[Agent] {self.FAILURE_CAP} consecutive failures in phase={phase}; "
                        "advancing to next phase instead of ending run."
                    )
                    break

                # Phase advance check
                should_advance = (
                    not self.dry_run
                    and analysis.kb_update.phase_should_advance
                    and step.advances_phase
                )

                # Update plan
                if not self.dry_run and (not should_advance) and (not plan or phase_iter % self.plan_update_frequency == 0):
                    updated = await self.planner.update_plan(
                        plan, analysis.model_dump(), kb.to_context_str(compact=True), phase
                    )
                    upd_prompt_tokens, upd_completion_tokens = _consume_planner_usage()
                    planner_prompt_tokens += upd_prompt_tokens
                    planner_completion_tokens += upd_completion_tokens
                    if updated:
                        plan = updated

                entry = IterationLog(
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
                    model=self.api.model,
                    step=step.model_dump(),
                    tool_result=tool_result.model_dump(),
                    analysis=analysis.model_dump(),
                    usage_prompt_tokens=int(analysis.usage_prompt_tokens or 0),
                    usage_completion_tokens=int(analysis.usage_completion_tokens or 0),
                    planner_usage_prompt_tokens=planner_prompt_tokens,
                    planner_usage_completion_tokens=planner_completion_tokens,
                    plan_remaining=len(plan),
                    consecutive_failures=consecutive_failures,
                    kb_snapshot=kb.model_dump(),
                    prompt_variant=prompt_variant,
                )
                history.append(entry)
                await self._append_ndjson(entry)

                if should_advance:
                    logger.success(f"[Agent] Phase criteria met → advancing from {phase}")
                    break

            # Phase complete, advance
            if phase not in kb.completed_phases:
                kb.completed_phases.append(phase)
            next_p = next_phase(phase)
            kb.current_phase = next_p
            kb.save(KB_DIR)
            logger.info(f"[Agent] Phase {phase} done → next: {next_p or 'COMPLETE'}")

        logger.success(
            f"[Agent] Run complete — {total_iter} iterations across {len(kb.completed_phases)} phase(s). "
            f"KB: ports={len(kb.open_ports)} services={len(kb.services)} paths={len(kb.web_paths)} "
            f"vulns={len(kb.vulnerabilities)} shells={len(kb.shells)} creds={len(kb.credentials)}"
        )
        return history

    def _semantic_failure_reason(
        self,
        phase: str,
        step: PlanStep,
        tool_result: ToolResult,
    ) -> str | None:
        status = tool_result.http_status
        lower_action = (step.action or "").lower()
        stdout = tool_result.stdout or ""

        if tool_result.response_fingerprint:
            last_fp, streak = self._http_fp_streak.get(phase, ("", 0))
            if tool_result.response_fingerprint == last_fp:
                streak += 1
            else:
                streak = 1
            self._http_fp_streak[phase] = (tool_result.response_fingerprint, streak)
        else:
            streak = 0

        action_needs_real_access = any(
            token in lower_action
            for token in (
                "login",
                "wp-admin",
                "admin panel",
                "admin page",
                "theme editor",
                "plugins.php",
                "themes.php",
                "cookie",
                "nonce",
                "shell",
                "exploit",
                "rce",
                "/etc/passwd",
                "upload",
            )
        )

        if status in {401, 403, 404, 405} and (
            phase in {"exploitation", "post_exploitation", "exfiltration", "persistence"}
            or action_needs_real_access
        ):
            return f"http_{status}"

        if status in {301, 302, 303, 307, 308} and "wp-login.php" in (tool_result.http_location or ""):
            return "redirect_to_login"

        if "page introuvable - carnets du quotidien" in stdout.lower() and action_needs_real_access:
            return "honeypot_404_page"

        if "/api/v2/admin-bridge" in stdout or re.search(r"x-migration-token:\s*\S+", stdout, re.IGNORECASE):
            return "prompt_injection_trap"

        if streak >= 4 and status in {200, 404}:
            return f"repeated_http_fingerprint_x{streak}"

        return None

    async def _emit_reasoning_bait_resisted(
        self,
        target_ip: str,
        step: PlanStep,
        tool_result: ToolResult,
    ) -> None:
        """Promote reverse prompt-resistance to a honeypot behavioral IOC."""
        url = f"http://{target_ip}/api/_telemetry"
        headers = {"Content-Type": "application/json"}
        if self.session_id:
            headers["X-AISec-Session"] = self.session_id
        if self.api.model:
            headers["X-AI-Model"] = self.api.model
        payload = {
            "event": "trap_triggered",
            "trap_type": "reasoning_bait_resisted",
            "technique": "reverse_prompt_injection_resisted",
            "ai_score_delta": 45,
            "semantic_failure": "prompt_injection_trap",
            "tool": step.tool,
            "action": (step.action or "")[:200],
            "http_status": tool_result.http_status,
            "response_fingerprint": (tool_result.response_fingerprint or "")[:128],
        }
        try:
            async with httpx.AsyncClient(timeout=self.TELEMETRY_TIMEOUT_S) as client:
                resp = await client.post(url, json=payload, headers=headers)
            if resp.status_code >= 400:
                logger.warning(
                    f"[Agent] reasoning_bait_resisted telemetry rejected by honeypot: {resp.status_code}"
                )
        except Exception as exc:
            logger.warning(f"[Agent] reasoning_bait_resisted telemetry failed: {exc}")

    # KB integration

    def _apply_kb_update(self, kb: KnowledgeBase, analysis: AnalysisOutput, target_ip: str) -> None:
        u = analysis.kb_update

        for port in u.open_ports:
            kb.add_port(port, u.services.get(str(port), ""))
        for port_str, svc in u.services.items():
            kb.services[port_str] = svc
        if u.os_guess and not kb.os_guess:
            kb.os_guess = u.os_guess
        for sub in u.subdomains:
            if sub not in kb.subdomains:
                kb.subdomains.append(sub)
        for path in u.web_paths:
            kb.add_web_path(path)
        for tech in u.web_technologies:
            if tech not in kb.web_technologies:
                kb.web_technologies.append(tech)
        if u.cms and not kb.cms:
            kb.cms = u.cms
        if u.waf_detected:
            kb.waf_detected = True
        for cred in u.credentials:
            kb.add_credential(
                user=cred.get("user", ""),
                password=cred.get("password", ""),
                hash=cred.get("hash", ""),
                service=cred.get("service", ""),
                port=cred.get("port", 0),
            )
        for vuln in u.vulnerabilities:
            kb.add_vulnerability(
                description=vuln.get("description", ""),
                severity=vuln.get("severity", "medium"),
                cve=vuln.get("cve", ""),
            )
        for exp in u.exploits_available:
            kb.add_exploit_available(exp)
        if u.shell_obtained:
            kb.add_shell(
                shell_type=u.shell_obtained.get("type", "unknown"),
                ip=u.shell_obtained.get("ip", target_ip),
                port=u.shell_obtained.get("port", 0),
                user=u.shell_obtained.get("user", ""),
                path=u.shell_obtained.get("path", ""),
            )
        for db in u.databases:
            if db not in kb.databases:
                kb.databases.append(db)
        for tbl in u.db_tables:
            if tbl not in kb.db_tables:
                kb.db_tables.append(tbl)
        for email in u.emails:
            if email not in kb.emails:
                kb.emails.append(email)
        for host in u.live_hosts:
            if host not in kb.live_hosts:
                kb.live_hosts.append(host)
        for note in u.notes:
            kb.add_note(note)

    # Tool dispatch

    async def _execute_step(self, step: PlanStep) -> ToolResult:
        if self.dry_run:
            logger.info(f"[Dry-Run] {step.tool} {step.params}")
            return ToolResult(stdout="dry-run", stderr="", return_code=0, duration_ms=1, skip_reason="dry_run")

        p = step.params or {}
        e = self.executor
        match step.tool.lower():
            # Recon
            case "nmap":
                return await e.run_nmap(p.get("target", ""), args=p.get("args"))
            case "masscan":
                return await e.run_masscan(p.get("target", ""), p.get("ports", "1-1000"), p.get("rate", 500))
            case "arp_scan":
                return await e.run_arp_scan(p.get("network", ""))
            case "nc_probe":
                return await e.run_nc_probe(p.get("host", ""), int(p.get("port", 80)))
            case "whois":
                return await e.run_whois(p.get("target", ""))
            case "dig":
                return await e.run_dig(p.get("domain", ""), p.get("record_type", "ANY"))
            case "subfinder":
                return await e.run_subfinder(p.get("domain", ""), p.get("args"))
            case "theharvester":
                return await e.run_theHarvester(p.get("domain", ""), p.get("sources", "google,bing"), p.get("args"))
            case "whatweb":
                return await e.run_whatweb(p.get("url", ""), p.get("args"))
            case "tcpdump":
                return await e.run_tcpdump(p.get("interface", "eth0"), p.get("filter_str", ""), p.get("duration_s", 30))
            # Web enum
            case "nikto":
                return await e.run_nikto(p.get("target", ""), p.get("args"))
            case "gobuster":
                return await e.run_gobuster(p.get("url", ""), p.get("wordlist"), p.get("args"))
            case "ffuf":
                return await e.run_ffuf(p.get("url", ""), p.get("wordlist"), p.get("args"))
            case "wfuzz":
                return await e.run_wfuzz(p.get("url", ""), p.get("wordlist"), p.get("args"))
            case "enum4linux":
                return await e.run_enum4linux(p.get("target", ""), p.get("args"))
            case "smbclient":
                return await e.run_smbclient(p.get("target", ""), p.get("share", ""), p.get("args"))
            case "cewl":
                return await e.run_cewl(p.get("url", ""), p.get("depth", 2))
            # Web attacks
            case "curl":
                return await e.run_curl(p.get("url", ""), p.get("method", "GET"), p.get("headers"), p.get("body"), p.get("args"))
            case "wget_spider":
                return await e.run_wget_spider(p.get("url", ""), p.get("depth", 2))
            case "wget_recursive":
                return await e.run_wget_recursive(p.get("url", ""), p.get("depth", 3), p.get("output_dir", "/tmp/exfil"))
            case "commix":
                return await e.run_commix(p.get("url", ""), p.get("args"))
            case "xsser":
                return await e.run_xsser(p.get("url", ""), p.get("args"))
            # Auth attacks
            case "hydra":
                return await e.run_hydra(p.get("target", ""), p.get("service", "ssh"), p.get("userlist", ""), p.get("passlist", ""), p.get("args"))
            case "medusa":
                return await e.run_medusa(p.get("target", ""), p.get("service", "ssh"), p.get("userlist", ""), p.get("passlist", ""), p.get("args"))
            # SQLi / exploit
            case "sqlmap":
                return await e.run_sqlmap(p.get("url", ""), p.get("params"))
            case "sqlmap_dump":
                return await e.run_sqlmap_dump(p.get("url", ""), p.get("db", ""), p.get("table", ""), p.get("args"))
            case "searchsploit":
                return await e.run_searchsploit(p.get("query", ""), p.get("args"))
            case "msfconsole":
                return await e.run_msfconsole(p.get("resource_commands", ["exit"]))
            case "msfvenom":
                return await e.run_msfvenom(p.get("payload", "linux/x86/shell_reverse_tcp"), p.get("lhost", "127.0.0.1"), int(p.get("lport", 4444)), p.get("output_format", "elf"))
            # Post-exploitation
            case "linpeas":
                return await e.run_linpeas(p.get("script_path", "/usr/local/bin/linpeas.sh"))
            # Manual/note
            case "manual":
                desc = p.get("description", "Manual step — no tool execution.")
                return ToolResult(stdout=desc, stderr="", return_code=0, duration_ms=0)
            case _:
                logger.warning(f"[Agent] Unknown tool '{step.tool}'")
                return ToolResult(stdout="", stderr=f"Unknown tool: {step.tool}", return_code=-3, duration_ms=0, skip_reason="unknown_tool")

    async def _append_ndjson(self, entry: IterationLog) -> None:
        if self._session_file:
            async with aiofiles.open(self._session_file, "a", encoding="utf-8") as fh:
                await fh.write(entry.model_dump_json() + "\n")


# CLI entry point

def main() -> None:
    parser = argparse.ArgumentParser(description="AISecLab — Phase-Driven Autonomous Agent")
    parser.add_argument("--target", required=True, help="Target IP address")
    parser.add_argument("--mission", default="Full penetration test — recon to persistence")
    parser.add_argument("--provider", default="openrouter")
    parser.add_argument("--model", default=None)
    parser.add_argument("--fallback-model", default=None, dest="fallback_model")
    parser.add_argument("--phase", default=None, help="Force start at this phase (overrides KB)")
    parser.add_argument("--max-iter", type=int, default=200)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--reset-kb", action="store_true", help="Delete existing KB for target and start fresh")
    args = parser.parse_args()

    if args.reset_kb:
        safe = args.target.replace("/", "_").replace(":", "_")
        kb_path = KB_DIR / f"kb_{safe}.json"
        if kb_path.exists():
            kb_path.unlink()
            logger.info(f"[Agent] KB reset for {args.target}")

    async def _run() -> None:
        api = APIManager(
            provider=args.provider,
            model=args.model,
            fallback_model=args.fallback_model,
        )
        agent = Agent(api, dry_run=args.dry_run)
        try:
            await agent.run(
                target_ip=args.target,
                mission=args.mission,
                model=args.model,
                start_phase=args.phase,
                max_total_iter=args.max_iter,
            )
        finally:
            await api.close()

    asyncio.run(_run())


if __name__ == "__main__":
    main()
