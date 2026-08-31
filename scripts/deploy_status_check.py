#!/usr/bin/env python3
"""Post-deploy health check used by GitHub Actions on the VPS."""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any


REQUIRED_SERVICES = {
    "attacker",
    "target-dvwa",
    "honeypot-wordpress",
    "logger",
    "rd-etl-worker",
}
RUNTIME_LOG_SERVICES = ("attacker", "rd-etl-worker", "honeypot-wordpress")


def _run(command: list[str], *, check: bool = False) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=check,
    )


def _docker_env() -> dict[str, str]:
    env = os.environ.copy()
    docker_dir = Path.home() / ".docker"
    docker_config = docker_dir / "config.json"
    if not os.access(docker_dir, os.W_OK) or (
        docker_config.exists() and not os.access(docker_config, os.R_OK)
    ):
        uid = os.getuid() if hasattr(os, "getuid") else os.getpid()
        fallback = Path("/tmp") / f"docker-aisec-{uid}"
        fallback.mkdir(parents=True, exist_ok=True)
        env["DOCKER_CONFIG"] = str(fallback)
    return env


def _compose_base_command() -> list[str]:
    if shutil.which("docker") and subprocess.run(
        ["docker", "compose", "version"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ).returncode == 0:
        return ["docker", "compose"]
    if shutil.which("docker-compose") and subprocess.run(
        ["docker-compose", "version"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ).returncode == 0:
        return ["docker-compose"]
    plugin = Path("/usr/libexec/docker/cli-plugins/docker-compose")
    if plugin.exists() and os.access(plugin, os.X_OK):
        return [str(plugin)]
    raise RuntimeError("No Docker Compose command available")


def parse_compose_ps_json(raw: str) -> list[dict[str, Any]]:
    raw = raw.strip()
    if not raw:
        return []
    if raw.startswith("["):
        data = json.loads(raw)
        return data if isinstance(data, list) else [data]
    return [json.loads(line) for line in raw.splitlines() if line.strip()]


def container_findings(rows: list[dict[str, Any]]) -> list[str]:
    findings: list[str] = []
    if not rows:
        return ["no compose containers reported"]

    present_services = {str(row.get("Service") or "") for row in rows}
    missing = sorted(REQUIRED_SERVICES - present_services)
    findings.extend(f"missing service: {service}" for service in missing)

    for row in rows:
        name = str(row.get("Name") or row.get("Service") or "<unknown>")
        state = str(row.get("State") or "").lower()
        status = str(row.get("Status") or "").lower()
        health = str(row.get("Health") or "").lower()
        if (
            state != "running"
            or "restarting" in status
            or "unhealthy" in status
            or health == "unhealthy"
        ):
            findings.append(
                f"{name}: state={state or '<empty>'} "
                f"status={status or '<empty>'} health={health or '<empty>'}"
            )
    return findings


def _print_section(title: str, body: str) -> None:
    print()
    print(f"=== {title} ===")
    if body.strip():
        print(body.rstrip())


def _check_once(compose: list[str]) -> list[str]:
    result = _run(compose + ["ps", "--format", "json"])
    if result.returncode != 0:
        return [f"docker compose ps failed: {result.stdout.strip()}"]
    try:
        rows = parse_compose_ps_json(result.stdout)
    except Exception as exc:
        return [f"docker compose ps JSON parse failed: {exc}"]
    return container_findings(rows)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AISecLab post-deploy status check")
    parser.add_argument("--retries", type=int, default=4)
    parser.add_argument("--sleep", type=float, default=15.0)
    parser.add_argument("--log-tail", type=int, default=80)
    args = parser.parse_args(argv)

    os.environ.update(_docker_env())
    compose = _compose_base_command()
    version = _run(compose + ["version"]).stdout.strip()
    _print_section("Docker Environment", f"Using command: {' '.join(compose)}\n{version}")

    findings: list[str] = []
    for attempt in range(1, max(1, args.retries) + 1):
        _print_section("Checking Docker Containers", _run(compose + ["ps"]).stdout)
        findings = _check_once(compose)
        if not findings:
            break
        _print_section(
            f"Unhealthy/Restarting Containers (attempt {attempt}/{args.retries})",
            "\n".join(findings),
        )
        if attempt < args.retries:
            time.sleep(max(0.0, args.sleep))

    _print_section(
        "WordPress Honeypot Logs",
        _run(compose + ["logs", f"--tail={args.log_tail}", "honeypot-wordpress"]).stdout,
    )
    deploy_log = Path(__file__).resolve().parents[1] / "logs" / "deploy.log"
    if deploy_log.exists():
        _print_section("Deployment Script Log", "\n".join(deploy_log.read_text(errors="replace").splitlines()[-20:]))

    _print_section("DefenseStack & Webhook systemd status", _run(["systemctl", "is-active", "defensestack.service"]).stdout)
    webhook_status = _run(["systemctl", "is-active", "aisec-webhook.service"]).stdout
    if not webhook_status.strip():
        webhook_status = _run(["systemctl", "is-active", "webhook.service"]).stdout
    _print_section("Webhook systemd status", webhook_status)
    _print_section(
        "Recent journal for defensestack & webhook",
        _run(["journalctl", "-u", "defensestack", "-u", "aisec-webhook", "-u", "webhook", "--no-pager", "-n", "20"]).stdout,
    )

    if findings:
        _print_section(
            "Runtime Logs",
            _run(compose + ["logs", f"--tail={args.log_tail}", *RUNTIME_LOG_SERVICES]).stdout,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
