"""Guards on which secrets each container is allowed to see.

The honeypot is fronted by Caddy on :80 and is deliberately built to look
vulnerable, so everything readable from inside it must be treated as public.
It used to inherit `env_file: .env`, which handed it DS_SECRET_KEY (enough on
its own to mint an authenticated SIEM cookie, since Starlette signs sessions
instead of encrypting them), DS_ADMIN_HASH, every provider API key and both
Discord webhooks. These tests pin the allowlist that replaced it.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
COMPOSE_FILE = REPO_ROOT / "docker-compose.yml"
OVERRIDE_FILE = REPO_ROOT / "docker-compose.override.yml"

# The override is a local operational file, excluded from the public release;
# these tests read it, so skip them in a clone that does not carry it.
pytestmark = pytest.mark.skipif(
    not OVERRIDE_FILE.exists(),
    reason="docker-compose.override.yml is absent (a public clone)",
)
HONEYPOT_APP = REPO_ROOT / "docker" / "honeypot-wordpress" / "app.py"

HONEYPOT_SERVICE = "honeypot-wordpress"
# Containers that reach the internet with an attacker-controlled peer on the
# other end, so a shell inside them must not expose the SIEM control plane.
INTERNET_FACING_SERVICES = (HONEYPOT_SERVICE,)
# Services that keep env_file for the sake of the R&D pipeline and therefore
# must neutralise the SIEM credentials explicitly.
RD_SERVICES = ("attacker", "rd-etl-worker")

SECRETISH = re.compile(r"SECRET|HASH|API_KEY|TOKEN|WEBHOOK")
SIEM_CREDENTIALS = ("DS_SECRET_KEY", "DS_ADMIN_HASH")


def _load(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def _service(name: str) -> dict:
    """Return the compose definition of a service, base file merged with override."""
    merged: dict = {}
    for path in (COMPOSE_FILE, OVERRIDE_FILE):
        block = _load(path).get("services", {}).get(name)
        if not block:
            continue
        for key, value in block.items():
            if key == "environment":
                current = _environment(merged)
                current.update(_normalise_environment(value))
                merged["environment"] = current
            else:
                merged[key] = value
    assert merged, f"service {name!r} not found in the compose files"
    return merged


def _normalise_environment(raw) -> dict[str, str | None]:
    """Accept both compose forms; None marks a key resolved from the host shell."""
    if raw is None:
        return {}
    if isinstance(raw, dict):
        return {str(k): None if v is None else str(v) for k, v in raw.items()}
    env: dict[str, str | None] = {}
    for entry in raw:
        key, sep, value = str(entry).partition("=")
        env[key] = value if sep else None
    return env


def _environment(service: dict) -> dict[str, str | None]:
    value = service.get("environment")
    return dict(value) if isinstance(value, dict) else _normalise_environment(value)


def _raw_service_block(path: Path, name: str) -> str:
    """Return the raw YAML lines of one service, indentation-delimited."""
    lines = path.read_text(encoding="utf-8").splitlines()
    start = None
    for index, line in enumerate(lines):
        if re.match(rf"^\s{{2}}{re.escape(name)}:\s*$", line):
            start = index
            break
    assert start is not None, f"service {name!r} not found in {path.name}"
    block = [lines[start]]
    for line in lines[start + 1:]:
        if line.strip() and not line.startswith("   ") and not line.startswith("\t"):
            break
        block.append(line)
    return "\n".join(block)


def _honeypot_env_reads() -> set[str]:
    source = HONEYPOT_APP.read_text(encoding="utf-8")
    return set(re.findall(r"os\.getenv\(\s*[\"']([A-Z0-9_]+)[\"']", source))


def test_honeypot_declares_no_env_file():
    """`env_file: .env` on the exposed honeypot leaks the whole secret surface."""
    assert "env_file" not in _service(HONEYPOT_SERVICE), (
        "honeypot-wordpress must not use env_file: it is internet-facing, and "
        ".env carries DS_SECRET_KEY / DS_ADMIN_HASH / provider keys / webhooks"
    )
    # Second, text-level check: it also fires if the key is reintroduced under
    # a service that YAML would merge away, and it does not depend on PyYAML.
    for path in (COMPOSE_FILE, OVERRIDE_FILE):
        if HONEYPOT_SERVICE not in path.read_text(encoding="utf-8"):
            continue
        block = _raw_service_block(path, HONEYPOT_SERVICE)
        assert not re.search(r"^\s*env_file\s*:", block, re.MULTILINE), (
            f"env_file reintroduced on {HONEYPOT_SERVICE} in {path.name}"
        )


def test_honeypot_environment_carries_no_secret_but_its_own():
    env = _environment(_service(HONEYPOT_SERVICE))
    leaked = sorted(key for key in env if SECRETISH.search(key))
    assert leaked == ["HONEYPOT_SESSION_SECRET"], (
        "the exposed honeypot must receive exactly one secret-shaped variable, "
        f"its own HONEYPOT_SESSION_SECRET; got {leaked}"
    )


def test_honeypot_environment_matches_what_the_app_reads():
    """Exactly the app's own variables, minus the DS_SECRET_KEY fallback."""
    expected = _honeypot_env_reads() - {"DS_SECRET_KEY"}
    declared = set(_environment(_service(HONEYPOT_SERVICE)))
    assert declared == expected, (
        "docker-compose.yml and docker/honeypot-wordpress/app.py disagree: "
        f"missing={sorted(expected - declared)} extra={sorted(declared - expected)}"
    )


def test_honeypot_session_secret_fails_the_compose_run_when_unset():
    """`:?` beats a silent empty value, which the app would reject at import."""
    env = _environment(_service(HONEYPOT_SERVICE))
    assert "HONEYPOT_SESSION_SECRET" in env, (
        "the honeypot must be given its own session secret explicitly; without "
        "it the container falls back to DS_SECRET_KEY or refuses to start"
    )
    value = env["HONEYPOT_SESSION_SECRET"]
    assert value is not None and value.startswith("${HONEYPOT_SESSION_SECRET:?"), (
        "HONEYPOT_SESSION_SECRET must use the ${VAR:?message} form so a missing "
        f"value aborts compose with an explicit message, got {value!r}"
    )


def test_honeypot_environment_is_interpolated_never_literal():
    env = _environment(_service(HONEYPOT_SERVICE))
    assert env, "the honeypot needs an explicit environment allowlist"
    for key, value in env.items():
        assert value is not None and value.startswith("${"), (
            f"{key} must come from the host .env by interpolation, got {value!r}"
        )


def test_internet_facing_services_never_receive_siem_credentials():
    """Covers the honeypot plus anything that publishes a port from now on."""
    reachable = set(INTERNET_FACING_SERVICES)
    for path in (COMPOSE_FILE, OVERRIDE_FILE):
        for name, service in (_load(path).get("services") or {}).items():
            if service.get("ports"):
                reachable.add(name)
    for name in sorted(reachable):
        service = _service(name)
        assert "env_file" not in service, f"{name} must not inherit env_file"
        env = _environment(service)
        for credential in SIEM_CREDENTIALS:
            assert credential not in env, f"{name} must not receive {credential}"


def test_rd_services_blank_out_the_siem_credentials():
    """These keep env_file, so the credentials must be overridden to empty."""
    for name in RD_SERVICES:
        env = _environment(_service(name))
        for credential in SIEM_CREDENTIALS:
            assert env.get(credential, "unset") == "", (
                f"{name} must override {credential} with an empty value; a "
                "missing or null entry lets env_file (or the deploy shell, "
                "which exports DS_SECRET_KEY) put the real secret back"
            )
