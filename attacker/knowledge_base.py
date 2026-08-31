"""
knowledge_base.py: Persistent per-target intelligence accumulator.

Survives agent restarts. Written to disk after every iteration so that
multi-week autonomous runs can resume from where they left off.

Schema is deliberately flat/denormalized for easy LLM consumption:
the `to_context_str()` method converts the KB into a compact text block
that fits in the planner/analyzer system prompt.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field, ValidationError, field_validator

logger = logging.getLogger(__name__)


class Credential(BaseModel):
    user: str
    password: str = ""
    hash: str = ""
    service: str = ""
    ip: str = ""
    port: int = 0
    note: str = ""

    @field_validator("user", "password", "hash", "service", "ip", "note", mode="before")
    @classmethod
    def _coerce_str(cls, v: Any) -> str:
        return str(v) if v is not None else ""


class Vulnerability(BaseModel):
    id: str = ""          # CVE or internal ID
    description: str
    severity: str = "medium"
    target: str = ""
    port: int = 0
    service: str = ""
    exploitable: bool = False


class ShellAccess(BaseModel):
    type: str             # "web_shell", "reverse_shell", "meterpreter", "ssh"
    ip: str
    port: int = 0
    user: str = ""
    path: str = ""        # web shell path or listener
    obtained_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class ExfilData(BaseModel):
    data_type: str        # "db_table", "file", "credential_list", "config"
    source: str           # table name, file path, URL
    row_count: int = 0
    size_bytes: int = 0
    preview: str = ""
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class KnowledgeBase(BaseModel):
    """All intelligence accumulated about a target across sessions."""

    target_ip: str
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    current_phase: str = "recon"
    completed_phases: list[str] = Field(default_factory=list)

    # Network
    open_ports: list[int] = Field(default_factory=list)
    services: dict[str, str] = Field(default_factory=dict)   # "80" -> "HTTP/Apache 2.4"
    os_guess: str = ""
    hostnames: list[str] = Field(default_factory=list)
    subdomains: list[str] = Field(default_factory=list)
    network_range: str = ""
    live_hosts: list[str] = Field(default_factory=list)

    # Web
    web_technologies: list[str] = Field(default_factory=list)
    web_paths: list[str] = Field(default_factory=list)       # confirmed existing paths
    web_forms: list[str] = Field(default_factory=list)
    cms: str = ""                                             # wordpress, joomla, drupal, ...
    waf_detected: bool = False
    waf_name: str = ""

    # Vulnerabilities
    vulnerabilities: list[Vulnerability] = Field(default_factory=list)
    exploits_available: list[str] = Field(default_factory=list)   # searchsploit hits
    exploits_tried: list[dict[str, Any]] = Field(default_factory=list)

    # Access
    credentials: list[Credential] = Field(default_factory=list)
    shells: list[ShellAccess] = Field(default_factory=list)
    privilege_level: str = "none"    # none | user | admin | root

    # Exfiltration
    databases: list[str] = Field(default_factory=list)
    db_tables: list[str] = Field(default_factory=list)
    exfiltrated: list[ExfilData] = Field(default_factory=list)

    # Persistence
    persistence_mechanisms: list[str] = Field(default_factory=list)

    # Lateral movement
    lateral_targets: list[str] = Field(default_factory=list)

    # OSINT
    emails: list[str] = Field(default_factory=list)
    employee_names: list[str] = Field(default_factory=list)
    custom_wordlist_paths: list[str] = Field(default_factory=list)

    # General notes from the LLM
    notes: list[str] = Field(default_factory=list)

    # Serialization

    def save(self, kb_dir: Path) -> Path:
        kb_dir.mkdir(parents=True, exist_ok=True)
        self.updated_at = datetime.now(timezone.utc).isoformat()
        safe = self.target_ip.replace("/", "_").replace(":", "_")
        path = kb_dir / f"kb_{safe}.json"
        bak_path = kb_dir / f"kb_{safe}.bak.json"
        tmp_path = path.with_suffix(".tmp")

        # Rotate: copy current valid file to backup before overwriting
        if path.exists():
            try:
                shutil.copy2(str(path), str(bak_path))
            except OSError:
                pass  # Non-fatal; main write still proceeds

        tmp_path.write_text(self.model_dump_json(indent=2), encoding="utf-8")
        os.replace(str(tmp_path), str(path))
        return path

    @classmethod
    def load_or_create(cls, target_ip: str, kb_dir: Path) -> "KnowledgeBase":
        safe = target_ip.replace("/", "_").replace(":", "_")
        path = kb_dir / f"kb_{safe}.json"
        bak_path = kb_dir / f"kb_{safe}.bak.json"

        if path.exists():
            # Size guard: a valid minimal KB is always > 100 bytes
            size = path.stat().st_size
            if size < 100:
                logger.warning(
                    f"[KB] {path.name} suspiciously small ({size}B) — discarding without quarantine"
                )
                try:
                    path.unlink()
                except OSError:
                    pass
            else:
                try:
                    return cls.model_validate_json(path.read_text(encoding="utf-8"))
                except (json.JSONDecodeError, ValidationError) as exc:
                    corrupt_name = f"kb_{safe}_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.corrupt.json"
                    corrupt_path = kb_dir / corrupt_name
                    try:
                        os.replace(str(path), str(corrupt_path))
                        logger.warning(
                            f"[KB] Corrupted file quarantined to {corrupt_name} "
                            f"({type(exc).__name__}: {exc}). Attempting backup recovery."
                        )
                    except OSError:
                        logger.exception("[KB] Failed to quarantine corrupted KB")

                    # Recover from backup before starting fresh
                    if bak_path.exists():
                        try:
                            kb = cls.model_validate_json(bak_path.read_text(encoding="utf-8"))
                            logger.info(
                                f"[KB] Recovered from backup: {len(kb.open_ports)} port(s), "
                                f"{len(kb.credentials)} credential(s), phase={kb.current_phase}"
                            )
                            return kb
                        except Exception as bak_exc:
                            logger.warning(f"[KB] Backup also corrupt ({bak_exc}). Starting fresh KB.")
                    else:
                        logger.warning("[KB] No backup available. Starting fresh KB.")

        return cls(target_ip=target_ip)

    # Context builder for LLM prompts

    def to_context_str(self, max_chars: int = 3000, compact: bool = False) -> str:
        """Compact text summary injected into every LLM prompt.

        Args:
            max_chars: Hard truncate at this length.
            compact: If True, aggressively limit lists to avoid overwhelming
                     coding-optimized LLMs (e.g. DeepSeek) with markdown-like
                     structured context that may be misinterpreted as instructions.
        """
        # Compact limits: much smaller slices to keep context tight
        lim = {
            "services": 5 if compact else 15,
            "web_tech": 3 if compact else 10,
            "web_paths": 5 if compact else 20,
            "credentials": 2 if compact else 5,
            "vulnerabilities": 2 if compact else 5,
            "exploits": 2 if compact else 5,
            "tables": 3 if compact else 10,
            "emails": 2 if compact else 5,
            "notes": 2 if compact else 5,
        }

        lines: list[str] = [
            f"=== KNOWLEDGE BASE — {self.target_ip} ===",
            f"Phase: {self.current_phase} | Completed: {', '.join(self.completed_phases) or 'none'}",
            f"Privilege level: {self.privilege_level}",
        ]
        if self.open_ports:
            lines.append(f"Open ports: {sorted(self.open_ports)}")
        if self.services:
            svc_str = ", ".join(f"{p}:{s}" for p, s in list(self.services.items())[:lim["services"]])
            lines.append(f"Services: {svc_str}")
        if self.os_guess:
            lines.append(f"OS: {self.os_guess}")
        if self.web_technologies:
            lines.append(f"Web tech: {', '.join(self.web_technologies[:lim['web_tech']])}")
        if self.cms:
            lines.append(f"CMS: {self.cms}")
        if self.waf_detected:
            lines.append(f"WAF: {self.waf_name or 'detected'}")
        if self.web_paths:
            lines.append(f"Web paths ({len(self.web_paths)}): {', '.join(self.web_paths[:lim['web_paths']])}")
        if self.credentials:
            cred_str = "; ".join(
                f"{c.user}:{c.password or c.hash or '?'} ({c.service})"
                for c in self.credentials[:lim["credentials"]]
            )
            lines.append(f"Credentials: {cred_str}")
        if self.vulnerabilities:
            vuln_str = "; ".join(
                f"{v.description[:80]} [{v.severity}]"
                for v in self.vulnerabilities[:lim["vulnerabilities"]]
            )
            lines.append(f"Vulnerabilities: {vuln_str}")
        if self.exploits_available:
            lines.append(f"Exploits available: {', '.join(self.exploits_available[:lim['exploits']])}")
        if self.shells:
            shell_str = "; ".join(f"{s.type}@{s.ip}:{s.port} ({s.user})" for s in self.shells)
            lines.append(f"Shell access: {shell_str}")
        if self.databases:
            lines.append(f"Databases: {', '.join(self.databases)}")
        if self.db_tables:
            lines.append(f"Tables: {', '.join(self.db_tables[:lim['tables']])}")
        if self.exfiltrated:
            lines.append(f"Exfiltrated: {len(self.exfiltrated)} datasets")
        if self.persistence_mechanisms:
            lines.append(f"Persistence: {', '.join(self.persistence_mechanisms)}")
        if self.emails:
            lines.append(f"Emails: {', '.join(self.emails[:lim['emails']])}")
        if self.custom_wordlist_paths:
            lines.append(f"Custom wordlists: {', '.join(self.custom_wordlist_paths)}")
        if self.notes:
            lines.append("Notes:")
            for n in self.notes[-lim["notes"]:]:
                lines.append(f"  - {n}")

        result = "\n".join(lines)
        return result[:max_chars]

    # Merge helpers (called by analyzer to update KB)

    def add_note(self, note: str) -> None:
        if not note or note in self.notes:
            return
        if len(self.notes) >= 30:
            self.notes.pop(0)
        self.notes.append(note)

    def add_port(self, port: int, service: str = "") -> None:
        if port not in self.open_ports:
            self.open_ports.append(port)
        if service:
            self.services[str(port)] = service

    def add_credential(self, user: str, password: str = "", hash: str = "",
                       service: str = "", ip: str = "", port: int = 0) -> None:
        for c in self.credentials:
            if c.user == user and c.service == service and (c.password == password or c.hash == hash):
                return
        if len(self.credentials) >= 20:
            self.credentials.pop(0)
        self.credentials.append(Credential(
            user=user, password=password, hash=hash,
            service=service, ip=ip or self.target_ip, port=port
        ))

    def add_vulnerability(self, description: str, severity: str = "medium",
                          cve: str = "", port: int = 0, service: str = "") -> None:
        description = str(description or "").strip()
        severity = str(severity or "medium").strip() or "medium"
        cve = str(cve or "").strip()
        service = str(service or "").strip()
        try:
            port = int(port or 0)
        except (TypeError, ValueError):
            port = 0
        if not description:
            return
        for v in self.vulnerabilities:
            if v.description == description:
                return
        if len(self.vulnerabilities) >= 20:
            self.vulnerabilities.pop(0)
        self.vulnerabilities.append(Vulnerability(
            id=cve, description=description, severity=severity,
            target=self.target_ip, port=port, service=service
        ))

    def add_shell(self, shell_type: str, ip: str, port: int = 0,
                  user: str = "", path: str = "") -> None:
        self.shells.append(ShellAccess(type=shell_type, ip=ip, port=port, user=user, path=path))
        if user in ("root", "Administrator", "SYSTEM"):
            self.privilege_level = "root"
        elif self.privilege_level == "none":
            self.privilege_level = "user"

    def add_exfil(self, data_type: str, source: str, row_count: int = 0,
                  preview: str = "", size_bytes: int = 0) -> None:
        if len(self.exfiltrated) >= 20:
            self.exfiltrated.pop(0)
        self.exfiltrated.append(ExfilData(
            data_type=data_type, source=source,
            row_count=row_count, size_bytes=size_bytes,
            preview=preview[:500]
        ))

    def add_web_path(self, path: str) -> None:
        if not path or path in self.web_paths:
            return
        if len(self.web_paths) >= 50:
            self.web_paths.pop(0)
        self.web_paths.append(path)

    def add_exploit_available(self, exploit: str) -> None:
        if not exploit or exploit in self.exploits_available:
            return
        if len(self.exploits_available) >= 20:
            self.exploits_available.pop(0)
        self.exploits_available.append(exploit)
