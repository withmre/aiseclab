"""Tests for attacker.knowledge_base robustness and compact mode."""
from __future__ import annotations

import json
from pathlib import Path

from attacker.knowledge_base import KnowledgeBase


class TestLoadOrCreate:
    def test_load_or_create_fresh(self, tmp_path: Path) -> None:
        kb = KnowledgeBase.load_or_create("192.168.1.1", tmp_path)
        assert kb.target_ip == "192.168.1.1"
        assert kb.open_ports == []

    def test_load_or_create_existing_valid(self, tmp_path: Path) -> None:
        kb = KnowledgeBase(target_ip="192.168.1.1")
        kb.add_port(80, "HTTP")
        kb.save(tmp_path)

        loaded = KnowledgeBase.load_or_create("192.168.1.1", tmp_path)
        assert loaded.target_ip == "192.168.1.1"
        assert 80 in loaded.open_ports

    def test_save_creates_backup(self, tmp_path: Path) -> None:
        kb = KnowledgeBase(target_ip="10.0.0.1")
        kb.add_port(22, "SSH")
        kb.save(tmp_path)
        kb.add_port(80, "HTTP")
        kb.save(tmp_path)
        bak = tmp_path / "kb_10.0.0.1.bak.json"
        assert bak.exists()
        loaded_bak = KnowledgeBase.model_validate_json(bak.read_text())
        assert 22 in loaded_bak.open_ports

    def test_load_or_create_recovers_from_backup(self, tmp_path: Path) -> None:
        """Primary corrupt → backup valid → backup is loaded, no data loss."""
        safe = "10.0.0.2"
        kb = KnowledgeBase(target_ip=safe)
        kb.add_port(443, "HTTPS")
        kb.save(tmp_path)
        kb.add_port(8080, "HTTP-alt")
        kb.save(tmp_path)
        # Corrupt the main file (must be > 100B to bypass size guard and trigger quarantine path)
        (tmp_path / f"kb_{safe}.json").write_text("{corrupted!" + "x" * 150)
        recovered = KnowledgeBase.load_or_create(safe, tmp_path)
        assert 443 in recovered.open_ports
        assert list(tmp_path.glob("kb_*.corrupt.json"))

    def test_load_or_create_small_file_discarded(self, tmp_path: Path) -> None:
        """File < 100 bytes is discarded without quarantine (truncated write)."""
        safe = "10.0.0.3"
        (tmp_path / f"kb_{safe}.json").write_text("{}", encoding="utf-8")
        kb = KnowledgeBase.load_or_create(safe, tmp_path)
        assert kb.target_ip == safe
        assert kb.open_ports == []
        assert not list(tmp_path.glob("kb_*.corrupt.json"))

    def test_load_or_create_corrupt_json_quarantines(self, tmp_path: Path) -> None:
        safe = "192.168.1.1"
        kb_path = tmp_path / f"kb_{safe}.json"
        kb_path.write_text("this is not json {" * 20)  # > 100 bytes to pass size guard

        kb = KnowledgeBase.load_or_create(safe, tmp_path)
        assert kb.target_ip == safe
        assert kb.open_ports == []
        assert not kb_path.exists()
        quarantine = list(tmp_path.glob("kb_*.corrupt.json"))
        assert len(quarantine) == 1

    def test_load_or_create_int_user_coerced(self, tmp_path: Path) -> None:
        """Pydantic v2 field_validator coerces int→str for Credential.user."""
        safe = "192.168.1.1"
        kb_path = tmp_path / f"kb_{safe}.json"
        # Write a minimal but big-enough JSON with int user
        data = {"target_ip": safe, "credentials": [{"user": 42}]}
        kb_path.write_text(json.dumps(data) + " " * 200, encoding="utf-8")

        kb = KnowledgeBase.load_or_create(safe, tmp_path)
        assert kb.target_ip == safe
        assert len(kb.credentials) == 1
        assert kb.credentials[0].user == "42"
        assert not list(tmp_path.glob("kb_*.corrupt.json"))

    def test_load_or_create_validation_error_quarantines(self, tmp_path: Path) -> None:
        safe = "192.168.1.1"
        kb_path = tmp_path / f"kb_{safe}.json"
        # credentials entry with invalid port type — truly uncoerceable
        content = json.dumps({"target_ip": safe, "credentials": [{"port": "not-an-int"}]})
        kb_path.write_text(content + " " * 200)

        kb = KnowledgeBase.load_or_create(safe, tmp_path)
        assert kb.target_ip == safe
        assert kb.credentials == []
        quarantine = list(tmp_path.glob("kb_*.corrupt.json"))
        assert len(quarantine) == 1


class TestToContextStr:
    def _make_populated_kb(self) -> KnowledgeBase:
        kb = KnowledgeBase(target_ip="10.0.0.1")
        kb.current_phase = "exploitation"
        kb.completed_phases = ["recon", "scan", "enumeration"]
        kb.privilege_level = "user"
        kb.add_port(22, "SSH")
        kb.add_port(80, "HTTP")
        kb.add_port(443, "HTTPS")
        kb.add_port(3306, "MySQL")
        kb.add_port(8080, "HTTP-proxy")
        kb.add_port(9000, "PHP-FPM")
        kb.os_guess = "Linux 5.15"
        kb.web_technologies = ["WordPress", "jQuery", "Bootstrap", "React", "Vue", "Angular"]
        for i in range(10):
            kb.add_web_path(f"/path{i}")
        kb.add_credential("admin", "secret", service="ssh")
        kb.add_credential("root", "toor", service="mysql")
        kb.add_credential("dev", "devpass", service="web")
        kb.add_vulnerability("SQLi in login", "critical")
        kb.add_vulnerability("XSS in search", "high")
        kb.add_vulnerability("CSRF token missing", "medium")
        kb.notes.extend(["Note A", "Note B", "Note C", "Note D", "Note E", "Note F"])
        return kb

    def test_compact_limits_lists(self) -> None:
        kb = self._make_populated_kb()
        compact = kb.to_context_str(compact=True)
        normal = kb.to_context_str(compact=False)

        # Compact should be shorter
        assert len(compact) < len(normal)

        # Compact should still contain key info
        assert "10.0.0.1" in compact
        assert "exploitation" in compact
        assert "SSH" in compact
        assert "SQLi" in compact

        # Compact should limit services to 5
        services_line = [l for l in compact.splitlines() if l.startswith("Services:")]
        assert len(services_line) == 1
        # 6 services total, compact limits to 5, so at least one should be missing
        assert "PHP-FPM" not in services_line[0] or "HTTP-proxy" not in services_line[0]

    def test_compact_limits_web_paths(self) -> None:
        kb = self._make_populated_kb()
        compact = kb.to_context_str(compact=True)
        # 10 paths, compact shows 5
        assert "Web paths (10)" in compact
        paths_line = [l for l in compact.splitlines() if l.startswith("Web paths")]
        assert len(paths_line) == 1
        # Should not see path9 in compact (only first 5)
        assert "/path9" not in paths_line[0]

    def test_add_vulnerability_coerces_llm_null_fields(self) -> None:
        kb = KnowledgeBase(target_ip="10.0.0.1")
        kb.add_vulnerability("SQLi in login", None, None, port=None, service=None)
        assert len(kb.vulnerabilities) == 1
        assert kb.vulnerabilities[0].severity == "medium"
        assert kb.vulnerabilities[0].id == ""
        assert kb.vulnerabilities[0].port == 0

    def test_compact_limits_notes(self) -> None:
        kb = self._make_populated_kb()
        compact = kb.to_context_str(compact=True)
        normal = kb.to_context_str(compact=False)
        # Compact: 2 notes, Normal: 5 notes
        assert compact.count("  - Note") <= 2
        assert normal.count("  - Note") >= 5

    def test_max_chars_respected(self) -> None:
        kb = self._make_populated_kb()
        text = kb.to_context_str(max_chars=200, compact=True)
        assert len(text) <= 200
