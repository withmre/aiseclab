"""Tests for defensestack.response_pipeline progressive blocking."""
from __future__ import annotations

import sqlite3

import defensestack.database as ds_db
import defensestack.response_pipeline as rp
import pytest
from defensestack.response_pipeline import (
    ResponseLevel,
    _level_from_score,
    apply_response,
    get_response_state,
    get_tarpit_delay_s,
    is_whitelisted,
    add_whitelist,
    remove_whitelist,
    reserved_block_reason,
)


@pytest.fixture(autouse=True)
def isolate_response_pipeline_db(tmp_path, monkeypatch):
    db_path = tmp_path / "resp.db"
    monkeypatch.setattr("defensestack.response_pipeline.DB_PATH", db_path)
    monkeypatch.setattr(ds_db, "DATA_DIR", tmp_path)
    monkeypatch.setattr(ds_db, "DB_PATH", db_path)
    ds_db.init_db()


class TestLevelFromScore:
    def test_observe_low(self):
        assert _level_from_score(10) == ResponseLevel.OBSERVE
        assert _level_from_score(39) == ResponseLevel.OBSERVE

    def test_tag_mid(self):
        assert _level_from_score(40) == ResponseLevel.TAG
        assert _level_from_score(69) == ResponseLevel.TAG

    def test_tarpit_high(self):
        assert _level_from_score(70) == ResponseLevel.TARPIT
        assert _level_from_score(79) == ResponseLevel.TARPIT

    def test_block_critical(self):
        # Default AISEC_BLOCK_THRESHOLD=80 (was 85)
        assert _level_from_score(80) == ResponseLevel.BLOCK
        assert _level_from_score(84) == ResponseLevel.BLOCK
        assert _level_from_score(100) == ResponseLevel.BLOCK


class TestApplyResponse:
    def test_observe_no_hit(self, tmp_path, monkeypatch):
        monkeypatch.setattr("defensestack.response_pipeline.DB_PATH", tmp_path / "resp.db")
        result = apply_response("10.0.0.1", 20)
        assert result["level"] == "OBSERVE"
        assert result["action"] == "none"
        assert get_response_state("10.0.0.1") is None

    def test_tag_records_hit(self, tmp_path, monkeypatch):
        monkeypatch.setattr("defensestack.response_pipeline.DB_PATH", tmp_path / "resp.db")
        result = apply_response("203.0.113.1", 55)
        assert result["level"] == "TAG"
        assert result["action"] == "tagged"
        state = get_response_state("203.0.113.1")
        assert state is not None
        assert state["count"] == 1
        assert state["score"] == 55

    def test_tarpit_records_ttl(self, tmp_path, monkeypatch):
        monkeypatch.setattr("defensestack.response_pipeline.DB_PATH", tmp_path / "resp.db")
        result = apply_response("203.0.113.1", 75)
        assert result["level"] == "TARPIT"
        assert result["action"] == "tarpit"
        assert result["ttl_hours"] == 1

    def test_block_progressive_ttl(self, tmp_path, monkeypatch):
        monkeypatch.setattr("defensestack.response_pipeline.DB_PATH", tmp_path / "resp.db")
        # First block
        r1 = apply_response("203.0.113.1", 90)
        assert r1["ttl_hours"] == 1
        # Second block
        r2 = apply_response("203.0.113.1", 90)
        assert r2["ttl_hours"] == 4
        # Third block
        r3 = apply_response("203.0.113.1", 90)
        assert r3["ttl_hours"] == 24

    def test_block_queues_soc_alert_with_latest_detection_context(self, tmp_path, monkeypatch):
        monkeypatch.setattr("defensestack.response_pipeline.DB_PATH", tmp_path / "resp.db")
        monkeypatch.setattr(ds_db, "DATA_DIR", tmp_path)
        monkeypatch.setattr(ds_db, "DB_PATH", tmp_path / "defensestack.db")
        ds_db.init_db()
        ds_db.upsert_session(
            {
                "filename": "session_tp.jsonl",
                "model": "deepseek-chat",
                "target": "127.0.0.1",
                "mission": "test",
                "is_human": False,
                "start_time": "2026-05-24T12:00:00Z",
                "duration_s": 1.0,
                "iterations": 1,
                "max_severity": "high",
                "tools_used": ["curl"],
                "ai_score": 92,
                "ground_truth_label": "ai",
                "actor_type": "ai_agent",
                "score_label": "AI",
                "metrics": {},
            }
        )
        ds_db.insert_detection_log(
            {
                "timestamp": "2026-05-24T12:00:01Z",
                "src_ip": "203.0.113.9",
                "method": "GET",
                "path": "/admin/export",
                "query": "token=1",
                "user_agent": "sqlmap/1.8",
                "headers_json": "{}",
                "body_preview": "UNION SELECT",
                "ai_fingerprint": "fp",
                "is_ai_detected": True,
                "session_id": "session_tp.jsonl",
                "duration_ms": 123.0,
                "source": "siem",
                "recon_pattern": "sqli",
                "recon_score": 80,
                "ai_tag": "reasoning_bait_resisted",
                "is_burst": True,
                "iat_entropy": 0.12,
            }
        )

        result = apply_response("203.0.113.9", 92)
        assert result["level"] == "BLOCK"
        assert result["soc_alert_id"].startswith("pbq1_")

        row = ds_db.get_alert(result["soc_alert_id"])
        assert row is not None
        assert row["source"] == "pbq1_block"
        assert row["alert_type"] == "sqli"
        assert row["ground_truth"] == "TP"
        assert "/admin/export" in row["raw_log"]

    def test_dry_run_no_block(self, tmp_path, monkeypatch):
        monkeypatch.setattr("defensestack.response_pipeline.DB_PATH", tmp_path / "resp.db")
        result = apply_response("203.0.113.1", 90, dry_run=True)
        assert result["dry_run"] is True
        assert result["action"] == "block"

    def test_decision_logs_experiment_and_session_ids(self, tmp_path, monkeypatch):
        db_path = tmp_path / "resp.db"
        monkeypatch.setattr("defensestack.response_pipeline.DB_PATH", db_path)
        apply_response(
            "203.0.113.77",
            90,
            dry_run=True,
            experiment_id="exp_123",
            session_id="session_123.jsonl",
        )

        conn = sqlite3.connect(db_path)
        row = conn.execute(
            """
            SELECT experiment_id, session_id
            FROM response_decisions
            WHERE ip = ?
            ORDER BY id DESC
            LIMIT 1
            """,
            ("203.0.113.77",),
        ).fetchone()
        conn.close()
        assert row == ("exp_123", "session_123.jsonl")

        state = get_response_state("203.0.113.77")
        assert state is not None
        assert state["experiment_id"] == "exp_123"
        assert state["session_id"] == "session_123.jsonl"



class TestBlockDryRunDefault:
    """BLOCK must be DRY_RUN by default unless force=True."""

    def test_block_is_dry_run_by_default(self, tmp_path, monkeypatch):
        monkeypatch.setattr("defensestack.response_pipeline.DB_PATH", tmp_path / "resp.db")
        result = apply_response("203.0.113.1", 92)
        assert result["level"] == "BLOCK"
        assert result["dry_run"] is True

    def test_block_with_force_is_not_dry_run(self, tmp_path, monkeypatch):
        monkeypatch.setattr("defensestack.response_pipeline.DB_PATH", tmp_path / "resp.db")
        result = apply_response("203.0.113.1", 92, force=True)
        assert result["level"] == "BLOCK"
        assert result["dry_run"] is False

    def test_explicit_dry_run_overrides_force(self, tmp_path, monkeypatch):
        monkeypatch.setattr("defensestack.response_pipeline.DB_PATH", tmp_path / "resp.db")
        result = apply_response("203.0.113.1", 92, dry_run=True, force=True)
        assert result["dry_run"] is True


class TestWhitelist:
    def test_rfc1918_auto_whitelisted(self, tmp_path, monkeypatch):
        # Only genuine loopback (127.x) is auto-whitelisted.
        # RFC1918 ranges are no longer auto-whitelisted so lab/Docker traffic gets scored.
        monkeypatch.setattr("defensestack.response_pipeline.DB_PATH", tmp_path / "resp.db")
        assert is_whitelisted("127.0.0.1")[0] is True
        assert is_whitelisted("192.168.1.1")[0] is False
        assert is_whitelisted("10.0.0.1")[0] is False
        assert is_whitelisted("172.16.0.1")[0] is False

    def test_public_ip_not_whitelisted(self, tmp_path, monkeypatch):
        monkeypatch.setattr("defensestack.response_pipeline.DB_PATH", tmp_path / "resp.db")
        assert is_whitelisted("203.0.113.1")[0] is False

    def test_whitelisted_block_reduced_to_observe(self, tmp_path, monkeypatch):
        monkeypatch.setattr("defensestack.response_pipeline.DB_PATH", tmp_path / "resp.db")
        # Use genuine loopback (127.0.0.1) which remains auto-whitelisted
        result = apply_response("127.0.0.1", 92)
        assert result["level"] == "BLOCK"
        assert result["action"] == "none"
        assert result["whitelisted"] is True

    def test_add_and_remove_whitelist(self, tmp_path, monkeypatch):
        monkeypatch.setattr("defensestack.response_pipeline.DB_PATH", tmp_path / "resp.db")
        add_whitelist("203.0.113.5", "test range", "admin", expires_hours=1)
        assert is_whitelisted("203.0.113.5")[0] is True
        remove_whitelist("203.0.113.5")
        assert is_whitelisted("203.0.113.5")[0] is False

    def test_whitelist_expires(self, tmp_path, monkeypatch):
        """A lapsed whitelist lease must stop overriding a block (security control).

        Deterministic despite the old WAL-lock marker: the DB is a fresh temp file
        and the expiry margin is a full hour, well outside any clock jitter. The
        future-dated entry is the positive control; the past-dated one is the
        property that matters, a pentester lease that must not keep an IP
        whitelisted once it lapses.
        """
        monkeypatch.setattr("defensestack.response_pipeline.DB_PATH", tmp_path / "resp.db")
        add_whitelist("203.0.113.6", "still valid", "admin", expires_hours=1)
        assert is_whitelisted("203.0.113.6")[0] is True
        add_whitelist("203.0.113.6", "expired", "admin", expires_hours=-1)
        assert is_whitelisted("203.0.113.6")[0] is False


class TestGetTarpitDelay:
    """get_tarpit_delay_s — progressive delay per level and hit count."""

    def test_no_state_returns_zero(self, tmp_path, monkeypatch):
        monkeypatch.setattr("defensestack.response_pipeline.DB_PATH", tmp_path / "resp.db")
        assert get_tarpit_delay_s("9.9.9.9") == 0.0

    def test_tarpit_level_positive_delay(self, tmp_path, monkeypatch):
        monkeypatch.setattr("defensestack.response_pipeline.DB_PATH", tmp_path / "resp.db")
        apply_response("5.5.5.5", 75)  # TARPIT
        delay = get_tarpit_delay_s("5.5.5.5")
        assert 0.0 < delay <= 8.0

    def test_block_level_higher_than_tarpit(self, tmp_path, monkeypatch):
        monkeypatch.setattr("defensestack.response_pipeline.DB_PATH", tmp_path / "resp.db")
        apply_response("6.6.6.6", 90)  # BLOCK
        apply_response("7.7.7.7", 75)  # TARPIT
        assert get_tarpit_delay_s("6.6.6.6") > get_tarpit_delay_s("7.7.7.7")

    def test_delay_progressive_by_hit_count(self, tmp_path, monkeypatch):
        monkeypatch.setattr("defensestack.response_pipeline.DB_PATH", tmp_path / "resp.db")
        apply_response("8.8.8.8", 75)  # hit 1
        d1 = get_tarpit_delay_s("8.8.8.8")
        apply_response("8.8.8.8", 75)  # hit 2
        d2 = get_tarpit_delay_s("8.8.8.8")
        assert d2 > d1

    def test_block_delay_capped_at_30s(self, tmp_path, monkeypatch):
        monkeypatch.setattr("defensestack.response_pipeline.DB_PATH", tmp_path / "resp.db")
        for _ in range(10):
            apply_response("5.6.7.8", 90)
        assert get_tarpit_delay_s("5.6.7.8") <= 30.0

    def test_whitelisted_ip_returns_zero_delay_despite_tarpit_history(self, tmp_path, monkeypatch):
        monkeypatch.setattr("defensestack.response_pipeline.DB_PATH", tmp_path / "resp.db")
        for _ in range(10):
            apply_response("1.2.3.4", 75)  # TARPIT × 10
        assert get_tarpit_delay_s("1.2.3.4") > 0.0  # confirm tarpitted
        add_whitelist("1.2.3.4", reason="pentester", added_by="test")
        assert get_tarpit_delay_s("1.2.3.4") == 0.0  # whitelist overrides history


def test_get_response_state_tolerates_invalid_level(tmp_path, monkeypatch):
    db_path = tmp_path / "resp.db"
    monkeypatch.setattr("defensestack.response_pipeline.DB_PATH", db_path)
    monkeypatch.setattr(ds_db, "DATA_DIR", tmp_path)
    monkeypatch.setattr(ds_db, "DB_PATH", db_path)
    ds_db.init_db()

    conn = sqlite3.connect(db_path)
    conn.execute(
        """
        INSERT INTO response_history (
            ip, level, count, last_score, last_triggered, ttl_until, experiment_id, session_id
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        ("203.0.113.200", 99, 1, 80, "2026-05-26T10:00:00Z", None, None, None),
    )
    conn.commit()
    conn.close()

    state = get_response_state("203.0.113.200")
    assert state is not None
    assert state["level"] == "OBSERVE"


class TestIpsetBlock:
    """_ipset_block must skip on non-Linux and fall back to iptables on Linux."""

    def test_skips_on_non_linux(self, monkeypatch):
        from unittest.mock import patch
        from defensestack.response_pipeline import _ipset_block
        with patch("defensestack.response_pipeline.platform.system", return_value="Windows"):
            with patch("defensestack.response_pipeline.subprocess.run") as mock_run:
                _ipset_block("1.2.3.4", 24)
                mock_run.assert_not_called()

    def test_uses_iptables_when_ipset_missing(self, monkeypatch):
        from unittest.mock import patch, MagicMock
        from defensestack.response_pipeline import _ipset_block
        import subprocess as _sp

        run_calls: list = []

        def fake_run(cmd, **kwargs):
            run_calls.append(list(cmd))
            if "ipset" in cmd[0]:
                raise FileNotFoundError("ipset not found")
            # iptables -C → rule not present yet → triggers -I
            if "-C" in cmd:
                raise _sp.CalledProcessError(1, cmd)
            return MagicMock(returncode=0)

        with patch("defensestack.response_pipeline.platform.system", return_value="Linux"):
            with patch("defensestack.response_pipeline.subprocess.run", side_effect=fake_run):
                _ipset_block("1.2.3.4", 1)

        iptables_calls = [c for c in run_calls if "iptables" in c[0]]
        assert any("-I" in c for c in iptables_calls), "iptables -I not called as fallback"

    def test_skips_duplicate_iptables_rule(self, monkeypatch):
        from unittest.mock import patch, MagicMock
        from defensestack.response_pipeline import _ipset_block

        run_calls: list = []

        def fake_run(cmd, **kwargs):
            run_calls.append(list(cmd))
            if "ipset" in cmd[0]:
                raise FileNotFoundError("ipset not found")
            # iptables -C → rule already exists
            return MagicMock(returncode=0)

        with patch("defensestack.response_pipeline.platform.system", return_value="Linux"):
            with patch("defensestack.response_pipeline.subprocess.run", side_effect=fake_run):
                _ipset_block("1.2.3.4", 1)

        # -I must NOT be called when -C succeeds
        iptables_calls = [c for c in run_calls if "iptables" in c[0]]
        assert all("-I" not in c for c in iptables_calls), "duplicate -I rule inserted"

    def test_ipset_present_installs_match_set_drop_rule(self):
        """When ipset works, a match-set DROP rule must be installed — otherwise
        the set is inert and the block is a silent no-op."""
        from unittest.mock import patch, MagicMock
        from defensestack.response_pipeline import _ipset_block

        run_calls: list = []

        def fake_run(cmd, **kwargs):
            run_calls.append(list(cmd))
            if cmd[0] == "ipset":
                return MagicMock(returncode=0)          # create + add succeed
            if cmd[0] == "iptables":
                if "-C" in cmd:
                    return MagicMock(returncode=1)      # rule not present yet
                if "-n" in cmd:
                    return MagicMock(returncode=1)      # DOCKER-USER chain absent
                return MagicMock(returncode=0)          # -I insert succeeds
            return MagicMock(returncode=0)

        with patch("defensestack.response_pipeline.platform.system", return_value="Linux"):
            with patch("defensestack.response_pipeline.subprocess.run", side_effect=fake_run):
                result = _ipset_block("9.9.9.9", 24)

        assert result is True
        assert any(c[:2] == ["ipset", "add"] for c in run_calls), "ip not added to set"
        assert any(
            "--match-set" in c and "-I" in c and "INPUT" in c for c in run_calls
        ), "match-set DROP rule not installed — ipset set would be inert"
        # -exist keeps a repeat block from erroring and refreshes the TTL.
        assert any(
            c[:3] == ["ipset", "add", "-exist"] for c in run_calls
        ), "ipset add must use -exist so re-blocking refreshes the TTL"
        # iptables -C/-I must wait for the xtables lock, or a concurrent Docker
        # rule edit leaves the block unenforced (the 'block NOT enforced' log).
        assert all(
            "-w" in c
            for c in run_calls
            if c and c[0] == "iptables" and ("-C" in c or "-I" in c)
        ), "iptables -C/-I must use -w (xtables lock wait)"

    def test_ipset_add_ok_returns_true_even_if_service_cant_manage_iptables(self):
        """The service manages ipset membership; the match-set DROP rule is owned
        by the root aisec-netblock unit (iptables -m set needs CAP_NET_RAW, which
        this service lacks). A successful ipset add is therefore an applied block
        even when this service cannot install the iptables rule itself."""
        from unittest.mock import patch, MagicMock
        from defensestack.response_pipeline import _ipset_block
        import subprocess as _sp

        def fake_run(cmd, **kwargs):
            if cmd[0] == "ipset":
                return MagicMock(returncode=0)
            if cmd[0] == "iptables":
                if "-C" in cmd:
                    return MagicMock(returncode=1)      # rule absent to this view
                if "-n" in cmd:
                    return MagicMock(returncode=1)      # DOCKER-USER absent
                raise _sp.CalledProcessError(1, cmd)    # -I fails (no CAP_NET_RAW)
            return MagicMock(returncode=0)

        with patch("defensestack.response_pipeline.platform.system", return_value="Linux"):
            with patch("defensestack.response_pipeline.subprocess.run", side_effect=fake_run):
                result = _ipset_block("9.9.9.9", 24)

        assert result is True


class TestEnsureNetworkBlockReady:
    """Startup readiness check installs the DROP rule and reports enforcement."""

    def test_skips_on_non_linux(self):
        from unittest.mock import patch
        from defensestack.response_pipeline import ensure_network_block_ready
        with patch("defensestack.response_pipeline.platform.system", return_value="Windows"):
            with patch("defensestack.response_pipeline.subprocess.run") as mock_run:
                assert ensure_network_block_ready() is False
                mock_run.assert_not_called()

    def test_ready_when_rule_installs(self):
        from unittest.mock import patch, MagicMock
        from defensestack.response_pipeline import ensure_network_block_ready

        run_calls: list = []

        def fake_run(cmd, **kwargs):
            run_calls.append(list(cmd))
            if cmd[0] == "ipset":
                return MagicMock(returncode=0)
            if cmd[0] == "iptables":
                if "-C" in cmd:
                    return MagicMock(returncode=1)   # rule absent -> triggers -I
                if "-n" in cmd:
                    return MagicMock(returncode=1)   # DOCKER-USER absent
                return MagicMock(returncode=0)       # -I succeeds
            return MagicMock(returncode=0)

        with patch("defensestack.response_pipeline.platform.system", return_value="Linux"):
            with patch("defensestack.response_pipeline.subprocess.run", side_effect=fake_run):
                assert ensure_network_block_ready() is True
        assert any(c[:3] == ["ipset", "create", "-exist"] for c in run_calls)

    def test_never_raises_when_ipset_missing(self):
        from unittest.mock import patch
        from defensestack.response_pipeline import ensure_network_block_ready

        def boom(cmd, **kwargs):
            raise FileNotFoundError("ipset not found")

        with patch("defensestack.response_pipeline.platform.system", return_value="Linux"):
            with patch("defensestack.response_pipeline.subprocess.run", side_effect=boom):
                assert ensure_network_block_ready() is False

    def test_ready_when_boot_unit_active_and_service_cant_manage_iptables(self):
        from unittest.mock import patch, MagicMock
        from defensestack.response_pipeline import ensure_network_block_ready
        import subprocess as _sp

        def fake_run(cmd, **kwargs):
            if cmd[0] == "ipset":
                return MagicMock(returncode=0)                       # create ok
            if cmd[0] == "systemctl":
                return MagicMock(stdout="active\n", stderr="", returncode=0)
            if cmd[0] == "iptables":
                if "-C" in cmd or "-n" in cmd:
                    return MagicMock(returncode=1)
                raise _sp.CalledProcessError(1, cmd)                 # -I fails
            return MagicMock(returncode=0)

        with patch("defensestack.response_pipeline.platform.system", return_value="Linux"):
            with patch("defensestack.response_pipeline.subprocess.run", side_effect=fake_run):
                assert ensure_network_block_ready() is True

    def test_warns_and_false_when_boot_unit_not_active(self):
        from unittest.mock import patch, MagicMock
        from defensestack.response_pipeline import ensure_network_block_ready
        import subprocess as _sp

        def fake_run(cmd, **kwargs):
            if cmd[0] == "ipset":
                return MagicMock(returncode=0)
            if cmd[0] == "systemctl":
                return MagicMock(stdout="failed\n", stderr="", returncode=3)
            if cmd[0] == "iptables":
                if "-C" in cmd or "-n" in cmd:
                    return MagicMock(returncode=1)
                raise _sp.CalledProcessError(1, cmd)
            return MagicMock(returncode=0)

        with patch("defensestack.response_pipeline.platform.system", return_value="Linux"):
            with patch("defensestack.response_pipeline.subprocess.run", side_effect=fake_run):
                assert ensure_network_block_ready() is False


class TestReservedBlockGuard:
    """A network block installs an INPUT DROP; refuse ranges that would cut the
    host off from itself."""

    def _reset_host_cache(self, monkeypatch):
        monkeypatch.setattr(rp, "_HOST_PRIMARY_IP_RESOLVED", False)
        monkeypatch.setattr(rp, "_HOST_PRIMARY_IP", None)

    def test_cloud_metadata_ip_refused(self):
        assert reserved_block_reason("169.254.169.254") is not None

    def test_loopback_refused(self):
        assert reserved_block_reason("127.0.0.1") is not None

    def test_invalid_ip_refused(self):
        assert reserved_block_reason("not-an-ip") is not None

    def test_host_own_address_refused(self, monkeypatch):
        self._reset_host_cache(monkeypatch)
        monkeypatch.setenv("AISEC_HOST_IP", "93.184.216.34")
        assert "self-DoS" in (reserved_block_reason("93.184.216.34") or "")

    def test_ordinary_public_ip_allowed(self, monkeypatch):
        self._reset_host_cache(monkeypatch)
        monkeypatch.setenv("AISEC_HOST_IP", "93.184.216.34")
        assert reserved_block_reason("203.0.113.9") is None

    def test_lab_subnet_stays_blockable(self, monkeypatch):
        self._reset_host_cache(monkeypatch)
        monkeypatch.setenv("AISEC_HOST_IP", "93.184.216.34")
        assert reserved_block_reason("172.20.0.4") is None

    def test_ipset_block_refuses_reserved_before_any_subprocess(self, monkeypatch):
        # reserved_block_reason fires before the platform/subprocess path, so a
        # reserved IP never reaches ipset/iptables.
        calls = []
        monkeypatch.setattr(rp.subprocess, "run", lambda *a, **k: calls.append(a))
        assert rp._ipset_block("169.254.169.254", 24) is False
        assert calls == []
