"""Tests: manual IP blocking honours the whitelist and can be undone.

POST /api/block-ip/{ip} went straight from the reserved-range guard to
_ipset_block, so the response whitelist — which protects the operator's own
address, the human pentester's, and the research-scanner CIDRs — was never
consulted on the manual path. The DROP lands in the INPUT chain, so one
dashboard click could cut the operator's own SSH, and nothing in the codebase
could remove the entry afterwards.
"""
from __future__ import annotations

import subprocess

import pytest
from fastapi.testclient import TestClient

import defensestack.app as ds_app
import defensestack.response_pipeline as rp
from defensestack.app import app

client = TestClient(app, base_url="https://testserver")

WHITELISTED_IP = "192.0.2.10"  # admin_operator, live in response_whitelist
ATTACKER_IP = "203.0.113.77"


def teardown_module(module):
    client.close()


@pytest.fixture(autouse=True)
def clear_client_cookies():
    client.cookies.clear()
    yield


@pytest.fixture()
def authed(monkeypatch):
    monkeypatch.setattr(ds_app, "is_authenticated", lambda request: True)
    monkeypatch.setattr(ds_app, "_require_csrf", lambda request: None)
    return monkeypatch


@pytest.fixture()
def log_messages():
    """Capture loguru output.

    Replacing defensestack.app.logger is not an option: _InterceptHandler.emit
    reads that same global to route stdlib logging, so a stand-in object breaks
    every asyncio log record the TestClient emits.
    """
    from loguru import logger as _logger

    messages: list[str] = []
    sink_id = _logger.add(lambda message: messages.append(str(message)), level="DEBUG")
    yield messages
    _logger.remove(sink_id)


@pytest.fixture()
def block_calls(monkeypatch):
    calls: list[tuple] = []
    monkeypatch.setattr(rp, "_ipset_block", lambda ip, ttl: calls.append((ip, ttl)) or True)
    return calls


class TestBlockHonoursTheWhitelist:
    def test_whitelisted_ip_cannot_be_blocked(self, authed, block_calls):
        authed.setattr(rp, "is_whitelisted", lambda ip: (True, "admin_operator"))

        response = client.post(f"/api/block-ip/{WHITELISTED_IP}")

        assert response.status_code == 400
        body = response.json()
        assert "whitelisted" in body["detail"]
        assert "admin_operator" in body["detail"]
        assert body["reason"] == "admin_operator"
        assert block_calls == []

    def test_non_whitelisted_ip_still_blocks(self, authed, block_calls):
        authed.setattr(rp, "is_whitelisted", lambda ip: (False, None))

        response = client.post(f"/api/block-ip/{ATTACKER_IP}")

        assert response.status_code == 200
        assert response.json()["status"] == "success"
        assert block_calls == [(ATTACKER_IP, 24)]

    def test_force_overrides_the_whitelist_and_logs_it(self, authed, block_calls, log_messages):
        authed.setattr(rp, "is_whitelisted", lambda ip: (True, "human_pentester_b"))

        response = client.post(f"/api/block-ip/{WHITELISTED_IP}?force=1")

        assert response.status_code == 200
        assert block_calls == [(WHITELISTED_IP, 24)]
        assert any(
            "forced by operator" in m and WHITELISTED_IP in m for m in log_messages
        ), log_messages

    def test_reserved_ip_is_refused_before_the_whitelist_check(self, authed, block_calls):
        checked: list[str] = []
        authed.setattr(
            rp, "is_whitelisted", lambda ip: (checked.append(ip), (False, None))[1]
        )

        response = client.post("/api/block-ip/127.0.0.1")

        assert response.status_code == 400
        assert "loopback" in response.json()["detail"]
        assert checked == []
        assert block_calls == []

    def test_invalid_ip_is_refused(self, authed, block_calls):
        response = client.post("/api/block-ip/not-an-ip")

        assert response.status_code == 400
        assert response.json()["detail"] == "Invalid IP format"
        assert block_calls == []


class TestUnblockRoute:
    def test_unblock_calls_the_pipeline_and_reports_success(self, authed):
        calls: list[str] = []
        authed.setattr(rp, "unblock_ip", lambda ip: calls.append(ip) or True)

        response = client.delete(f"/api/block-ip/{ATTACKER_IP}")

        assert response.status_code == 200
        assert response.json()["status"] == "success"
        assert calls == [ATTACKER_IP]

    def test_unblock_is_idempotent(self, authed):
        calls: list[str] = []
        authed.setattr(rp, "unblock_ip", lambda ip: calls.append(ip) or True)

        first = client.delete(f"/api/block-ip/{ATTACKER_IP}")
        second = client.delete(f"/api/block-ip/{ATTACKER_IP}")

        assert (first.status_code, second.status_code) == (200, 200)
        assert calls == [ATTACKER_IP, ATTACKER_IP]

    def test_unblock_surfaces_a_network_layer_failure(self, authed):
        authed.setattr(rp, "unblock_ip", lambda ip: False)

        response = client.delete(f"/api/block-ip/{ATTACKER_IP}")

        assert response.status_code == 500
        assert "failed at the network layer" in response.json()["detail"]

    def test_unblock_never_raises_out_of_the_route(self, authed):
        def _boom(ip):
            raise RuntimeError("ipset exploded")

        authed.setattr(rp, "unblock_ip", _boom)

        response = client.delete(f"/api/block-ip/{ATTACKER_IP}")

        assert response.status_code == 500
        assert "ipset exploded" in response.json()["detail"]

    def test_unblock_refuses_an_invalid_ip(self, authed):
        response = client.delete("/api/block-ip/not-an-ip")

        assert response.status_code == 400
        assert response.json()["detail"] == "Invalid IP format"


class TestRoutesAreGuarded:
    def test_block_requires_auth(self, monkeypatch):
        # The global _csrf_guard middleware answers first, so CSRF has to be
        # satisfied before the route's own auth guard is observable.
        monkeypatch.setattr(ds_app, "_require_csrf", lambda request: None)
        monkeypatch.setattr(ds_app, "is_authenticated", lambda request: False)
        response = client.post(f"/api/block-ip/{ATTACKER_IP}")
        assert response.status_code == 403
        assert response.json()["detail"] == "Forbidden"

    def test_unblock_requires_auth(self, monkeypatch):
        monkeypatch.setattr(ds_app, "_require_csrf", lambda request: None)
        monkeypatch.setattr(ds_app, "is_authenticated", lambda request: False)
        response = client.delete(f"/api/block-ip/{ATTACKER_IP}")
        assert response.status_code == 403
        assert response.json()["detail"] == "Forbidden"

    def test_block_requires_csrf(self, monkeypatch):
        monkeypatch.setattr(ds_app, "is_authenticated", lambda request: True)
        response = client.post(f"/api/block-ip/{ATTACKER_IP}")
        assert response.status_code == 403
        assert response.json()["detail"] == "Invalid or missing CSRF token"

    def test_unblock_requires_csrf(self, monkeypatch):
        monkeypatch.setattr(ds_app, "is_authenticated", lambda request: True)
        response = client.delete(f"/api/block-ip/{ATTACKER_IP}")
        assert response.status_code == 403
        assert response.json()["detail"] == "Invalid or missing CSRF token"


class _FakeCompleted:
    def __init__(self, returncode=0, stderr=b""):
        self.returncode = returncode
        self.stderr = stderr


class TestUnblockIpImplementation:
    """The pipeline helper itself: mirrors _ipset_block, never shells out here."""

    @pytest.fixture(autouse=True)
    def linux(self, monkeypatch):
        monkeypatch.setattr(rp.platform, "system", lambda: "Linux")

    def test_removes_the_ipset_entry_with_the_shared_set_and_timeout(self, monkeypatch):
        calls: list[tuple] = []

        def _run(cmd, **kwargs):
            calls.append((cmd, kwargs.get("timeout")))
            return _FakeCompleted()

        monkeypatch.setattr(rp.subprocess, "run", _run)

        assert rp.unblock_ip(ATTACKER_IP) is True
        assert calls[0] == (
            ["ipset", "del", "-exist", rp._BLOCK_SET, ATTACKER_IP],
            rp._SUBPROC_TIMEOUT,
        )
        # The per-IP iptables fallback rule installed by _ipset_block is cleared too.
        assert calls[1][0] == ["iptables", "-w", "5", "-D", "INPUT", "-s", ATTACKER_IP, "-j", "DROP"]

    def test_absent_set_counts_as_unblocked(self, monkeypatch):
        monkeypatch.setattr(
            rp.subprocess,
            "run",
            lambda cmd, **kw: _FakeCompleted(1, b"ipset v7.15: The set with the given name does not exist"),
        )

        assert rp.unblock_ip(ATTACKER_IP) is True

    def test_missing_ipset_binary_is_safe(self, monkeypatch):
        def _run(cmd, **kwargs):
            raise FileNotFoundError(cmd[0])

        monkeypatch.setattr(rp.subprocess, "run", _run)

        assert rp.unblock_ip(ATTACKER_IP) is True

    def test_real_failure_is_reported(self, monkeypatch):
        monkeypatch.setattr(
            rp.subprocess,
            "run",
            lambda cmd, **kw: _FakeCompleted(1, b"ipset v7.15: Kernel error received: Operation not permitted"),
        )

        assert rp.unblock_ip(ATTACKER_IP) is False

    def test_timeout_is_reported(self, monkeypatch):
        def _run(cmd, **kwargs):
            raise subprocess.TimeoutExpired(cmd, rp._SUBPROC_TIMEOUT)

        monkeypatch.setattr(rp.subprocess, "run", _run)

        assert rp.unblock_ip(ATTACKER_IP) is False

    def test_invalid_ip_is_refused(self, monkeypatch):
        called: list = []
        monkeypatch.setattr(rp.subprocess, "run", lambda cmd, **kw: called.append(cmd))

        assert rp.unblock_ip("not-an-ip") is False
        assert called == []

    def test_non_linux_host_has_nothing_to_remove(self, monkeypatch):
        monkeypatch.setattr(rp.platform, "system", lambda: "Windows")
        called: list = []
        monkeypatch.setattr(rp.subprocess, "run", lambda cmd, **kw: called.append(cmd))

        assert rp.unblock_ip(ATTACKER_IP) is True
        assert called == []
