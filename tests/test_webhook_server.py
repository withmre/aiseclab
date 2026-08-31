"""Tests for the GitHub webhook auto-deploy receiver.

Covers the WEBHOOK_REQUIRE_HTTPS toggle added for raw-IP hosts where Caddy
serves plain HTTP (no domain = no Let's Encrypt cert): on such hosts the
X-Forwarded-Proto check must be skippable while the HMAC signature check
still protects authenticity.
"""
from __future__ import annotations

import hashlib
import hmac
import importlib
import os
import sys

import pytest


REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

# The webhook server lives under deploy/, which is excluded from the public
# release, so skip in a public clone rather than failing to import it.
pytestmark = pytest.mark.skipif(
    not os.path.exists(os.path.join(REPO_ROOT, "deploy", "webhook_server.py")),
    reason="deploy/ is absent (a public clone)",
)


def _load_webhook(monkeypatch, require_https: bool):
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "testsecret")
    monkeypatch.setenv("WEBHOOK_REQUIRE_HTTPS", "true" if require_https else "false")
    if "deploy.webhook_server" in sys.modules:
        del sys.modules["deploy.webhook_server"]
    return importlib.import_module("deploy.webhook_server")


def _sign(body: bytes, secret: str = "testsecret") -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


class _FakeRequest:
    """Minimal stand-in for http.server's request handler."""

    def __init__(self, headers: dict[str, str], body: bytes, path: str = "/webhook"):
        self.headers = {k: v for k, v in headers.items()}
        self.rfile = _BytesReader(body)
        self.path = path
        self.client_address = ("127.0.0.1", 12345)
        self.sent = None

    def send_response(self, code, *_args, **_kwargs):
        self._code = code

    def send_error(self, code, msg=""):
        self.sent = ("error", code, msg)

    def end_headers(self, *_args, **_kwargs):
        pass

    def wfile_write(self, data):
        pass

    def get(self):
        return self.sent

    def log_message(self, *_a, **_k):
        pass


class _BytesReader:
    def __init__(self, data: bytes):
        self._data = data

    def read(self, n: int = -1) -> bytes:
        return self._data[:n] if n >= 0 else self._data


def _make_handler(ws, fake: _FakeRequest):
    """Bind a WebhookHandler instance to the fake request's attributes."""
    h = ws.WebhookHandler.__new__(ws.WebhookHandler)
    # Replicate the attribute surface used by do_POST
    for attr in ("headers", "rfile", "path", "client_address"):
        setattr(h, attr, getattr(fake, attr))
    h.send_response = fake.send_response
    h.send_error = fake.send_error
    h.end_headers = fake.end_headers
    h.wfile = type("W", (), {"write": fake.wfile_write})()
    h.log_message = fake.log_message
    h._reject = lambda code, msg: fake.send_error(code, msg)
    return h


def test_require_https_rejects_http_proto(monkeypatch):
    ws = _load_webhook(monkeypatch, require_https=True)
    body = b'{"zen":"test"}'
    headers = {
        "X-GitHub-Event": "ping",
        "X-Forwarded-Proto": "http",
        "X-Hub-Signature-256": _sign(body),
        "Content-Type": "application/json",
        "Content-Length": str(len(body)),
    }
    fake = _FakeRequest(headers, body)
    _make_handler(ws, fake).do_POST()
    assert fake.sent is not None
    assert fake.sent[0] == "error"
    assert fake.sent[1] == 403
    assert "HTTPS required" in fake.sent[2]


def test_require_https_disabled_accepts_http_proto(monkeypatch):
    """Raw-IP host: Caddy serves HTTP, webhook must still accept signed pings."""
    ws = _load_webhook(monkeypatch, require_https=False)
    assert ws.REQUIRE_HTTPS is False
    # Bypass the live GitHub IP-range fetch (empty in test context).
    monkeypatch.setattr(ws, "_is_github_ip", lambda _ip: True)
    body = b'{"zen":"test"}'
    headers = {
        "X-GitHub-Event": "ping",
        "X-Forwarded-Proto": "http",
        "X-Hub-Signature-256": _sign(body),
        "Content-Type": "application/json",
        "Content-Length": str(len(body)),
    }
    fake = _FakeRequest(headers, body)
    _make_handler(ws, fake).do_POST()
    # ping event → 200 pong (no rejection recorded)
    assert fake.sent is None


def test_invalid_signature_still_rejected_without_https(monkeypatch):
    """Even with HTTPS check off, a bad HMAC signature must be rejected."""
    ws = _load_webhook(monkeypatch, require_https=False)
    monkeypatch.setattr(ws, "_is_github_ip", lambda _ip: True)
    body = b'{"zen":"test"}'
    headers = {
        "X-GitHub-Event": "ping",
        "X-Forwarded-Proto": "http",
        "X-Hub-Signature-256": "sha256=deadbeef",
        "Content-Type": "application/json",
        "Content-Length": str(len(body)),
    }
    fake = _FakeRequest(headers, body)
    _make_handler(ws, fake).do_POST()
    assert fake.sent is not None
    assert fake.sent[1] == 403
    assert "signature" in fake.sent[2].lower()
