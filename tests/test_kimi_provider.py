"""Dependency tests for the Kimi (Moonshot) provider wiring in api_manager.py."""

from __future__ import annotations

import json
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from attacker.api_manager import APIManager, LLMResponse


@pytest.fixture(autouse=True)
def patch_async_client(monkeypatch):
    """Avoid real httpx clients across the suite."""
    monkeypatch.setattr(
        "attacker.api_manager.httpx.AsyncClient",
        lambda **kwargs: MagicMock(aclose=AsyncMock()),
    )


def test_kimi_endpoint_registered():
    assert "kimi" in APIManager._ENDPOINTS
    assert APIManager._ENDPOINTS["kimi"].startswith("https://")


def test_kimi_default_model_is_set():
    with patch.dict("os.environ", {"KIMI_API_KEY": "test"}):
        api = APIManager(provider="kimi")
    assert "kimi" in api.model.lower() or "moonshot" in api.model.lower()


def test_kimi_loads_kimi_api_key_first():
    with patch.dict("os.environ", {"KIMI_API_KEY": "primary", "MOONSHOT_API_KEY": "secondary"}):
        api = APIManager(provider="kimi")
    assert api.api_key == "primary"


def test_kimi_falls_back_to_moonshot_api_key():
    env = {"MOONSHOT_API_KEY": "secondary"}
    with patch.dict("os.environ", env, clear=False):
        # Ensure KIMI_API_KEY is absent
        with patch("os.getenv", side_effect=lambda k, d="": env.get(k, d)):
            api = APIManager(provider="kimi")
    assert api.api_key == "secondary"


def test_kimi_uses_bearer_authorization_header():
    with patch.dict("os.environ", {"KIMI_API_KEY": "tk"}):
        api = APIManager(provider="kimi")
    headers = api._headers()
    assert headers["Authorization"] == "Bearer tk"
    assert headers["Content-Type"] == "application/json"


def _mock_openai_resp(content: str, model: str = "kimi-k2") -> MagicMock:
    resp = MagicMock(spec=httpx.Response)
    resp.status_code = 200
    body = {
        "choices": [{"message": {"content": content}}],
        "model": model,
        "usage": {"prompt_tokens": 12, "completion_tokens": 7},
    }
    resp.json.return_value = body
    resp.text = json.dumps(body)
    resp.headers = {}
    resp.request = MagicMock()
    return resp


@pytest.mark.asyncio
async def test_kimi_chat_round_trip_uses_kimi_endpoint():
    with patch.dict("os.environ", {"KIMI_API_KEY": "tk"}):
        api = APIManager(provider="kimi", model="kimi-k2-test")
    api.client = MagicMock()
    api.client.post = AsyncMock(return_value=_mock_openai_resp("hi from kimi"))

    out = await api.chat([{"role": "user", "content": "ping"}])
    assert isinstance(out, LLMResponse)
    assert out.content == "hi from kimi"

    called_url = api.client.post.call_args.args[0]
    assert "moonshot" in called_url
