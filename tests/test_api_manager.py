"""Tests for attacker/api_manager.py — HTTP calls are mocked."""

import json
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from attacker.api_manager import APIManager, LLMResponse


@pytest.fixture(autouse=True)
def patch_async_client(monkeypatch):
    """Prevent real httpx.AsyncClient instantiation leaking across async tests."""
    monkeypatch.setattr(
        "attacker.api_manager.httpx.AsyncClient",
        lambda **kwargs: MagicMock(aclose=AsyncMock()),
    )


# ── Helpers ───────────────────────────────────────────────────────────

def _mock_response(status: int, body: dict | str) -> MagicMock:
    resp = MagicMock(spec=httpx.Response)
    resp.status_code = status
    if isinstance(body, dict):
        resp.json.return_value = body
        resp.text = json.dumps(body)
    else:
        resp.text = body
        resp.json.side_effect = json.JSONDecodeError("bad json", "", 0)
    resp.request = MagicMock()
    # Explicitly set headers so retry-after logic doesn’t fall back to 30 s sleeps.
    resp.headers = {"retry-after": "1"}
    return resp


def _openai_body(content: str = "hello", model: str = "test-model") -> dict:
    return {
        "choices": [{"message": {"content": content}}],
        "model": model,
        "usage": {"prompt_tokens": 10, "completion_tokens": 5},
    }


def _gemini_body(text: str = "hello", model: str = "gemini-x") -> dict:
    return {
        "candidates": [{"content": {"parts": [{"text": text}]}}],
        "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 5},
    }


# ── Constructor / defaults ────────────────────────────────────────────

def test_default_model_groq():
    with patch.dict("os.environ", {"GROQ_API_KEY": "test"}):
        api = APIManager(provider="groq")
    assert "llama" in api.model.lower()


def test_default_model_gemini():
    with patch.dict("os.environ", {"GEMINI_API_KEY": "test"}):
        api = APIManager(provider="gemini")
    assert "gemini" in api.model.lower()


def test_fallback_models_parsed():
    with patch.dict("os.environ", {"GROQ_API_KEY": "test"}):
        api = APIManager(provider="groq", fallback_model="model-a,model-b, model-c")
    assert api.fallback_models == ["model-a", "model-b", "model-c"]


def test_openrouter_has_diverse_default_fallbacks():
    with patch.dict("os.environ", {"OPENROUTER_API_KEY": "test"}, clear=True):
        api = APIManager(provider="openrouter")
    assert api.model == "openrouter/free"
    assert "tencent/hy3:free" in api.fallback_models
    assert "poolside/laguna-xs-2.1:free" in api.fallback_models


def test_missing_api_key_warning(caplog):
    with patch.dict("os.environ", {}, clear=True):
        with patch("os.getenv", return_value=""):
            api = APIManager(provider="groq", model="llama")
    # No exception — just a warning logged


def test_unknown_provider_raises():
    with pytest.raises(ValueError, match="Unknown provider"):
        APIManager(provider="nonexistent_provider")


# ── _chat_openai_compat ───────────────────────────────────────────────

@pytest.mark.asyncio
async def test_chat_openai_success():
    with patch.dict("os.environ", {"GROQ_API_KEY": "key"}):
        api = APIManager(provider="groq", model="llama-test")

    mock_resp = _mock_response(200, _openai_body("world"))
    api.client = MagicMock()
    api.client.post = AsyncMock(return_value=mock_resp)

    result = await api.chat([{"role": "user", "content": "hello"}])
    assert isinstance(result, LLMResponse)
    assert result.content == "world"
    assert result.model == "test-model"


@pytest.mark.asyncio
async def test_openrouter_sends_its_fallback_chain_to_the_router():
    with patch.dict("os.environ", {"OPENROUTER_API_KEY": "key"}, clear=True):
        api = APIManager(provider="openrouter", model="primary", fallback_model="secondary,tertiary")
    api.client = MagicMock()
    api.client.post = AsyncMock(return_value=_mock_response(200, _openai_body("ok")))

    await api.chat([{"role": "user", "content": "hi"}])

    assert api.client.post.call_args.kwargs["json"]["models"] == ["primary", "secondary", "tertiary"]


@pytest.mark.asyncio
async def test_chat_openai_429_fallback():
    with patch.dict("os.environ", {"GROQ_API_KEY": "key"}):
        api = APIManager(provider="groq", model="primary-model", fallback_model="fallback-model")

    rate_limit = _mock_response(429, "quota exceeded")
    success = _mock_response(200, _openai_body("ok", "fallback-model"))
    api.client = MagicMock()
    api.client.post = AsyncMock(side_effect=[rate_limit, success])

    result = await api.chat([{"role": "user", "content": "hi"}])
    assert result.content == "ok"
    assert api.client.post.call_count == 2


@pytest.mark.asyncio
async def test_chat_openai_all_models_exhausted():
    with patch.dict("os.environ", {"GROQ_API_KEY": "key"}):
        api = APIManager(provider="groq", model="m1", fallback_model="m2")

    rate_limit = _mock_response(429, "quota")
    api.client = MagicMock()
    api.client.post = AsyncMock(return_value=rate_limit)

    with pytest.raises(RuntimeError, match="All models exhausted"):
        await api.chat([{"role": "user", "content": "hi"}])


@pytest.mark.asyncio
async def test_chat_openai_http_error_raises():
    with patch.dict("os.environ", {"GROQ_API_KEY": "key"}):
        api = APIManager(provider="groq", model="llama")

    error_resp = _mock_response(401, "unauthorized")
    api.client = MagicMock()
    api.client.post = AsyncMock(return_value=error_resp)

    with pytest.raises(httpx.HTTPStatusError):
        await api.chat([{"role": "user", "content": "hi"}])


# ── _chat_gemini ──────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_chat_gemini_success():
    with patch.dict("os.environ", {"GEMINI_API_KEY": "key"}):
        api = APIManager(provider="gemini", model="gemini-flash")

    mock_resp = _mock_response(200, _gemini_body("gemini response"))
    api.client = MagicMock()
    api.client.post = AsyncMock(return_value=mock_resp)

    result = await api.chat([{"role": "user", "content": "hello"}])
    assert result.content == "gemini response"


@pytest.mark.asyncio
async def test_chat_gemini_429_fallback():
    with patch.dict("os.environ", {"GEMINI_API_KEY": "key"}):
        api = APIManager(
            provider="gemini",
            model="gemini-primary",
            fallback_model="gemini-fallback",
        )

    rate_limit = _mock_response(429, "quota exceeded")
    success = _mock_response(200, _gemini_body("fallback works"))
    api.client = MagicMock()
    api.client.post = AsyncMock(side_effect=[rate_limit, success])

    result = await api.chat([{"role": "user", "content": "hi"}])
    assert result.content == "fallback works"


@pytest.mark.asyncio
async def test_chat_gemini_system_message_converted():
    with patch.dict("os.environ", {"GEMINI_API_KEY": "key"}):
        api = APIManager(provider="gemini", model="gemini-flash")

    mock_resp = _mock_response(200, _gemini_body("ok"))
    api.client = MagicMock()
    api.client.post = AsyncMock(return_value=mock_resp)

    await api.chat([
        {"role": "system", "content": "You are a pentester."},
        {"role": "user", "content": "scan this"},
    ])

    payload = api.client.post.call_args[1]["json"]
    # System message should be in systemInstruction, not contents
    assert "systemInstruction" in payload
    assert "You are a pentester." in payload["systemInstruction"]["parts"][0]["text"]
    # contents should only have the user message
    assert len(payload["contents"]) == 1


@pytest.mark.asyncio
async def test_chat_gemini_all_exhausted_raises():
    with patch.dict("os.environ", {"GEMINI_API_KEY": "key"}):
        api = APIManager(provider="gemini", model="gemini-primary")

    rate_limit = _mock_response(429, "quota")
    api.client = MagicMock()
    api.client.post = AsyncMock(return_value=rate_limit)

    with pytest.raises(RuntimeError, match="All models exhausted"):
        await api.chat([{"role": "user", "content": "hi"}])


# ── LLMResponse model ─────────────────────────────────────────────────

def test_llm_response_defaults():
    r = LLMResponse()
    assert r.content == ""
    assert r.model == ""
    assert r.usage_prompt_tokens == 0
    assert r.usage_completion_tokens == 0


# ── close ─────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_close_calls_aclose():
    with patch.dict("os.environ", {"GROQ_API_KEY": "key"}):
        api = APIManager(provider="groq")
    api.client = MagicMock()
    api.client.aclose = AsyncMock()
    await api.close()
    api.client.aclose.assert_called_once()
