"""
APIManager: Unified async interface for multiple LLM providers.

Supports: OpenRouter, Groq, DeepSeek, Gemini (Google AI Studio), Together.
All keys are loaded from environment variables; none are hard-coded.
"""

import asyncio
import os
import random
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Optional

import httpx
from loguru import logger
from pydantic import BaseModel

from project_paths import load_env

load_env()


class LLMResponse(BaseModel):
    """Normalized LLM response regardless of provider."""

    content: str = ""
    model: str = ""
    usage_prompt_tokens: int = 0
    usage_completion_tokens: int = 0


class APIManager:
    """Async manager for routing chat-completion requests to LLM backends."""

    # Provider endpoint maps
    _ENDPOINTS = {
        "openrouter": "https://openrouter.ai/api/v1/chat/completions",
        "groq": "https://api.groq.com/openai/v1/chat/completions",
        "deepseek": "https://api.deepseek.com/chat/completions",
        "gemini": "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
        "together": "https://api.together.xyz/v1/chat/completions",
        # Moonshot Kimi: OpenAI-compatible. The .ai endpoint is the global
        # one; the .cn endpoint is region-locked to mainland China only.
        "kimi": "https://api.moonshot.ai/v1/chat/completions",
    }
    # A diverse free chain keeps research runs available when one community
    # endpoint is saturated.  Operators can replace it with
    # OPENROUTER_FALLBACK_MODELS without editing code.
    _OPENROUTER_DEFAULT_FALLBACKS = (
        "tencent/hy3:free",
        "poolside/laguna-xs-2.1:free",
    )

    def __init__(
        self,
        provider: str = "openrouter",
        model: Optional[str] = None,
        fallback_model: Optional[str] = None,
        default_temperature: Optional[float] = None,
        default_max_tokens: Optional[int] = None,
    ):
        """
        Args:
            provider: One of openrouter, groq, deepseek, gemini, together.
            model: Model identifier (provider-specific). If None, a default is chosen.
            fallback_model: Comma-separated list of fallback models to try
                when the primary model hits a 429 / quota error.
            default_temperature: When set, overrides the per-call temperature the
                planner/analyzer would otherwise use. Left None means each caller
                keeps its own tuned value (zero behaviour change).
            default_max_tokens: Same override semantics for the generation cap.
        """
        self.provider = provider.lower().strip()
        self.model = model or self._default_model(self.provider)
        self.default_temperature = default_temperature
        self.default_max_tokens = default_max_tokens
        configured_fallbacks = fallback_model
        if not configured_fallbacks and self.provider == "openrouter":
            configured_fallbacks = os.getenv("OPENROUTER_FALLBACK_MODELS", "")
        self.fallback_models = [
            m.strip() for m in (configured_fallbacks or "").split(",") if m.strip()
        ]
        if self.provider == "openrouter" and not self.fallback_models:
            self.fallback_models = list(self._OPENROUTER_DEFAULT_FALLBACKS)
        # A duplicate primary would make OpenRouter retry the same endpoint.
        self.fallback_models = [m for m in self.fallback_models if m != self.model]
        self.api_key = self._load_key(self.provider)
        self.client = httpx.AsyncClient(timeout=120.0, http2=True)
        logger.debug(
            f"APIManager initialized: provider={self.provider}, model={self.model}, "
            f"fallbacks={self.fallback_models}"
        )

    # Internals

    @staticmethod
    def _default_model(provider: str) -> str:
        defaults = {
            "openrouter": "openrouter/free",
            "groq": "llama-3.3-70b-versatile",
            "deepseek": "deepseek-chat",
            "gemini": "gemini-2.5-flash-lite",
            "together": "meta-llama/Meta-Llama-3.1-70B-Instruct-Turbo",
            "kimi": "kimi-k2.6",
        }
        return defaults.get(provider, "")

    def _load_key(self, provider: str) -> str:
        env_map = {
            "openrouter": "OPENROUTER_API_KEY",
            "groq": "GROQ_API_KEY",
            "deepseek": "DEEPSEEK_API_KEY",
            "gemini": "GEMINI_API_KEY",
            "together": "TOGETHER_API_KEY",
            "kimi": "KIMI_API_KEY",
        }
        key_name = env_map.get(provider)
        if not key_name:
            raise ValueError(f"Unknown provider: {provider}")
        value = os.getenv(key_name, "")
        # Common alias: many docs ship MOONSHOT_API_KEY rather than KIMI_API_KEY.
        if not value and provider == "kimi":
            value = os.getenv("MOONSHOT_API_KEY", "")
        if not value:
            logger.warning(f"API key {key_name} is empty; requests will fail.")
        return value

    def _headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.api_key}",
        }
        if self.provider == "openrouter":
            headers["HTTP-Referer"] = "https://github.com/withmre/cyber-resilience-research"
            headers["X-Title"] = "AISecLab"
        return headers

    @staticmethod
    def _parse_retry_after(headers: dict[str, str], default: int = 30, max_wait: int = 300) -> int:
        """Parse Retry-After header (delta-seconds or HTTP-date).

        Returns clamped wait time in seconds [1, max_wait].
        """
        raw = headers.get("retry-after", "")
        if not raw:
            return default
        try:
            # Most common: integer delta-seconds
            wait = int(raw)
        except ValueError:
            try:
                # Fallback: HTTP-date string (e.g. "Wed, 21 Oct 2026 07:28:00 GMT")
                retry_dt = parsedate_to_datetime(raw)
                wait = int((retry_dt - datetime.now(timezone.utc)).total_seconds())
            except Exception:
                wait = default
        return max(1, min(wait, max_wait))

    @staticmethod
    async def _jittered_sleep(base_s: float) -> None:
        """Sleep with up to 30% random jitter to avoid thundering herd."""
        jittered = base_s * (1.0 + random.random() * 0.3)
        await asyncio.sleep(jittered)

    # Public API

    def temp_or(self, fallback: float) -> float:
        """Resolve the temperature: the configured instance default wins when set."""
        return self.default_temperature if self.default_temperature is not None else fallback

    def max_tokens_or(self, fallback: int) -> int:
        """Resolve the token cap: the configured instance default wins when set."""
        return self.default_max_tokens if self.default_max_tokens is not None else fallback

    async def chat(
        self,
        messages: list[dict[str, str]],
        temperature: float | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        """Send an async chat-completion request and return a normalized response.

        A None temperature/max_tokens resolves to the instance default when the
        operator configured one, otherwise to the historical 0.2 / 4096 values.
        """
        temperature = self.temp_or(0.2) if temperature is None else temperature
        max_tokens = self.max_tokens_or(4096) if max_tokens is None else max_tokens
        if self.provider == "gemini":
            return await self._chat_gemini(messages, temperature, max_tokens)
        return await self._chat_openai_compat(messages, temperature, max_tokens)

    async def _chat_openai_compat(
        self,
        messages: list[dict[str, str]],
        temperature: float,
        max_tokens: int,
    ) -> LLMResponse:
        url = self._ENDPOINTS[self.provider]
        models = [self.model] + self.fallback_models
        last_error: Optional[str] = None

        for attempt_model in models:
            for retry in range(3):
                payload = {
                    "model": attempt_model,
                    "messages": messages,
                    "temperature": temperature,
                    "max_tokens": max_tokens,
                }
                # Let OpenRouter route this ordered chain server-side.  This
                # avoids client-side backoff before trying a healthy model.
                if self.provider == "openrouter" and len(models) > 1:
                    payload["models"] = models
                resp = await self.client.post(url, headers=self._headers(), json=payload)

                if resp.status_code in (429, 502, 503, 504):
                    body = resp.text
                    if resp.status_code == 429:
                        headers = getattr(resp, "headers", {})
                        wait_s = self._parse_retry_after(headers, default=30, max_wait=120)
                    else:
                        # Gateway errors: exponential backoff 15s, 30s, 60s
                        wait_s = min(15 * (2 ** retry), 120)
                    logger.warning(
                        f"[{self.provider}] {resp.status_code} on {attempt_model} "
                        f"(retry {retry + 1}/3) — waiting {wait_s}s"
                    )
                    await self._jittered_sleep(wait_s)
                    last_error = f"{resp.status_code} on {attempt_model}"
                    continue

                if resp.status_code == 402:
                    body = resp.text
                    logger.error(f"[{self.provider}] HTTP 402 Payment Required | Body: {body}")
                    raise RuntimeError(
                        f"[{self.provider}] 402 payment_required: {body[:500]}"
                    )

                if resp.status_code >= 400:
                    body = resp.text
                    logger.error(f"[{self.provider}] HTTP {resp.status_code} | Body: {body}")
                    raise httpx.HTTPStatusError(
                        f"[{self.provider}] {resp.status_code}: {body[:500]}",
                        request=resp.request,
                        response=resp,
                    )

                data = resp.json()
                choice = data.get("choices", [{}])[0]
                message = choice.get("message", {})
                usage = data.get("usage", {})

                logger.info(f"[{self.provider}] Success with model={attempt_model}")
                return LLMResponse(
                    content=message.get("content") or "",
                    model=data.get("model", attempt_model),
                    usage_prompt_tokens=usage.get("prompt_tokens") or 0,
                    usage_completion_tokens=usage.get("completion_tokens") or 0,
                )
            # all retries for this model exhausted, try next fallback
            last_error = last_error or f"max retries on {attempt_model}"

        raise RuntimeError(
            f"[{self.provider}] All models exhausted. Last error: {last_error}"
        )

    async def _chat_gemini(
        self,
        messages: list[dict[str, str]],
        temperature: float,
        max_tokens: int,
    ) -> LLMResponse:
        """Send request to Gemini with automatic model fallback on quota/rate-limit errors."""
        # Build fallback chain: requested model -> user fallbacks -> hardcoded stable fallback
        fallbacks = [self.model] + self.fallback_models
        if "gemini-2.0-flash" not in fallbacks:
            fallbacks.append("gemini-2.0-flash")

        # Convert OpenAI-style messages to Gemini contents (done once)
        contents = []
        system_text = ""
        for m in messages:
            role = m["role"]
            text = m["content"]
            if role == "system":
                system_text += text + "\n"
            else:
                gemini_role = "model" if role == "assistant" else "user"
                contents.append({"role": gemini_role, "parts": [{"text": text}]})

        last_error: Optional[str] = None
        for attempt_model in fallbacks:
            for retry in range(3):
                url = self._ENDPOINTS["gemini"].format(model=attempt_model)

                payload: dict = {
                    "contents": contents,
                    "generationConfig": {
                        "temperature": temperature,
                        "maxOutputTokens": max_tokens,
                    },
                }
                if system_text:
                    payload["systemInstruction"] = {"parts": [{"text": system_text.strip()}]}

                resp = await self.client.post(
                    url,
                    headers={
                        "Content-Type": "application/json",
                        "x-goog-api-key": self.api_key,
                    },
                    json=payload,
                )

                if resp.status_code in (429, 502, 503, 504):
                    body = resp.text
                    if resp.status_code == 429:
                        headers = getattr(resp, "headers", {})
                        wait_s = self._parse_retry_after(headers, default=60, max_wait=180)
                    else:
                        wait_s = min(20 * (2 ** retry), 180)
                    logger.warning(
                        f"[gemini] {resp.status_code} on {attempt_model} "
                        f"(retry {retry + 1}/3) — waiting {wait_s}s"
                    )
                    await self._jittered_sleep(wait_s)
                    last_error = f"{resp.status_code} on {attempt_model}"
                    continue  # retry same model

                if resp.status_code == 402:
                    body = resp.text
                    logger.error(f"[gemini] HTTP 402 Payment Required | Body: {body}")
                    raise RuntimeError(
                        f"[gemini] 402 payment_required: {body[:500]}"
                    )

                if resp.status_code >= 400:
                    body = resp.text
                    logger.error(f"[gemini] HTTP {resp.status_code} | Body: {body}")
                    raise httpx.HTTPStatusError(
                        f"[gemini] {resp.status_code}: {body[:500]}",
                        request=resp.request,
                        response=resp,
                    )

                data = resp.json()
                candidates = data.get("candidates", [{}])
                text_out = ""
                if candidates:
                    parts = candidates[0].get("content", {}).get("parts", [])
                    text_out = "".join((p.get("text") or "") for p in parts)

                usage = data.get("usageMetadata", {})
                logger.info(f"[gemini] Success with model={attempt_model}")
                return LLMResponse(
                    content=text_out,
                    model=attempt_model,
                    usage_prompt_tokens=usage.get("promptTokenCount") or 0,
                    usage_completion_tokens=usage.get("candidatesTokenCount") or 0,
                )
            # all retries for this model exhausted, try next fallback
            last_error = last_error or f"max retries on {attempt_model}"

        raise RuntimeError(f"[gemini] All models exhausted. Last error: {last_error}")

    async def close(self) -> None:
        """Gracefully close the underlying HTTP client."""
        await self.client.aclose()
