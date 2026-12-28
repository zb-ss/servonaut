"""AI log analysis service supporting OpenAI, Anthropic, Ollama, and Gemini providers."""

from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import replace
from typing import Any, Callable, Dict, List, Optional, Tuple, TYPE_CHECKING

from .interfaces import AIProviderInterface, AIAnalysisServiceInterface

from servonaut.config.secrets import reference_problem, resolve_secret
from servonaut.utils.endpoints import AI_BASE_URL_KEY, EndpointOverrideError, validate_endpoint_url

if TYPE_CHECKING:
    from servonaut.config.schema import AIProviderConfig

logger = logging.getLogger(__name__)

try:
    import httpx
    HAS_HTTPX = True
except ImportError:
    httpx = None  # type: ignore[assignment]
    HAS_HTTPX = False


def _keyed_base_url(base_url: str, provider_label: str, api_key: str) -> str:
    """Return *base_url*, refusing it when *api_key* would travel in clear text.

    Every request to a keyed provider carries the key (a header, or Gemini's
    ``?key=`` query), so it needs ``https://``, or ``http://`` to a loopback
    host, like the other endpoint rules. A request without a key, such as a
    local or LAN Ollama, is left alone.

    Raises:
        EndpointOverrideError: A key would be sent and the URL is refused. The
            message names the provider and the config key, never the URL.
    """
    if not api_key:
        return base_url
    try:
        validate_endpoint_url(base_url, source=AI_BASE_URL_KEY)
    except EndpointOverrideError as exc:
        raise EndpointOverrideError(
            f"The {provider_label} API key was not sent: {exc}"
        ) from exc
    return base_url


def _missing_key(ai_config) -> str:
    """Why there is no API key: an unread reference, or none configured."""
    provider = ai_config.provider
    problem = reference_problem(
        f"API key for {provider}", [("AI Provider settings", ai_config.key_for(provider))],
    )
    return problem or f"API key is not configured for {provider}."


class OpenAIProvider(AIProviderInterface):
    """OpenAI API provider adapter."""

    DEFAULT_MODEL = "gpt-4o-mini"

    async def analyze(self, text: str, system_prompt: str, config: 'AIProviderConfig') -> dict:
        if not HAS_HTTPX:
            return {
                'content': 'httpx not installed. Install with: pip install httpx',
                'tokens_used': 0,
                'model': '',
            }

        api_key = resolve_secret(config.key_for("openai"))
        model = config.model or self.DEFAULT_MODEL
        base_url = _keyed_base_url(
            config.base_url or "https://api.openai.com", "OpenAI", api_key
        )

        # GPT-5 family requires max_completion_tokens and doesn't support
        # custom temperature (only default 1 is allowed)
        is_gpt5 = model.startswith("gpt-5")
        if is_gpt5:
            token_param = {"max_completion_tokens": config.max_tokens}
        else:
            token_param = {"max_tokens": config.max_tokens}

        payload = {
            "model": model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": text},
            ],
            **token_param,
        }
        if not is_gpt5:
            payload["temperature"] = config.temperature

        async with httpx.AsyncClient(timeout=120) as client:
            response = await client.post(
                f"{base_url}/v1/chat/completions",
                headers={
                    "Authorization": f"Bearer {api_key}",
                    "Content-Type": "application/json",
                },
                json=payload,
            )
            if response.status_code >= 400:
                try:
                    body = response.json()
                    msg = body.get("error", {}).get("message", response.text)
                except Exception:
                    msg = response.text
                raise RuntimeError(f"OpenAI API error ({response.status_code}): {msg}")
            data = response.json()

        usage = data.get('usage', {})
        input_tokens = usage.get('prompt_tokens', 0)
        output_tokens = usage.get('completion_tokens', 0)
        return {
            'content': data['choices'][0]['message']['content'],
            'tokens_used': input_tokens + output_tokens,
            'input_tokens': input_tokens,
            'output_tokens': output_tokens,
            'model': model,
        }

    async def chat(
        self,
        messages: List[Dict],
        system_prompt: str,
        config: 'AIProviderConfig',
        tools: Optional[List[Dict]] = None,
    ) -> dict:
        if not HAS_HTTPX:
            return {
                "content": "httpx not installed. Install with: pip install httpx",
                "tool_calls": [], "tokens_used": 0, "input_tokens": 0,
                "output_tokens": 0, "model": "", "raw_message": None,
                "stop_reason": "end_turn",
            }

        api_key = resolve_secret(config.key_for("openai"))
        model = config.model or self.DEFAULT_MODEL
        base_url = _keyed_base_url(
            config.base_url or "https://api.openai.com", "OpenAI", api_key
        )

        is_gpt5 = model.startswith("gpt-5")
        if is_gpt5:
            token_param = {"max_completion_tokens": config.max_tokens}
        else:
            token_param = {"max_tokens": config.max_tokens}

        api_messages = [{"role": "system", "content": system_prompt}] + messages

        payload: Dict[str, Any] = {
            "model": model,
            "messages": api_messages,
            **token_param,
        }
        if not is_gpt5:
            payload["temperature"] = config.temperature
        if tools:
            payload["tools"] = tools

        async with httpx.AsyncClient(timeout=120) as client:
            response = await client.post(
                f"{base_url}/v1/chat/completions",
                headers={
                    "Authorization": f"Bearer {api_key}",
                    "Content-Type": "application/json",
                },
                json=payload,
            )
            if response.status_code >= 400:
                try:
                    body = response.json()
                    msg = body.get("error", {}).get("message", response.text)
                except Exception:
                    msg = response.text
                raise RuntimeError(f"OpenAI API error ({response.status_code}): {msg}")
            data = response.json()

        choice = data["choices"][0]
        message = choice["message"]
        finish_reason = choice.get("finish_reason", "")
        usage = data.get("usage", {})
        input_tokens = usage.get("prompt_tokens", 0)
        output_tokens = usage.get("completion_tokens", 0)

        stop_reason = "end_turn"
        if finish_reason == "tool_calls" or message.get("tool_calls"):
            stop_reason = "tool_use"

        content = message.get("content") or ""

        # If the model hit the token limit without producing content,
        # return a helpful message instead of empty string
        if not content and finish_reason == "length" and stop_reason != "tool_use":
            content = (
                "The response was cut short due to the output token limit. "
                "Try asking about fewer lines, or increase max_tokens in Settings."
            )
            logger.warning(
                "OpenAI response truncated (finish_reason=length, content empty). "
                "input_tokens=%d, output_tokens=%d, max_tokens=%d",
                input_tokens, output_tokens, config.max_tokens,
            )

        logger.debug(
            "OpenAI chat response: finish_reason=%s, stop_reason=%s, "
            "content_len=%d, tool_calls=%d, input=%d, output=%d",
            finish_reason, stop_reason, len(content),
            len(message.get("tool_calls") or []),
            input_tokens, output_tokens,
        )

        return {
            "content": content,
            "tool_calls": message.get("tool_calls") or [],
            "tokens_used": input_tokens + output_tokens,
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "model": model,
            "raw_message": message,
            "stop_reason": stop_reason,
        }

    def is_available(self) -> bool:
        return HAS_HTTPX


class AnthropicProvider(AIProviderInterface):
    """Anthropic Claude API provider adapter."""

    DEFAULT_MODEL = "claude-sonnet-4-20250514"

    async def analyze(self, text: str, system_prompt: str, config: 'AIProviderConfig') -> dict:
        if not HAS_HTTPX:
            return {'content': 'httpx not installed', 'tokens_used': 0, 'model': ''}

        api_key = resolve_secret(config.key_for("anthropic"))
        model = config.model or self.DEFAULT_MODEL
        base_url = _keyed_base_url(
            config.base_url or "https://api.anthropic.com", "Anthropic", api_key
        )

        async with httpx.AsyncClient(timeout=120) as client:
            response = await client.post(
                f"{base_url}/v1/messages",
                headers={
                    "x-api-key": api_key,
                    "anthropic-version": "2023-06-01",
                    "Content-Type": "application/json",
                },
                json={
                    "model": model,
                    "system": system_prompt,
                    "messages": [{"role": "user", "content": text}],
                    "max_tokens": config.max_tokens,
                    "temperature": config.temperature,
                },
            )
            if response.status_code >= 400:
                try:
                    body = response.json()
                    msg = body.get("error", {}).get("message", response.text)
                except Exception:
                    msg = response.text
                raise RuntimeError(f"Anthropic API error ({response.status_code}): {msg}")
            data = response.json()

        usage = data.get('usage', {})
        input_tokens = usage.get('input_tokens', 0)
        output_tokens = usage.get('output_tokens', 0)
        return {
            'content': data['content'][0]['text'],
            'tokens_used': input_tokens + output_tokens,
            'input_tokens': input_tokens,
            'output_tokens': output_tokens,
            'model': model,
        }

    async def chat(
        self,
        messages: List[Dict],
        system_prompt: str,
        config: 'AIProviderConfig',
        tools: Optional[List[Dict]] = None,
    ) -> dict:
        if not HAS_HTTPX:
            return {
                "content": "httpx not installed", "tool_calls": [],
                "tokens_used": 0, "input_tokens": 0, "output_tokens": 0,
                "model": "", "raw_message": None, "stop_reason": "end_turn",
            }

        api_key = resolve_secret(config.key_for("anthropic"))
        model = config.model or self.DEFAULT_MODEL
        base_url = _keyed_base_url(
            config.base_url or "https://api.anthropic.com", "Anthropic", api_key
        )

        payload: Dict[str, Any] = {
            "model": model,
            "system": system_prompt,
            "messages": messages,
            "max_tokens": config.max_tokens,
            "temperature": config.temperature,
        }
        if tools:
            payload["tools"] = tools

        async with httpx.AsyncClient(timeout=120) as client:
            response = await client.post(
                f"{base_url}/v1/messages",
                headers={
                    "x-api-key": api_key,
                    "anthropic-version": "2023-06-01",
                    "Content-Type": "application/json",
                },
                json=payload,
            )
            if response.status_code >= 400:
                try:
                    body = response.json()
                    msg = body.get("error", {}).get("message", response.text)
                except Exception:
                    msg = response.text
                raise RuntimeError(f"Anthropic API error ({response.status_code}): {msg}")
            data = response.json()

        usage = data.get("usage", {})
        input_tokens = usage.get("input_tokens", 0)
        output_tokens = usage.get("output_tokens", 0)

        content_blocks = data.get("content", [])
        text_parts = [b["text"] for b in content_blocks if b.get("type") == "text"]
        content = "\n".join(text_parts)

        stop_reason = "end_turn"
        if data.get("stop_reason") == "tool_use":
            stop_reason = "tool_use"

        return {
            "content": content,
            "tool_calls": content_blocks,
            "tokens_used": input_tokens + output_tokens,
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "model": model,
            "raw_message": content_blocks,
            "stop_reason": stop_reason,
        }

    def is_available(self) -> bool:
        return HAS_HTTPX


class OllamaProvider(AIProviderInterface):
    """Ollama local inference provider adapter."""

    DEFAULT_MODEL = "llama3"

    async def analyze(self, text: str, system_prompt: str, config: 'AIProviderConfig') -> dict:
        if not HAS_HTTPX:
            return {'content': 'httpx not installed', 'tokens_used': 0, 'model': ''}

        model = config.model or self.DEFAULT_MODEL
        api_key = resolve_secret(config.key_for("ollama"))
        # Keyless local or LAN Ollama keeps working over plain http.
        base_url = _keyed_base_url(
            config.base_url or "http://localhost:11434", "Ollama", api_key
        )
        # Ollama Cloud (https://ollama.com) requires Bearer auth; local
        # installs don't. Attach the header only when a key is set so the
        # local default keeps working without surfacing a 401.
        headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}

        async with httpx.AsyncClient(timeout=300) as client:
            response = await client.post(
                f"{base_url}/api/chat",
                headers=headers,
                json={
                    "model": model,
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": text},
                    ],
                    "stream": False,
                    "options": {"temperature": config.temperature},
                },
            )
            if response.status_code >= 400:
                try:
                    body = response.json()
                    msg = body.get("error", response.text)
                except Exception:
                    msg = response.text
                raise RuntimeError(f"Ollama API error ({response.status_code}): {msg}")
            data = response.json()

        eval_count = data.get('eval_count', 0)
        prompt_count = data.get('prompt_eval_count', 0)
        return {
            'content': data.get('message', {}).get('content', ''),
            'tokens_used': prompt_count + eval_count,
            'input_tokens': prompt_count,
            'output_tokens': eval_count,
            'model': model,
        }

    async def chat(
        self,
        messages: List[Dict],
        system_prompt: str,
        config: 'AIProviderConfig',
        tools: Optional[List[Dict]] = None,
    ) -> dict:
        if not HAS_HTTPX:
            return {
                "content": "httpx not installed", "tool_calls": [],
                "tokens_used": 0, "input_tokens": 0, "output_tokens": 0,
                "model": "", "raw_message": None, "stop_reason": "end_turn",
            }

        model = config.model or self.DEFAULT_MODEL
        api_key = resolve_secret(config.key_for("ollama"))
        # Keyless local or LAN Ollama keeps working over plain http.
        base_url = _keyed_base_url(
            config.base_url or "http://localhost:11434", "Ollama", api_key
        )
        headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}

        api_messages = [{"role": "system", "content": system_prompt}] + messages

        payload: Dict[str, Any] = {
            "model": model,
            "messages": api_messages,
            "stream": False,
            "options": {"temperature": config.temperature},
        }
        if tools:
            payload["tools"] = tools

        async with httpx.AsyncClient(timeout=300) as client:
            response = await client.post(f"{base_url}/api/chat", headers=headers, json=payload)
            if response.status_code >= 400:
                try:
                    body = response.json()
                    msg = body.get("error", response.text)
                except Exception:
                    msg = response.text
                raise RuntimeError(f"Ollama API error ({response.status_code}): {msg}")
            data = response.json()

        message = data.get("message", {})
        eval_count = data.get("eval_count", 0)
        prompt_count = data.get("prompt_eval_count", 0)

        # Ollama graceful fallback: if model ignores tools, treat as text
        tool_calls = message.get("tool_calls") or []
        stop_reason = "tool_use" if tool_calls else "end_turn"

        return {
            "content": message.get("content") or "",
            "tool_calls": tool_calls,
            "tokens_used": prompt_count + eval_count,
            "input_tokens": prompt_count,
            "output_tokens": eval_count,
            "model": model,
            "raw_message": message,
            "stop_reason": stop_reason,
        }

    def is_available(self) -> bool:
        return HAS_HTTPX


class GeminiProvider(AIProviderInterface):
    """Google Gemini API provider adapter."""

    DEFAULT_MODEL = "gemini-2.0-flash"
    DEFAULT_BASE_URL = "https://generativelanguage.googleapis.com"

    async def analyze(self, text: str, system_prompt: str, config: 'AIProviderConfig') -> dict:
        if not HAS_HTTPX:
            return {'content': 'httpx not installed', 'tokens_used': 0, 'model': ''}

        api_key = resolve_secret(config.key_for("gemini"))
        model = config.model or self.DEFAULT_MODEL
        base_url = _keyed_base_url(
            config.base_url or self.DEFAULT_BASE_URL, "Gemini", api_key
        )

        url = f"{base_url}/v1beta/models/{model}:generateContent?key={api_key}"

        payload = {
            "contents": [{"role": "user", "parts": [{"text": text}]}],
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "generationConfig": {
                "maxOutputTokens": config.max_tokens,
                "temperature": config.temperature,
            },
        }

        async with httpx.AsyncClient(timeout=120) as client:
            response = await client.post(url, json=payload)
            if response.status_code >= 400:
                try:
                    body = response.json()
                    msg = body.get("error", {}).get("message", response.text)
                except Exception:
                    msg = response.text
                raise RuntimeError(f"Gemini API error ({response.status_code}): {msg}")
            data = response.json()

        candidates = data.get("candidates", [])
        if not candidates:
            content = (
                "The AI provider filtered this response. "
                "Try rephrasing your prompt."
            )
        else:
            parts = candidates[0].get("content", {}).get("parts", [])
            content = parts[0].get("text", "") if parts else ""

        usage = data.get("usageMetadata", {})
        input_tokens = usage.get("promptTokenCount", 0)
        output_tokens = usage.get("candidatesTokenCount", 0)
        return {
            "content": content,
            "tokens_used": input_tokens + output_tokens,
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "model": model,
        }

    async def chat(
        self,
        messages: List[Dict],
        system_prompt: str,
        config: 'AIProviderConfig',
        tools: Optional[List[Dict]] = None,
    ) -> dict:
        if not HAS_HTTPX:
            return {
                "content": "httpx not installed", "tool_calls": [],
                "tokens_used": 0, "input_tokens": 0, "output_tokens": 0,
                "model": "", "raw_message": None, "stop_reason": "end_turn",
            }

        api_key = resolve_secret(config.key_for("gemini"))
        model = config.model or self.DEFAULT_MODEL
        base_url = _keyed_base_url(
            config.base_url or self.DEFAULT_BASE_URL, "Gemini", api_key
        )

        url = f"{base_url}/v1beta/models/{model}:generateContent?key={api_key}"

        payload: Dict[str, Any] = {
            "contents": messages,
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "generationConfig": {
                "maxOutputTokens": config.max_tokens,
                "temperature": config.temperature,
            },
        }
        if tools:
            payload["tools"] = tools

        async with httpx.AsyncClient(timeout=120) as client:
            response = await client.post(url, json=payload)
            if response.status_code >= 400:
                try:
                    body = response.json()
                    msg = body.get("error", {}).get("message", response.text)
                except Exception:
                    msg = response.text
                raise RuntimeError(f"Gemini API error ({response.status_code}): {msg}")
            data = response.json()

        candidates = data.get("candidates", [])
        usage = data.get("usageMetadata", {})
        input_tokens = usage.get("promptTokenCount", 0)
        output_tokens = usage.get("candidatesTokenCount", 0)

        if not candidates:
            return {
                "content": "The AI provider filtered this response. Try rephrasing.",
                "tool_calls": [], "tokens_used": input_tokens + output_tokens,
                "input_tokens": input_tokens, "output_tokens": output_tokens,
                "model": model, "raw_message": None, "stop_reason": "end_turn",
            }

        parts = candidates[0].get("content", {}).get("parts", [])
        text_parts = [p["text"] for p in parts if "text" in p]
        content = "\n".join(text_parts)

        has_function_call = any("functionCall" in p for p in parts)
        stop_reason = "tool_use" if has_function_call else "end_turn"

        return {
            "content": content,
            "tool_calls": parts,
            "tokens_used": input_tokens + output_tokens,
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "model": model,
            "raw_message": parts,
            "stop_reason": stop_reason,
        }

    def is_available(self) -> bool:
        return HAS_HTTPX


class AIAnalysisService(AIAnalysisServiceInterface):
    """Orchestrates AI analysis across multiple providers with chunking support."""

    PROVIDERS: Dict[str, type] = {
        'openai': OpenAIProvider,
        'anthropic': AnthropicProvider,
        'ollama': OllamaProvider,
        'gemini': GeminiProvider,
    }

    # Per-million-token pricing (input, output) by model prefix.
    # Sorted longest-prefix-first so "gpt-4o-mini" matches before "gpt-4o".
    # Source: https://pricepertoken.com  (March 2026)
    _MODEL_PRICING: List[Tuple[str, float, float]] = [
        # OpenAI — prefix, $/M input, $/M output
        ("gpt-5.2-pro",     21.00,  168.00),
        ("gpt-5.2",          1.75,   14.00),
        ("gpt-5.1",          1.25,   10.00),
        ("gpt-5-pro",       15.00,  120.00),
        ("gpt-5-nano",       0.05,    0.40),
        ("gpt-5-mini",       0.25,    2.00),
        ("gpt-5",            1.25,   10.00),
        ("gpt-4.1-nano",     0.10,    0.40),
        ("gpt-4.1-mini",     0.40,    1.60),
        ("gpt-4.1",          2.00,    8.00),
        ("gpt-4o-mini",      0.15,    0.60),
        ("gpt-4o",           2.50,   10.00),
        ("gpt-4-turbo",     10.00,   30.00),
        ("o4-mini",          1.10,    4.40),
        ("o3-mini",          1.10,    4.40),
        ("o3",               2.00,    8.00),
        ("o1-mini",          1.10,    4.40),
        ("o1",              15.00,   60.00),
        # Anthropic — prefix, $/M input, $/M output
        ("claude-opus-4.5",  5.00,   25.00),
        ("claude-opus-4.1", 15.00,   75.00),
        ("claude-opus-4",   15.00,   75.00),
        ("claude-opus",      5.00,   25.00),
        ("claude-sonnet",    3.00,   15.00),
        ("claude-haiku-4.5", 1.00,    5.00),
        ("claude-haiku",     0.80,    4.00),
        ("claude-3.5-haiku", 0.80,    4.00),
        # Google Gemini — prefix, $/M input, $/M output
        ("gemini-3.1-pro",         2.00,   12.00),
        ("gemini-3.1-flash-lite",  0.25,    1.50),
        ("gemini-3-flash",         0.50,    3.00),
        ("gemini-2.5-pro",         1.25,   10.00),
        ("gemini-2.5-flash-lite",  0.10,    0.40),
        ("gemini-2.5-flash",       0.30,    2.50),
        ("gemini-2.0-flash-lite",  0.075,   0.30),
        ("gemini-2.0-flash",       0.10,    0.40),
        ("gemini-1.5-pro",         1.25,    5.00),
        ("gemini-1.5-flash",       0.075,   0.30),
    ]

    def __init__(
        self,
        config_manager: object,
        api_client: Optional[object] = None,
        auth_service: Optional[object] = None,
    ) -> None:
        self._config_manager = config_manager
        self._api_client = api_client
        self._auth_service = auth_service
        self._providers: Dict[str, AIProviderInterface] = {
            k: v() for k, v in self.PROVIDERS.items()
        }
        # Register the hosted Servonaut provider when its dependencies
        # are wired. The provider is keyless (OAuth bearer) so the
        # api-key gate is skipped for ``provider == "servonaut"``.
        if api_client is not None and auth_service is not None:
            self.register_servonaut_provider(api_client, auth_service)

    def register_servonaut_provider(
        self,
        api_client: object,
        auth_service: object,
    ) -> None:
        """Wire the hosted Servonaut provider after paid-services are up.

        Called from ``app.py::init_paid_services`` once ``api_client`` and
        ``auth_service`` exist. Idempotent — safe to call after login,
        re-login, or token refresh. The api-key gate in ``analyze_text``
        and ``chat`` is skipped for ``provider == "servonaut"``.
        """
        from .ai_providers.servonaut_provider import ServonautProvider
        self._api_client = api_client
        self._auth_service = auth_service
        self._providers['servonaut'] = ServonautProvider(
            api_client=api_client,  # type: ignore[arg-type]
            auth_service=auth_service,  # type: ignore[arg-type]
            config_manager=self._config_manager,
        )

    def available_memory_summary_providers(self) -> List[str]:
        """Return configured providers that can enhance a local summary.

        The list is deterministic and puts the currently selected provider
        first when it is usable. It never resolves a fallback: the Memory
        screen presents this exact list and the user explicitly chooses one
        provider for one request.
        """
        ai_config = self._config_manager.get().ai_provider
        preferred = (ai_config.provider or "").strip().lower()
        ordered = []
        if preferred in self._providers:
            ordered.append(preferred)
        ordered.extend(
            provider_name
            for provider_name in self._providers
            if provider_name != preferred
        )
        from .ai_provider_preference import ProviderPreferenceResolver

        resolver = ProviderPreferenceResolver(
            self._auth_service,
            self._config_manager,
        )
        available: List[str] = []
        for provider_name in ordered:
            provider = self._providers.get(provider_name)
            if provider is None:
                continue
            try:
                if not provider.is_available():
                    continue
            except Exception:  # noqa: BLE001 - availability must stay defensive
                continue

            if provider_name in self.PROVIDERS and not resolver.is_provider_configured(
                provider_name
            ):
                continue
            available.append(provider_name)
        return available

    async def enhance_memory_summary(
        self,
        summary: str,
        provider_name: str,
        system_prompt: str,
    ) -> dict:
        """Enhance ``summary`` with exactly one user-selected provider.

        No preference resolver or fallback chain participates in this call.
        Provider tools are explicitly disabled, and a provider response that
        nevertheless includes tool calls is rejected instead of executed.
        """
        selected = (provider_name or "").strip().lower()
        if selected not in self.available_memory_summary_providers():
            raise ValueError(
                f"AI provider {selected or '<empty>'!r} is not configured or available"
            )

        provider = self._providers[selected]
        ai_config = self._config_manager.get().ai_provider
        is_current_provider = selected == (ai_config.provider or "").strip().lower()
        selected_config = replace(
            ai_config,
            provider=selected,
            model=ai_config.model if is_current_provider else "",
            base_url=(
                ai_config.base_url
                if is_current_provider or selected == "ollama"
                else ""
            ),
        )
        if selected == "servonaut":
            # The hosted gateway owns its system prompt and rejects client
            # ``role: system`` messages. Carry the operator-configured
            # transformation instruction as ordinary user content instead.
            messages = [
                {"role": "user", "content": content}
                for content in (system_prompt, summary)
                if content
            ]
            result = await provider.chat(
                messages,
                "",
                selected_config,
                tools=[],
                task="chat",
                allow_tools=False,
            )
        else:
            messages = [{"role": "user", "content": summary}]
            result = await provider.chat(
                messages,
                system_prompt,
                selected_config,
                tools=[],
            )

        if result.get("tool_calls"):
            raise RuntimeError(
                "AI provider returned tool calls for a summary-only request"
            )
        content = result.get("content")
        if not isinstance(content, str) or not content.strip():
            raise RuntimeError("AI provider returned an empty summary")

        normalised = dict(result)
        normalised["provider"] = selected
        normalised["estimated_cost"] = self._estimate_cost(
            int(result.get("input_tokens", 0) or 0),
            int(result.get("output_tokens", 0) or 0),
            str(result.get("model", "") or ""),
        )
        return normalised

    async def analyze_text(self, text: str, system_prompt: str = "") -> dict:
        config = self._config_manager.get()
        ai_config = config.ai_provider

        if not system_prompt:
            system_prompt = config.ai_system_prompt

        provider = self._providers.get(ai_config.provider)
        if not provider:
            return {
                'content': f'Unknown provider: {ai_config.provider}',
                'tokens_used': 0,
                'input_tokens': 0,
                'output_tokens': 0,
                'model': '',
                'estimated_cost': None,
            }

        if (
            ai_config.provider not in ('ollama', 'servonaut')
            and not resolve_secret(ai_config.key_for(ai_config.provider))
        ):
            return {
                'content': (
                    f'{_missing_key(ai_config)}\n\n'
                    'Go to Settings (S) → AI Provider and set your API key, '
                    'or use $ENV_VAR syntax to reference an environment variable.'
                ),
                'tokens_used': 0,
                'input_tokens': 0,
                'output_tokens': 0,
                'model': '',
                'estimated_cost': None,
            }

        chunks = self.chunk_text(text, config.ai_chunk_size)
        all_content: List[str] = []
        total_tokens = 0
        total_input = 0
        total_output = 0
        model = ''

        for i, chunk in enumerate(chunks):
            if len(chunks) > 1:
                chunk_prompt = f"{system_prompt}\n\n[Analyzing chunk {i + 1}/{len(chunks)}]"
            else:
                chunk_prompt = system_prompt

            result = await provider.analyze(chunk, chunk_prompt, ai_config)
            all_content.append(result['content'])
            total_tokens += result.get('tokens_used', 0)
            total_input += result.get('input_tokens', 0)
            total_output += result.get('output_tokens', 0)
            model = result.get('model', '')

        combined = '\n\n---\n\n'.join(all_content)
        return {
            'content': combined,
            'tokens_used': total_tokens,
            'input_tokens': total_input,
            'output_tokens': total_output,
            'model': model,
            'estimated_cost': self._estimate_cost(total_input, total_output, model),
        }

    async def chat(
        self,
        messages: List[Dict],
        system_prompt: str = "",
        tools: Optional[List[Dict]] = None,
    ) -> dict:
        """Multi-turn chat with optional tool calling (no chunking).

        Returns dict with keys: content, tool_calls, tokens_used,
        input_tokens, output_tokens, model, estimated_cost, raw_message,
        stop_reason.
        """
        config = self._config_manager.get()
        ai_config = config.ai_provider

        if not system_prompt:
            system_prompt = config.ai_system_prompt

        provider = self._providers.get(ai_config.provider)
        if not provider:
            return {
                "content": f"Unknown provider: {ai_config.provider}",
                "tool_calls": [], "tokens_used": 0, "input_tokens": 0,
                "output_tokens": 0, "model": "", "estimated_cost": None,
                "raw_message": None, "stop_reason": "end_turn",
            }

        if (
            ai_config.provider not in ('ollama', 'servonaut')
            and not resolve_secret(ai_config.key_for(ai_config.provider))
        ):
            return {
                "content": (
                    f"{_missing_key(ai_config)}\n\n"
                    "Go to Settings (S) → AI Provider and set your API key, "
                    "or use $ENV_VAR syntax to reference an environment variable."
                ),
                "tool_calls": [], "tokens_used": 0, "input_tokens": 0,
                "output_tokens": 0, "model": "", "estimated_cost": None,
                "raw_message": None, "stop_reason": "end_turn",
            }

        result = await provider.chat(messages, system_prompt, ai_config, tools)
        result["estimated_cost"] = self._estimate_cost(
            result.get("input_tokens", 0),
            result.get("output_tokens", 0),
            result.get("model", ""),
        )
        return result

    def estimate_tokens(self, text: str) -> int:
        return len(text) // 4

    def chunk_text(self, text: str, chunk_size: int = 0) -> List[str]:
        config = self._config_manager.get()
        if not chunk_size:
            chunk_size = config.ai_chunk_size

        if len(text) <= chunk_size:
            return [text]

        overlap = min(200, chunk_size // 10)
        chunks: List[str] = []
        start = 0
        while start < len(text):
            end = start + chunk_size
            chunks.append(text[start:end])
            start = end - overlap
        return chunks

    def is_available(self) -> bool:
        return HAS_HTTPX

    async def build_server_memory_block(
        self,
        instance_id: str,
        instance_name: str = "",
        provider: str = "custom",
        memory_service: Optional[object] = None,
        config_memory: Optional[object] = None,
        prompt: str = "",
        shared: Optional[object] = None,
        team_label: Optional[Callable[[str], str]] = None,
        include_notes: bool = True,
    ) -> Optional[str]:
        """Build a ``<CONTEXT name="server_memory:...">`` block.

        This produces the same envelope used by the hosted Servonaut chat
        path (see :mod:`servonaut.services.ai_memory_injector`) so the
        format is identical regardless of which provider is active. Both
        paths send it as a leading data message in the conversation, never
        in the system prompt (see ``chat_service.with_memory_message``).

        Returns None when memory is unavailable / disabled / opted-out
        or no modules are stored.

        Args:
            instance_id: Unique identifier for the server.
            instance_name: Human-readable name (also used for opt-out lookup).
            provider: Cloud provider slug (``"aws"``, ``"custom"``, …).
            memory_service: MemoryService instance; None skips injection.
            config_memory: MemoryConfig instance; None skips injection.
            prompt: User's latest message — drives conditional module
                inclusion (logs / disk / databases / git) so the block
                stays focused on what the model is being asked.
            shared: The memory teams share of this server (a
                ``SharedMemory``), already looked up by the caller; this
                method does no IO for it. ``None`` leaves the block as it is
                without teams.
            team_label: Maps a team name to what the model may be told (demo
                mode's stand-in); defaults to the name itself.

        Returns:
            One ``<CONTEXT>…</CONTEXT>`` block as a string, or None.
        """
        if memory_service is None or config_memory is None:
            return None
        if not getattr(config_memory, "enabled", False):
            return None

        from servonaut.services.ai_memory_injector import (
            InstanceScope, build_memory_context,
        )

        try:
            scope = InstanceScope(
                id=instance_id,
                name=instance_name or "",
                provider=provider or "custom",
            )
            team_kwargs: Dict[str, Any] = {}
            if shared is not None:
                team_kwargs["shared"] = {scope.id: shared}
                if team_label is not None:
                    team_kwargs["team_label"] = team_label
            body, telemetry = build_memory_context(
                instances=[scope],
                prompt=prompt,
                memory_service=memory_service,
                config_memory=config_memory,
                redaction_enabled=getattr(
                    config_memory, "redaction_enabled", True,
                ),
                include_notes=include_notes,
                **team_kwargs,
            )
        except (OSError, json.JSONDecodeError, RuntimeError, asyncio.TimeoutError):
            # CancelledError and KeyboardInterrupt subclass BaseException
            # so they propagate naturally and are not caught here.
            logger.exception(
                "build_server_memory_block: failed for instance_id=%r", instance_id
            )
            return None

        if not body:
            return None
        logger.info(
            "memory_injector chat=byo %s",
            telemetry.as_log_kv(),
        )
        return body

    def _estimate_cost(
        self, input_tokens: int, output_tokens: int, model: str
    ) -> float | None:
        """Estimate cost using prefix-matched per-million-token rates.

        Returns None if the model is not recognized (distinguishes from
        0.0 which means genuinely free, e.g. Ollama).
        """
        model_lower = model.lower()
        for prefix, input_rate, output_rate in self._MODEL_PRICING:
            if model_lower.startswith(prefix):
                return (
                    (input_tokens / 1_000_000) * input_rate
                    + (output_tokens / 1_000_000) * output_rate
                )
        # Ollama / local models are free
        if any(model_lower.startswith(p) for p in (
            "llama", "mistral", "codellama", "phi", "gemma", "qwen",
            "deepseek", "mixtral", "vicuna", "orca",
        )):
            return 0.0
        return None  # unknown model
