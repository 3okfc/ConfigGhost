"""Multi-provider LLM API compatibility layer for SAI (Stage 2).

Provides unified endpoint resolution, authentication headers, official request
payload formatting, connection probing, and response extraction across:
- OpenAI official API (GPT-6 / GPT-6.2, o-series, GPT-5 / GPT-4)
- DeepSeek official API (deepseek-flash, deepseek-v4-pro)
- Anthropic official Messages API (Claude models)
- Google Gemini official OpenAI-compatible API
- Generic OpenAI-compatible endpoints (Grok/xAI, OpenRouter, vLLM, Ollama, etc.)
"""

from __future__ import annotations

import json
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Sequence, Tuple


def _dedup_payloads(payloads: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    unique: List[Dict[str, Any]] = []
    seen: set[str] = set()
    for payload in payloads:
        key = json.dumps(payload, sort_keys=True)
        if key not in seen:
            seen.add(key)
            unique.append(payload)
    return unique


def _is_openai_reasoning_model(model: str) -> bool:
    low = (model or "").strip().lower()
    return any(tok in low for tok in ("gpt-6", "o1", "o3", "o4"))


def _split_system_messages(
    messages: Sequence[Dict[str, str]],
) -> Tuple[str, List[Dict[str, str]]]:
    system_parts: List[str] = []
    chat_messages: List[Dict[str, str]] = []
    for msg in messages:
        role = str(msg.get("role") or "user").strip().lower()
        content = str(msg.get("content") or "")
        if role == "system":
            if content:
                system_parts.append(content)
        else:
            mapped_role = "assistant" if role == "assistant" else "user"
            chat_messages.append({"role": mapped_role, "content": content})
    if not chat_messages:
        chat_messages.append({"role": "user", "content": ""})
    return "\n\n".join(system_parts), chat_messages


def extract_openai_message_text(message: Dict[str, Any]) -> str:
    content = message.get("content")
    if isinstance(content, str) and content.strip():
        return content
    if isinstance(content, list):
        parts: List[str] = []
        for item in content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict):
                parts.append(str(item.get("text") or item.get("content") or ""))
        text = "".join(parts)
        if text.strip():
            return text
    return str(message.get("reasoning_content") or "")


def extract_response_text(response: Dict[str, Any]) -> str:
    """Extract assistant text from Chat Completions, Responses, or Anthropic payloads."""
    if not isinstance(response, dict):
        return ""

    # OpenAI / DeepSeek / Gemini / generic Chat Completions format
    choices = response.get("choices")
    if isinstance(choices, list) and choices:
        first = choices[0] if isinstance(choices[0], dict) else {}
        message = first.get("message")
        if isinstance(message, dict):
            text = extract_openai_message_text(message)
            if text.strip():
                return text
        if isinstance(first.get("text"), str) and first["text"].strip():
            return first["text"]

    # OpenAI Responses API format
    if isinstance(response.get("output_text"), str) and response["output_text"].strip():
        return response["output_text"]
    output_items = response.get("output")
    if isinstance(output_items, list):
        parts: List[str] = []
        for item in output_items:
            if not isinstance(item, dict):
                continue
            for block in item.get("content") or []:
                if isinstance(block, dict) and isinstance(block.get("text"), str):
                    parts.append(block["text"])
        joined = "".join(parts)
        if joined.strip():
            return joined

    # Anthropic Messages API format
    blocks = response.get("content")
    if isinstance(blocks, list):
        text_parts: List[str] = []
        thinking_parts: List[str] = []
        for block in blocks:
            if isinstance(block, str):
                text_parts.append(block)
            elif isinstance(block, dict):
                btype = str(block.get("type") or "").lower()
                if btype == "thinking":
                    thinking_parts.append(str(block.get("thinking") or ""))
                elif isinstance(block.get("text"), str):
                    text_parts.append(block["text"])
        joined_text = "".join(text_parts)
        if joined_text.strip():
            return joined_text
        return "".join(thinking_parts)

    if isinstance(blocks, str):
        return blocks
    return ""


class LLMProviderAdapter(ABC):
    """Base interface for provider-specific LLM HTTP API adapters."""

    name: str = "openai-compatible"

    @abstractmethod
    def endpoint_url(self, base_url: str) -> str:
        """Resolve the full request URL from a configured base URL."""

    @abstractmethod
    def headers(self, api_key: str) -> Dict[str, str]:
        """Build HTTP request headers."""

    @abstractmethod
    def build_payloads(
        self,
        model: str,
        messages: List[Dict[str, str]],
        temperature: float,
        *,
        thinking: str = "enabled",
        reasoning_effort: str = "high",
    ) -> List[Dict[str, Any]]:
        """Build ordered candidate request bodies (official schema first, fallbacks after)."""

    @abstractmethod
    def build_probe_payloads(self, model: str) -> List[Dict[str, Any]]:
        """Build lightweight connectivity-probe request bodies."""

    def extract_text(self, response: Dict[str, Any]) -> str:
        return extract_response_text(response)


class OpenAICompatibleAdapter(LLMProviderAdapter):
    """Generic OpenAI-compatible Chat Completions adapter (Grok, OpenRouter, vLLM, Ollama, etc.)."""

    name: str = "openai-compatible"

    def endpoint_url(self, base_url: str) -> str:
        cleaned = (base_url or "").strip().rstrip("/")
        if not cleaned:
            return ""
        if cleaned.endswith("/chat/completions") or cleaned.endswith("/responses"):
            return cleaned
        return f"{cleaned}/chat/completions"

    def headers(self, api_key: str) -> Dict[str, str]:
        req_headers = {"Content-Type": "application/json"}
        if api_key:
            req_headers["Authorization"] = f"Bearer {api_key}"
        return req_headers

    def build_payloads(
        self,
        model: str,
        messages: List[Dict[str, str]],
        temperature: float,
        *,
        thinking: str = "enabled",
        reasoning_effort: str = "high",
    ) -> List[Dict[str, Any]]:
        del thinking, reasoning_effort
        return _dedup_payloads(
            [
                {
                    "model": model,
                    "messages": messages,
                    "temperature": temperature,
                    "max_tokens": 16384,
                    "response_format": {"type": "json_object"},
                },
                {
                    "model": model,
                    "messages": messages,
                    "temperature": temperature,
                    "max_tokens": 16384,
                },
                {
                    "model": model,
                    "messages": messages,
                    "max_completion_tokens": 16384,
                    "response_format": {"type": "json_object"},
                },
                {
                    "model": model,
                    "messages": messages,
                    "max_completion_tokens": 16384,
                },
            ]
        )

    def build_probe_payloads(self, model: str) -> List[Dict[str, Any]]:
        probe_messages = [{"role": "user", "content": "Reply with OK."}]
        return [
            {
                "model": model,
                "messages": probe_messages,
                "max_tokens": 16,
                "temperature": 0,
            },
            {
                "model": model,
                "messages": probe_messages,
                "max_completion_tokens": 64,
            },
            {
                "model": model,
                "messages": probe_messages,
            },
        ]


class OpenAIAdapter(OpenAICompatibleAdapter):
    """Official OpenAI Chat Completions adapter supporting GPT-6 / o-series and legacy GPT models."""

    name: str = "openai"

    def build_payloads(
        self,
        model: str,
        messages: List[Dict[str, str]],
        temperature: float,
        *,
        thinking: str = "enabled",
        reasoning_effort: str = "high",
    ) -> List[Dict[str, Any]]:
        mode = str(thinking or "enabled").strip().lower()
        effort = str(reasoning_effort or "").strip()
        extra: Dict[str, Any] = {}
        if mode != "disabled" and effort and any(
            tok in (model or "").lower() for tok in ("gpt-5", "gpt-6", "o1", "o3", "o4")
        ):
            extra["reasoning_effort"] = effort

        payloads: List[Dict[str, Any]] = []
        if _is_openai_reasoning_model(model):
            # Official GPT-6 / o-series schema: max_completion_tokens + reasoning_effort, no temperature.
            if extra:
                payloads.extend(
                    [
                        {
                            "model": model,
                            "messages": messages,
                            "max_completion_tokens": 16384,
                            "response_format": {"type": "json_object"},
                            **extra,
                        },
                        {
                            "model": model,
                            "messages": messages,
                            "max_completion_tokens": 16384,
                            **extra,
                        },
                    ]
                )
            payloads.extend(
                [
                    {
                        "model": model,
                        "messages": messages,
                        "max_completion_tokens": 16384,
                        "response_format": {"type": "json_object"},
                    },
                    {
                        "model": model,
                        "messages": messages,
                        "max_completion_tokens": 16384,
                    },
                ]
            )
        elif extra:
            payloads.extend(
                [
                    {
                        "model": model,
                        "messages": messages,
                        "temperature": temperature,
                        "max_tokens": 16384,
                        "response_format": {"type": "json_object"},
                        **extra,
                    },
                    {
                        "model": model,
                        "messages": messages,
                        "temperature": temperature,
                        "max_tokens": 16384,
                        **extra,
                    },
                    {
                        "model": model,
                        "messages": messages,
                        "max_completion_tokens": 16384,
                        "response_format": {"type": "json_object"},
                        **extra,
                    },
                    {
                        "model": model,
                        "messages": messages,
                        "max_completion_tokens": 16384,
                        **extra,
                    },
                ]
            )
        payloads.extend(
            super().build_payloads(
                model,
                messages,
                temperature,
                thinking=thinking,
                reasoning_effort=reasoning_effort,
            )
        )
        return _dedup_payloads(payloads)

    def build_probe_payloads(self, model: str) -> List[Dict[str, Any]]:
        probe_messages = [{"role": "user", "content": "Reply with OK."}]
        if _is_openai_reasoning_model(model):
            return [
                {
                    "model": model,
                    "messages": probe_messages,
                    "max_completion_tokens": 64,
                },
                {
                    "model": model,
                    "messages": probe_messages,
                },
            ]
        return super().build_probe_payloads(model)


class DeepSeekAdapter(OpenAICompatibleAdapter):
    """Official DeepSeek Chat Completions adapter with native thinking and reasoning_effort."""

    name: str = "deepseek"

    def build_payloads(
        self,
        model: str,
        messages: List[Dict[str, str]],
        temperature: float,
        *,
        thinking: str = "enabled",
        reasoning_effort: str = "high",
    ) -> List[Dict[str, Any]]:
        mode = str(thinking or "enabled").strip().lower()
        effort = str(reasoning_effort or "").strip()
        extra: Dict[str, Any] = {
            "thinking": {"type": "enabled" if mode != "disabled" else "disabled"}
        }
        if mode != "disabled" and effort:
            extra["reasoning_effort"] = effort

        payloads: List[Dict[str, Any]] = []
        if mode != "disabled":
            payloads.extend(
                [
                    {
                        "model": model,
                        "messages": messages,
                        "max_tokens": 16384,
                        "response_format": {"type": "json_object"},
                        **extra,
                    },
                    {
                        "model": model,
                        "messages": messages,
                        "max_tokens": 16384,
                        **extra,
                    },
                ]
            )
        else:
            payloads.extend(
                [
                    {
                        "model": model,
                        "messages": messages,
                        "temperature": temperature,
                        "max_tokens": 16384,
                        "response_format": {"type": "json_object"},
                        **extra,
                    },
                    {
                        "model": model,
                        "messages": messages,
                        "temperature": temperature,
                        "max_tokens": 16384,
                        **extra,
                    },
                ]
            )
        payloads.extend(
            super().build_payloads(
                model,
                messages,
                temperature,
                thinking=thinking,
                reasoning_effort=reasoning_effort,
            )
        )
        return _dedup_payloads(payloads)

    def build_probe_payloads(self, model: str) -> List[Dict[str, Any]]:
        probe_messages = [{"role": "user", "content": "Reply with OK."}]
        return [
            {
                "model": model,
                "messages": probe_messages,
                "max_tokens": 64,
            },
            {
                "model": model,
                "messages": probe_messages,
            },
        ]


class GeminiAdapter(OpenAICompatibleAdapter):
    """Google Gemini OpenAI-compatible Chat Completions adapter."""

    name: str = "gemini"

    def endpoint_url(self, base_url: str) -> str:
        cleaned = (base_url or "").strip().rstrip("/")
        if not cleaned:
            return ""
        if cleaned.endswith("/chat/completions"):
            return cleaned
        if "generativelanguage.googleapis.com" in cleaned.lower() and not cleaned.endswith("/openai"):
            return f"{cleaned}/openai/chat/completions"
        return f"{cleaned}/chat/completions"

    def build_payloads(
        self,
        model: str,
        messages: List[Dict[str, str]],
        temperature: float,
        *,
        thinking: str = "enabled",
        reasoning_effort: str = "high",
    ) -> List[Dict[str, Any]]:
        mode = str(thinking or "enabled").strip().lower()
        effort = str(reasoning_effort or "").strip()
        payloads: List[Dict[str, Any]] = []
        if mode != "disabled" and effort:
            extra = {"reasoning_effort": effort}
            payloads.extend(
                [
                    {
                        "model": model,
                        "messages": messages,
                        "temperature": temperature,
                        "max_tokens": 16384,
                        "response_format": {"type": "json_object"},
                        **extra,
                    },
                    {
                        "model": model,
                        "messages": messages,
                        "max_tokens": 16384,
                        "response_format": {"type": "json_object"},
                        **extra,
                    },
                    {
                        "model": model,
                        "messages": messages,
                        "max_tokens": 16384,
                        **extra,
                    },
                ]
            )
        payloads.extend(
            super().build_payloads(
                model,
                messages,
                temperature,
                thinking=thinking,
                reasoning_effort=reasoning_effort,
            )
        )
        return _dedup_payloads(payloads)


class AnthropicAdapter(LLMProviderAdapter):
    """Official Anthropic Messages API (/v1/messages) adapter."""

    name: str = "anthropic"

    def endpoint_url(self, base_url: str) -> str:
        cleaned = (base_url or "").strip().rstrip("/")
        if not cleaned:
            return ""
        if cleaned.endswith("/messages"):
            return cleaned
        return f"{cleaned}/messages"

    def headers(self, api_key: str) -> Dict[str, str]:
        req_headers = {
            "Content-Type": "application/json",
            "anthropic-version": "2023-06-01",
        }
        if api_key:
            req_headers["x-api-key"] = api_key
        return req_headers

    def build_payloads(
        self,
        model: str,
        messages: List[Dict[str, str]],
        temperature: float,
        *,
        thinking: str = "enabled",
        reasoning_effort: str = "high",
    ) -> List[Dict[str, Any]]:
        del reasoning_effort
        system_prompt, chat_messages = _split_system_messages(messages)
        base_body: Dict[str, Any] = {
            "model": model,
            "messages": chat_messages,
            "max_tokens": 16384,
        }
        if system_prompt:
            base_body["system"] = system_prompt

        mode = str(thinking or "enabled").strip().lower()
        payloads: List[Dict[str, Any]] = []
        if mode != "disabled":
            payloads.append(
                {
                    **base_body,
                    "thinking": {"type": "enabled", "budget_tokens": 8192},
                }
            )
        payloads.append({**base_body, "temperature": temperature})
        payloads.append(dict(base_body))
        return _dedup_payloads(payloads)

    def build_probe_payloads(self, model: str) -> List[Dict[str, Any]]:
        return [
            {
                "model": model,
                "messages": [{"role": "user", "content": "Reply with OK."}],
                "max_tokens": 16,
            }
        ]


_ADAPTERS: Dict[str, LLMProviderAdapter] = {
    "openai": OpenAIAdapter(),
    "deepseek": DeepSeekAdapter(),
    "gemini": GeminiAdapter(),
    "anthropic": AnthropicAdapter(),
    "openai-compatible": OpenAICompatibleAdapter(),
}


def resolve_provider_adapter(
    *,
    provider: str = "",
    base_url: str = "",
    model: str = "",
) -> LLMProviderAdapter:
    """Select the appropriate API adapter from provider, base URL, and model name."""
    prov = (provider or "").strip().lower()
    host = (base_url or "").strip().lower()
    low_model = (model or "").strip().lower()

    # Official host URLs determine native wire protocol even when provider is omitted.
    if "anthropic.com" in host:
        return _ADAPTERS["anthropic"]
    if "deepseek.com" in host:
        return _ADAPTERS["deepseek"]
    if "googleapis.com" in host or "generativelanguage" in host:
        return _ADAPTERS["gemini"]
    if "openai.com" in host:
        return _ADAPTERS["openai"]

    # Explicit provider selection (respects Anthropic /messages unless pointed at a /chat/completions proxy).
    if prov in {"anthropic", "claude"}:
        if host.endswith("/chat/completions"):
            return _ADAPTERS["openai-compatible"]
        return _ADAPTERS["anthropic"]
    if prov == "deepseek":
        return _ADAPTERS["deepseek"]
    if prov in {"gemini", "google"}:
        return _ADAPTERS["gemini"]
    if prov == "openai":
        return _ADAPTERS["openai"]
    if prov in {"grok", "xai", "x-ai", "openai-compatible", "custom"}:
        return _ADAPTERS["openai-compatible"]

    # Model-name inference when using default/custom OpenAI-compatible gateways.
    if "deepseek" in low_model:
        return _ADAPTERS["deepseek"]
    if "gemini" in low_model:
        return _ADAPTERS["gemini"]
    if any(tok in low_model for tok in ("gpt-6", "gpt-5", "o1", "o3", "o4")):
        return _ADAPTERS["openai"]
    return _ADAPTERS["openai-compatible"]
