"""Resolve the LLM API key from the environment and probe the endpoint."""

from __future__ import annotations

import os

from ..core.config import AppConfig
from ..fcaf.llm import test_llm_connection
from . import style


def apply_llm_env(config: AppConfig) -> None:
    provider = os.environ.get("CONFIGGHOST_LLM_PROVIDER", "").strip()
    model = os.environ.get("CONFIGGHOST_LLM_MODEL", "").strip()
    base_url = os.environ.get("CONFIGGHOST_LLM_BASE_URL", "").strip()
    if provider:
        config.llm.provider = provider
    if model:
        config.llm.model = model
    if base_url:
        config.llm.base_url = base_url


def check_llm_api_key(config: AppConfig) -> None:
    key = config.llm.api_key
    model = (config.llm.model or "").strip()
    if not key:
        raise SystemExit(
            style.err(
                "LLM API key is not set. Export CONFIGGHOST_LLM_API_KEY "
                "(or the provider variable OPENAI_API_KEY, ANTHROPIC_API_KEY, "
                "DEEPSEEK_API_KEY, GEMINI_API_KEY, or XAI_API_KEY)."
            )
        )
    if not model:
        raise SystemExit(
            style.err(
                "LLM model is not set. Export CONFIGGHOST_LLM_MODEL "
                "(e.g., gpt-5.4, gpt-6-luna, or deepseek-flash) "
                "or set llm.model in config/default.yaml."
            )
        )
    endpoint = config.llm.resolved_base_url
    provider = config.llm.canonical_provider
    print(
        style.info(
            f"Testing LLM API key at {style.cyan(endpoint)} "
            f"(provider {style.bold(provider)}, model {style.bold(model)}) ..."
        ),
        flush=True,
    )
    result = test_llm_connection(
        model=model,
        base_url=endpoint,
        api_key=key,
        provider=provider,
        timeout=30,
    )
    if not result.ok:
        raise SystemExit(style.err(f"LLM API key check failed: {result.error}"))
    print(
        style.ok(
            f"LLM API key check passed "
            f"(HTTP {result.status_code}, {result.latency_ms:.0f} ms)."
        ),
        flush=True,
    )

