"""YAML configuration schema for CCL, SAI (LLM), FBLG, BGPC, and CAF catalogs."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict

import os
import yaml

_LOCAL_ENV = Path(__file__).resolve().parents[3] / "config" / "local.env"

LLM_PROVIDER_ALIASES = {
    "openai": "openai",
    "openai-compatible": "openai-compatible",
    "custom": "openai-compatible",
    "anthropic": "anthropic",
    "claude": "anthropic",
    "deepseek": "deepseek",
    "gemini": "gemini",
    "google": "gemini",
    "grok": "grok",
    "xai": "grok",
    "x-ai": "grok",
}

LLM_PROVIDER_BASE_URLS = {
    "openai": "https://api.openai.com/v1",
    "openai-compatible": "https://api.openai.com/v1",
    "anthropic": "https://api.anthropic.com/v1",
    "deepseek": "https://api.deepseek.com/v1",
    "gemini": "https://generativelanguage.googleapis.com/v1beta/openai",
    "grok": "https://api.x.ai/v1",
}

LLM_PROVIDER_KEY_ENVS = {
    "openai": ("OPENAI_API_KEY",),
    "anthropic": ("ANTHROPIC_API_KEY",),
    "deepseek": ("DEEPSEEK_API_KEY",),
    "gemini": ("GEMINI_API_KEY", "GOOGLE_API_KEY"),
    "grok": ("XAI_API_KEY", "GROK_API_KEY"),
}

LLM_PROVIDER_CATALOG = (
    (
        "openai",
        "OpenAI (GPT)",
        "gpt-6-luna",
        "gpt-6-luna / gpt-6.2-sol / gpt-6.2-astra",
        "https://api.openai.com/v1",
        "OPENAI_API_KEY",
    ),
    (
        "anthropic",
        "Anthropic (Claude)",
        "claude-sonnet-5-5",
        "claude-sonnet-5-5 / claude-opus-5-5 / claude-haiku-5-5",
        "https://api.anthropic.com/v1",
        "ANTHROPIC_API_KEY",
    ),
    (
        "deepseek",
        "DeepSeek",
        "deepseek-flash",
        "deepseek-flash / deepseek-v4-pro",
        "https://api.deepseek.com/v1",
        "DEEPSEEK_API_KEY",
    ),
    (
        "gemini",
        "Google Gemini",
        "gemini-4-hydrogen",
        "gemini-4-hydrogen / gemini-4-carbon / gemini-3.8-flash",
        "https://generativelanguage.googleapis.com/v1beta/openai",
        "GEMINI_API_KEY",
    ),
)


def infer_llm_provider(provider: str = "", base_url: str = "") -> str:
    name = LLM_PROVIDER_ALIASES.get((provider or "").strip().lower())
    if name:
        return name
    host = (base_url or "").lower()
    if "anthropic.com" in host:
        return "anthropic"
    if "deepseek.com" in host:
        return "deepseek"
    if "googleapis.com" in host or "generativelanguage" in host:
        return "gemini"
    if "x.ai" in host:
        return "grok"
    return "openai"


def llm_base_url(provider: str = "", base_url: str = "") -> str:
    explicit = (base_url or "").strip().rstrip("/")
    if explicit:
        return explicit
    return LLM_PROVIDER_BASE_URLS[infer_llm_provider(provider, base_url)]


def _local_env_value(key: str) -> str:
    if not _LOCAL_ENV.is_file():
        return ""
    prefix = f"{key}="
    for line in _LOCAL_ENV.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped.startswith(prefix):
            return stripped[len(prefix):].strip().strip("'\"")
    return ""


@dataclass
class LLMConfig:
    provider: str = "openai"
    model: str = ""
    base_url: str = ""
    api_key_env: str = "CONFIGGHOST_LLM_API_KEY"
    api_key_value: str = ""
    thinking: str = "enabled"
    reasoning_effort: str = "high"
    timeout_seconds: int = 600
    allow_unauthenticated: bool = False
    require_pairs: bool = True
    concurrency: int = 1

    @property
    def canonical_provider(self) -> str:
        return infer_llm_provider(self.provider, self.base_url)

    @property
    def resolved_base_url(self) -> str:
        return llm_base_url(self.provider, self.base_url)

    @property
    def api_key(self) -> str:
        if self.api_key_value:
            return self.api_key_value
        names = [self.api_key_env]
        names.extend(LLM_PROVIDER_KEY_ENVS.get(self.canonical_provider, ()))
        names.append("OPENAI_API_KEY")
        seen: set[str] = set()
        for name in names:
            if not name or name in seen:
                continue
            seen.add(name)
            value = os.environ.get(name, "") or _local_env_value(name)
            if value:
                return value
        return ""

    def masked_api_key(self) -> str:
        key = self.api_key
        if not key:
            return "(not set)"
        if len(key) <= 8:
            return "*" * len(key)
        return f"{key[:4]}****{key[-4:]}"


@dataclass
class FBLGConfig:
    tag_assist: bool = True
    upward_rule: str = "budget"
    max_upward_kappa: int = 8


@dataclass
class ILCAConfig:
    enabled: bool = True
    skip_step2: bool = False
    root_function: str = "main"
    auto_root: bool = False


@dataclass
class CatalogConfig:
    path: str = ""


@dataclass
class AppConfig:
    extract_tool: str = "binwalk"
    jobs: int = 1
    ida_path: str = ""
    llm: LLMConfig = field(default_factory=LLMConfig)
    fblg: FBLGConfig = field(default_factory=FBLGConfig)
    ilca: ILCAConfig = field(default_factory=ILCAConfig)
    catalog: CatalogConfig = field(default_factory=CatalogConfig)

    def to_dict(self) -> Dict[str, Any]:
        payload = asdict(self)
        llm_dict = payload.get("llm")
        if isinstance(llm_dict, dict) and llm_dict.get("api_key_value"):
            llm_dict["api_key_value"] = "***REDACTED***"
        return payload


def load_config(path: str | Path | None) -> AppConfig:
    config = AppConfig()
    if path is None or not Path(path).exists():
        return config
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    if "extract_tool" in data:
        config.extract_tool = str(data["extract_tool"])
    if "jobs" in data:
        config.jobs = int(data["jobs"])
    if "ida_path" in data:
        config.ida_path = str(data["ida_path"] or "")
    for key, value in (data.get("llm") or {}).items():
        if hasattr(config.llm, key):
            if key in {"timeout_seconds", "concurrency"}:
                value = int(value or 0)
            elif key == "require_pairs":
                value = bool(value)
            elif key in {"thinking", "reasoning_effort"}:
                value = str(value or "").strip()
            setattr(config.llm, key, value)
    for key, value in (data.get("fblg") or {}).items():
        if hasattr(config.fblg, key):
            if key == "max_upward_kappa":
                value = int(value or 0)
            setattr(config.fblg, key, value)
    for key, value in (data.get("ilca") or {}).items():
        if hasattr(config.ilca, key):
            if key == "root_function":
                value = str(value or "main")
            elif key in {"enabled", "skip_step2", "auto_root"}:
                value = bool(value)
            setattr(config.ilca, key, value)
    for key, value in (data.get("catalog") or {}).items():
        if hasattr(config.catalog, key):
            setattr(config.catalog, key, str(value or ""))
    return config
