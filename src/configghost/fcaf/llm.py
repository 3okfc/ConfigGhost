"""CAF Identifier Stage 2 (SAI): queries the LLM with Appendix D semantic-anchor prompts to select paired read/write primitives."""

from __future__ import annotations

import json
import re
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

from ..fblg.import_boundary import is_stripped_local_name
from .llm_providers import (
    extract_openai_message_text,
    resolve_provider_adapter,
)
from .pairs import (
    merge_anchors,
    parse_config_anchors,
    parse_config_functions,
    parse_config_pairs,
    salvage_anchors_from_text,
    salvage_functions_from_text,
    salvage_pairs_from_text,
)

SYSTEM_PROMPT = (
    "You analyze router/IoT firmware function symbols. Identify ONLY device-wide persistent "
    "configuration storage primitive APIs that read or write a single configuration attribute "
    "(key/value). These are the canonical low-level pairs that higher-level helpers ultimately use. "
    "Do NOT list whole-archive backup/restore/export/import/upload/download APIs. "
    "Do NOT list service-specific, protocol-specific, "
    "daemon-local, driver-local, or business-domain configuration helpers. "
    "Both names of each pair MUST be present in the supplied symbol list. Return ONLY JSON."
)

PAIR_POLICY = [
    "Return only primitive/abstract APIs that get or set one persistent configuration attribute (a key/value), not a whole configuration file or archive.",
    "Each get/read MUST be paired with a symmetrically named set/write in the same generic namespace or stem (e.g. nvram_get with nvram_set). Do not return a get without its matching set, or a set without its matching get.",
    "REJECT any pair whose name encodes a specific feature, subsystem, protocol, application, driver, interface, account, credential, or network object—these are wrappers recovered later by the FBLG.",
    "REJECT runtime-state accessors (status, state, cached, current, last) rather than persistent storage.",
    "REJECT whole-file or whole-archive transfer APIs (download, upload, export, import, backup, restore).",
    "Both names of every returned pair MUST appear verbatim in the supplied symbol list (after .plt./j_/imp_ prefix stripping).",
    "If a binary contains no single-attribute persistent get/set primitive, return an empty list; prefer precision over recall.",
]

UNPAIRED_SYSTEM_PROMPT = (
    "You analyze router/IoT firmware function symbols. Identify ONLY device-wide persistent "
    "configuration storage primitive APIs that read or write a single configuration attribute "
    "(key/value). These are the canonical low-level get/set primitives that higher-level helpers "
    "ultimately use. Do NOT list whole-archive backup/restore/export/import/upload/download APIs. "
    "Do NOT list service-specific, protocol-specific, daemon-local, driver-local, or "
    "business-domain configuration helpers. Each returned name MUST be present in the supplied "
    "symbol list. Return ONLY JSON."
)

FUNCTION_POLICY = [
    "Return only primitive/abstract APIs that get or set one persistent configuration attribute (a key/value), not a whole configuration file or archive.",
    "A get/read or set/write may be returned alone. If a symmetrically named counterpart exists in the symbol list, report both as separate items. If only one side exists, report that one. Do not invent a missing counterpart, and do not drop a valid primitive just because its counterpart is absent.",
    "REJECT any function whose name encodes a specific feature, subsystem, protocol, application, driver, interface, account, credential, or network object—these are wrappers recovered later by the FBLG.",
    "REJECT runtime-state accessors (status, state, cached, current, last) rather than persistent storage.",
    "REJECT whole-file or whole-archive transfer APIs (download, upload, export, import, backup, restore).",
    "Every returned name MUST appear verbatim in the supplied symbol list (after .plt./j_/imp_ prefix stripping).",
    "If a binary contains no single-attribute persistent get/set primitive, return an empty list; prefer precision over recall.",
]

PAIR_OUTPUT_SCHEMA = {"config_pairs": [{"get": "<name>", "set": "<name>"}]}
FUNCTION_OUTPUT_SCHEMA = {"config_functions": [{"name": "<name>", "operation": "get|set"}]}
PAIR_RETRY_HINT = '{"config_pairs":[{"get":"name_get","set":"name_set"}]}'
FUNCTION_RETRY_HINT = '{"config_functions":[{"name":"name_get","operation":"get"}]}'

_MD_FENCE_RE = re.compile(r"```(?:json|JSON)?\s*([\s\S]*?)```")
_THINK_RE = re.compile(r"<think>[\s\S]*?</think>", re.IGNORECASE)

LlmCall = Callable[[List[Dict[str, str]]], Dict[str, Any]]

_llm_gate: threading.Semaphore | None = None
_llm_gate_lock = threading.Lock()


def configure_llm_concurrency(limit: int) -> None:
    global _llm_gate
    with _llm_gate_lock:
        n = int(limit or 0)
        _llm_gate = threading.Semaphore(n) if n > 1 else None


def identify_pairs(
    names: List[str],
    *,
    model: str,
    base_url: str,
    api_key: str,
    provider: str = "",
    timeout_seconds: int = 600,
    llm_call: LlmCall | None = None,
    thinking: str = "enabled",
    reasoning_effort: str = "high",
    require_pairs: bool = True,
) -> Dict[str, Any]:
    """Query the LLM under the Appendix D pairing criteria and intersect results with exported symbols."""
    names = [name for name in names if name and not is_stripped_local_name(name)]
    if require_pairs:
        system = SYSTEM_PROMPT
        user_body = {
            "pair_policy": PAIR_POLICY,
            "output_schema": PAIR_OUTPUT_SCHEMA,
            "symbols": names,
        }
        retry_hint = PAIR_RETRY_HINT
    else:
        system = UNPAIRED_SYSTEM_PROMPT
        user_body = {
            "function_policy": FUNCTION_POLICY,
            "output_schema": FUNCTION_OUTPUT_SCHEMA,
            "symbols": names,
        }
        retry_hint = FUNCTION_RETRY_HINT
    messages = [
        {"role": "system", "content": system},
        {"role": "user", "content": json.dumps(user_body, ensure_ascii=False)},
    ]
    caller = llm_call or (
        lambda payload: call_llm(
            payload,
            model=model,
            base_url=base_url,
            api_key=api_key,
            provider=provider,
            timeout=timeout_seconds,
            thinking=thinking,
            reasoning_effort=reasoning_effort,
            json_retry_hint=retry_hint,
        )
    )
    symbol_set = set(names)
    try:
        llm_json = caller(messages)
        return _accept_identify(llm_json, symbol_set, require_pairs, salvaged=False)
    except ValueError as error:
        raw = str(getattr(error, "raw_content", "") or "")
        if raw:
            try:
                parsed = extract_json_object(raw)
                accepted = _accept_identify(parsed, symbol_set, require_pairs, salvaged=True)
                if accepted["pairs"] or accepted["anchors"]:
                    return accepted
            except Exception:
                pass
            if require_pairs:
                salvaged = salvage_pairs_from_text(raw, symbol_set)
                anchors = salvage_anchors_from_text(raw, symbol_set)
            else:
                salvaged = []
                anchors = salvage_functions_from_text(raw, symbol_set)
            if salvaged or anchors:
                return {"pairs": salvaged, "anchors": anchors, "salvaged": True, "error": None}
        return {"pairs": [], "anchors": [], "salvaged": False, "error": str(error)}


def _accept_identify(
    llm_json: Dict[str, Any],
    symbol_set: set[str],
    require_pairs: bool,
    *,
    salvaged: bool,
) -> Dict[str, Any]:
    if require_pairs:
        pairs = parse_config_pairs(llm_json, symbol_set)
        anchors = parse_config_anchors(llm_json, symbol_set)
    else:
        pairs = []
        anchors = merge_anchors(
            parse_config_functions(llm_json, symbol_set),
            parse_config_anchors(llm_json, symbol_set),
        )
    return {"pairs": pairs, "anchors": anchors, "salvaged": salvaged, "error": None}


def _try_parse(snippet: str) -> Optional[Dict[str, Any]]:
    snippet = snippet.strip()
    if not snippet:
        return None
    try:
        obj = json.loads(snippet)
    except json.JSONDecodeError:
        return None
    if isinstance(obj, dict):
        return obj
    if isinstance(obj, list):
        sample = [item for item in obj[:3] if isinstance(item, dict)]
        if sample and all("operation" in item and "get" not in item for item in sample):
            return {"config_functions": obj}
        return {"config_pairs": obj}
    return None


def _scan_balanced_blocks(text: str, open_ch: str, close_ch: str) -> List[str]:
    blocks: List[str] = []
    depth = 0
    start = -1
    in_str = False
    esc = False
    for index, char in enumerate(text):
        if in_str:
            if esc:
                esc = False
            elif char == "\\":
                esc = True
            elif char == '"':
                in_str = False
            continue
        if char == '"':
            in_str = True
            continue
        if char == open_ch:
            if depth == 0:
                start = index
            depth += 1
        elif char == close_ch and depth > 0:
            depth -= 1
            if depth == 0 and start != -1:
                blocks.append(text[start : index + 1])
                start = -1
    return blocks


def extract_json_object(text: str) -> Dict[str, Any]:
    if not text:
        raise ValueError("LLM response is empty")
    cleaned = _THINK_RE.sub("", text.strip()).strip()
    obj = _try_parse(cleaned)
    if obj is not None:
        return obj
    candidates: List[Dict[str, Any]] = []
    for snippet in _MD_FENCE_RE.findall(cleaned):
        parsed = _try_parse(snippet)
        if parsed is not None:
            candidates.append(parsed)
    for snippet in _scan_balanced_blocks(cleaned, "{", "}"):
        parsed = _try_parse(snippet)
        if parsed is not None:
            candidates.append(parsed)
    for snippet in _scan_balanced_blocks(cleaned, "[", "]"):
        parsed = _try_parse(snippet)
        if parsed is not None:
            candidates.append(parsed)
    if not candidates:
        raise ValueError("LLM response did not contain a JSON object")

    def score(document: Dict[str, Any]) -> int:
        pairs = document.get("config_pairs")
        functions = document.get("config_functions")
        return (len(pairs) if isinstance(pairs, list) else 0) + (
            len(functions) if isinstance(functions, list) else 0
        )

    candidates.sort(key=score, reverse=True)
    return candidates[0]


def chat_completions_url(
    base_url: str,
    *,
    provider: str = "",
    model: str = "",
) -> str:
    adapter = resolve_provider_adapter(provider=provider, base_url=base_url, model=model)
    return adapter.endpoint_url(base_url)


def chat_headers(
    base_url: str,
    api_key: str,
    *,
    provider: str = "",
    model: str = "",
) -> Dict[str, str]:
    adapter = resolve_provider_adapter(provider=provider, base_url=base_url, model=model)
    return adapter.headers(api_key)


def message_text(message: Dict[str, Any]) -> str:
    return extract_openai_message_text(message)


def _request_payloads(
    model: str,
    messages: List[Dict[str, str]],
    temperature: float,
    *,
    provider: str = "",
    base_url: str = "",
    thinking: str = "enabled",
    reasoning_effort: str = "high",
) -> List[Dict[str, Any]]:
    adapter = resolve_provider_adapter(provider=provider, base_url=base_url, model=model)
    return adapter.build_payloads(
        model,
        messages,
        temperature,
        thinking=thinking,
        reasoning_effort=reasoning_effort,
    )


def call_llm(
    messages: List[Dict[str, str]],
    *,
    model: str,
    base_url: str,
    api_key: str,
    provider: str = "",
    timeout: int = 600,
    max_retries: int = 2,
    thinking: str = "enabled",
    reasoning_effort: str = "high",
    json_retry_hint: str = PAIR_RETRY_HINT,
) -> Dict[str, Any]:
    if not base_url:
        raise ValueError("llm.base_url is empty")
    gate = _llm_gate
    if gate is not None:
        gate.acquire()
    try:
        return _call_llm_unlocked(
            messages,
            model=model,
            base_url=base_url,
            api_key=api_key,
            provider=provider,
            timeout=timeout,
            max_retries=max_retries,
            thinking=thinking,
            reasoning_effort=reasoning_effort,
            json_retry_hint=json_retry_hint,
        )
    finally:
        if gate is not None:
            gate.release()


def _call_llm_unlocked(
    messages: List[Dict[str, str]],
    *,
    model: str,
    base_url: str,
    api_key: str,
    provider: str = "",
    timeout: int = 600,
    max_retries: int = 2,
    thinking: str = "enabled",
    reasoning_effort: str = "high",
    json_retry_hint: str = PAIR_RETRY_HINT,
) -> Dict[str, Any]:
    adapter = resolve_provider_adapter(provider=provider, base_url=base_url, model=model)
    url = adapter.endpoint_url(base_url)
    headers = adapter.headers(api_key)

    def post(body: Dict[str, Any]) -> Dict[str, Any]:
        data = json.dumps(body).encode("utf-8")
        request = urllib.request.Request(url, data=data, headers=headers, method="POST")
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))

    last_error: Optional[Exception] = None
    last_raw = ""
    for attempt in range(max_retries + 1):
        messages_to_send: List[Dict[str, str]] = list(messages)
        if attempt > 0:
            messages_to_send.append(
                {
                    "role": "user",
                    "content": (
                        "Your previous response was truncated or could not be parsed as JSON. "
                        "Respond with ONLY a single compact JSON object of the form "
                        f"{json_retry_hint}. "
                        "Keep the list concise. No markdown, no commentary."
                    ),
                }
            )
        temperature = 0.0 if attempt == 0 else min(0.2 * attempt, 0.4)
        response: Optional[Dict[str, Any]] = None
        for payload in adapter.build_payloads(
            model,
            messages_to_send,
            temperature,
            thinking=thinking,
            reasoning_effort=reasoning_effort,
        ):
            try:
                response = post(payload)
                break
            except urllib.error.HTTPError as error:
                last_error = error
                if error.code not in (400, 404, 422):
                    break
            except Exception as error:
                last_error = error
                break
        if response is None:
            continue
        try:
            content = adapter.extract_text(response)
            last_raw = content
            if not content.strip():
                last_error = ValueError("LLM returned empty content")
                continue
            return extract_json_object(content)
        except ValueError as error:
            last_error = error
            continue
    failure = ValueError(
        f"LLM call failed after {max_retries + 1} attempts: {last_error}. "
        f"Last content sample: {last_raw[:200]!r}"
    )
    failure.raw_content = last_raw
    raise failure


@dataclass(frozen=True)
class LLMConnectionResult:

    ok: bool
    latency_ms: float
    status_code: int = 0
    reply_preview: str = ""
    error: str = ""
    endpoint: str = ""


def _extract_error_detail(body: str) -> str:
    text = (body or "").strip()
    if not text:
        return ""
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            err = parsed.get("error")
            if isinstance(err, dict) and err.get("message"):
                return str(err["message"])
            if isinstance(err, str) and err:
                return err
            if parsed.get("message"):
                return str(parsed["message"])
    except Exception:
        pass
    return text[:220]


def test_llm_connection(
    *,
    model: str,
    base_url: str,
    api_key: str,
    provider: str = "",
    timeout: int = 20,
    transport: Optional[
        Callable[[str, Dict[str, str], Dict[str, Any], int], Tuple[int, str]]
    ] = None,
) -> LLMConnectionResult:
    adapter = resolve_provider_adapter(provider=provider, base_url=base_url, model=model)
    url = adapter.endpoint_url(base_url) if base_url else ""
    if not url:
        return LLMConnectionResult(
            ok=False,
            latency_ms=0.0,
            error="LLM base URL is empty",
            endpoint="",
        )
    if not (model or "").strip():
        return LLMConnectionResult(
            ok=False,
            latency_ms=0.0,
            error="LLM model name is empty",
            endpoint=url,
        )

    headers = adapter.headers(api_key)
    payloads = adapter.build_probe_payloads(model)

    def _default_transport(
        target_url: str,
        req_headers: Dict[str, str],
        body: Dict[str, Any],
        req_timeout: int,
    ) -> Tuple[int, str]:
        data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(target_url, data=data, headers=req_headers, method="POST")
        with urllib.request.urlopen(req, timeout=req_timeout) as resp:
            return int(getattr(resp, "status", 200)), resp.read().decode("utf-8", errors="replace")

    send = transport or _default_transport
    start = time.perf_counter()
    last_code = 0
    last_error = ""

    for payload in payloads:
        try:
            status_code, raw_body = send(url, headers, payload, timeout)
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            if 200 <= status_code < 300:
                reply_preview = ""
                try:
                    parsed = json.loads(raw_body)
                    reply_preview = adapter.extract_text(parsed).strip().replace("\n", " ")[:60]
                except Exception:
                    reply_preview = raw_body.strip().replace("\n", " ")[:60]
                return LLMConnectionResult(
                    ok=True,
                    latency_ms=round(elapsed_ms, 1),
                    status_code=status_code,
                    reply_preview=reply_preview or "OK",
                    endpoint=url,
                )
            last_code = status_code
            detail = _extract_error_detail(raw_body)
            last_error = f"HTTP {status_code}: {detail}" if detail else f"HTTP {status_code}"
            if status_code not in (400, 422):
                break
        except urllib.error.HTTPError as err:
            last_code = int(err.code)
            try:
                err_body = err.read().decode("utf-8", errors="replace")
            except Exception:
                err_body = ""
            detail = _extract_error_detail(err_body)
            if last_code in (401, 403):
                last_error = f"authentication failed (HTTP {last_code}): {detail or 'API key rejected'}"
                break
            if last_code == 404:
                last_error = f"endpoint or model not found (HTTP 404): {detail or model}"
                break
            if last_code == 429:
                last_error = f"rate limit or quota exceeded (HTTP 429): {detail or 'rate limit / quota exceeded'}"
                break
            last_error = f"HTTP {last_code}: {detail or err.reason}"
            if last_code not in (400, 422):
                break
        except urllib.error.URLError as err:
            last_error = f"connection failed: {err.reason}"
            break
        except TimeoutError:
            last_error = f"request timed out ({timeout}s)"
            break
        except Exception as err:
            last_error = f"{type(err).__name__}: {err}"
            break

    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return LLMConnectionResult(
        ok=False,
        latency_ms=round(elapsed_ms, 1),
        status_code=last_code,
        error=last_error or "unknown error",
        endpoint=url,
    )
