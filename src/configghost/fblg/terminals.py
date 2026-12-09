"""CAF Identifier Stage 3 (FBLG): models low-level state-access witnesses W=(o, r, rho) across file/device, global-state, and IPC channels (Eq. 1-2)."""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Mapping, MutableMapping, Set, Tuple

from .import_boundary import canonical_name, looks_like_import_name

FILE_IO = ("read", "fread", "write", "fwrite", "pread", "pwrite", "pread64", "pwrite64")
HTTP_SEND = {"send", "sendto", "sendmsg"}
NETWORK_IO = (
    "recv",
    "recvfrom",
    "recvmsg",
)
CHAR_DEVICE_HINTS = (
    "/dev/nvram",
    "/dev/mtd",
    "/dev/mtdblock",
    "/dev/mmcblk",
    "/dev/cfi",
    "/dev/flash",
)
DATA_SECTIONS = (".data", ".bss", ".sdata", ".sbss", "common")

STRONG_WRITE = {
    "write",
    "pwrite",
    "pwrite64",
    "pwritev",
    "fwrite",
    "ioctl",
    "msync",
}
STRONG_READ = {
    "read",
    "pread",
    "pread64",
    "preadv",
    "fread",
    "ioctl",
    "recv",
    "recvfrom",
    "recvmsg",
}
STDIO_WRITE = {"fputc", "fputs", "fprintf", "vfprintf", "fwrite"}
FILE_OPEN = {"open", "open64", "fopen", "openat"}
CHAR_MAP = {"mmap", "mmap64"}
SOCKET_CONFIG = {"setsockopt"}
MEMCPY_STORE = {"memcpy", "memmove", "mempcpy", "bcopy"}
MODELED_CONFIG_PREFIXES = ("uci_", "apmib_", "mib_", "iconfig_")
MODELED_CONFIG_EXACT = {"config_get", "config_set", "bl_get_config", "bl_set_config"}
MODELED_CONFIG_SUFFIXES = ("get_config", "set_config")
PERSIST_FUNCS = {
    "uci_save",
    "flash_write",
    "flash_write_raw_mib",
    "apmib_update",
    "apmib_updateflash",
    "mib_update",
    "mib_save",
    "mib_commit",
    "nvram_commit",
}
FORMAT_ONLY_CALLEES = {
    "sprintf",
    "snprintf",
    "vsprintf",
    "vsnprintf",
    "strcmp",
    "strncmp",
    "strcasecmp",
    "strncasecmp",
    "strlen",
    "strcpy",
    "strncpy",
    "strcat",
    "strncat",
    "strchr",
    "strrchr",
    "strstr",
    "memset",
    "memcpy",
    "memmove",
    "memcmp",
}


def syscall_name(name: str) -> str:
    return canonical_name(name).lower()


def is_import_stub(name: str) -> bool:
    return looks_like_import_name(name)


def callret_callee(token: str) -> str:
    text = str(token or "")
    if not text.startswith("callret:"):
        return ""
    return syscall_name(text.split(":")[-1])


def is_char_device_path(value: str) -> bool:
    text = str(value or "")
    return any(hint in text for hint in CHAR_DEVICE_HINTS)


def is_runtime_storage_path(value: str) -> bool:
    text = str(value or "").strip().lower()
    if not text:
        return False
    if "/var/run" in text:
        return True
    if text == "/tmp" or text.startswith("/tmp/") or "/tmp/" in text:
        return True
    name = text.rsplit("/", 1)[-1]
    if name.endswith(".status") or ".status." in name:
        return True
    return False


def is_path_literal(value: str) -> bool:
    text = str(value or "").strip()
    if not text:
        return False
    if is_char_device_path(text) or is_runtime_storage_path(text):
        return True
    return text.startswith("/")


def is_runtime_only_store(literals: Iterable[str]) -> bool:
    paths = [str(value) for value in literals if is_path_literal(str(value))]
    if not paths:
        return False
    if any(is_char_device_path(value) for value in paths):
        return False
    return all(is_runtime_storage_path(value) for value in paths)


def literal_values(tokens: Iterable[str]) -> List[str]:
    values: List[str] = []
    for token in tokens:
        text = str(token or "")
        if text.startswith("literal:"):
            values.append(text.split(":", 1)[-1])
    return values


def is_stripped_name(name: str) -> bool:
    return syscall_name(name).startswith("sub_")


def is_modeled_config_family(name: str) -> bool:
    cleaned = syscall_name(name)
    if cleaned in MODELED_CONFIG_EXACT:
        return True
    if cleaned.startswith("config_get") or cleaned.startswith("config_set"):
        return True
    if any(cleaned.endswith(suffix) for suffix in MODELED_CONFIG_SUFFIXES):
        return True
    return any(cleaned.startswith(prefix) for prefix in MODELED_CONFIG_PREFIXES)


def is_persist_function(name: str) -> bool:
    return syscall_name(name) in PERSIST_FUNCS


def pointer_facts(
    boundary_facts: Iterable[str],
    pointer_params: Iterable[int],
    param_count: int = 0,
) -> Set[str]:
    facts: Set[str] = set()
    for param in pointer_params:
        try:
            slot = int(param)
        except (TypeError, ValueError):
            continue
        if slot <= 0:
            continue
        facts.add(f"arg:{slot}")
        facts.add(f"mem:{slot}")
    if facts:
        return facts
    boundary = {str(fact) for fact in boundary_facts if str(fact).startswith(("arg:", "mem:"))}
    if boundary:
        return boundary
    return {f"arg:{index}" for index in range(1, max(0, int(param_count)) + 1)}


def input_facts(boundary_facts: Iterable[str]) -> Set[str]:
    return {str(fact) for fact in boundary_facts if str(fact).startswith(("arg:", "mem:"))}


def output_facts(boundary_facts: Iterable[str], return_pointer: bool = False) -> Set[str]:
    facts = {str(fact) for fact in boundary_facts if str(fact) == "ret" or str(fact).startswith("mem:")}
    if return_pointer:
        facts.add("ret")
    return facts


def _tokens_from_raw(raw: Mapping[str, Any]) -> Tuple[Set[str], Set[str]]:
    local = raw.get("local_flows", {}) or {}
    tokens: Set[str] = set()
    for value in local.get("return_deps", []) or []:
        tokens.add(str(value))
    memory_outputs = local.get("memory_outputs", {}) or {}
    if isinstance(memory_outputs, Mapping):
        for dependencies in memory_outputs.values():
            for value in dependencies or []:
                tokens.add(str(value))
    global_writes = local.get("global_writes", {}) or {}
    if isinstance(global_writes, Mapping):
        for storage, dependencies in global_writes.items():
            tokens.add(str(storage))
            for value in dependencies or []:
                tokens.add(str(value))
    for call in local.get("calls", []) or local.get("store_calls", []) or []:
        if isinstance(call, Mapping):
            tokens.add(f"callret:persisted:0:0:{call.get('callee_name') or call.get('name') or ''}")
            for argument in call.get("args", []) or []:
                if not isinstance(argument, Mapping):
                    continue
                for value in argument.get("deps", []) or []:
                    tokens.add(str(value))
                literal = argument.get("literal")
                if literal is not None:
                    tokens.add(f"literal:{literal}")
    callees = {callret_callee(token) for token in tokens if callret_callee(token)}
    return tokens, callees


def _boundary(values: Iterable[str]) -> Set[str]:
    return {str(value) for value in values if str(value).startswith(("arg:", "mem:"))}


def collect_store_literals(
    raw: Mapping[str, Any], extra_literals: Iterable[str] = ()
) -> List[str]:
    tokens, _callees = _tokens_from_raw(raw)
    return literal_values(tokens) + [str(value) for value in extra_literals if value]


def complete_store_terminals(
    raw: Mapping[str, Any],
    *,
    extra_callees: Iterable[str] = (),
    extra_literals: Iterable[str] = (),
    char_device: bool = False,
) -> Tuple[Dict[str, Set[str]], Dict[str, Set[str]]]:

    """Identify candidate low-level configuration-store witnesses W=(o, r, rho) for a function (Eq. 1)."""
    def as_sets(key: str) -> Dict[str, Set[str]]:
        value = raw.get(key, {}) or {}
        if not isinstance(value, Mapping):
            return {}
        return {
            str(role): {str(fact) for fact in facts or [] if fact}
            for role, facts in value.items()
        }

    get_terms = as_sets("get_terminals")
    set_terms = as_sets("set_terminals")
    if is_import_stub(str(raw.get("name") or "")):
        return get_terms, set_terms

    local = raw.get("local_flows", {}) or {}
    tokens, callees = _tokens_from_raw(raw)
    callees |= {syscall_name(name) for name in extra_callees if name}
    global_writes = local.get("global_writes", {}) or {}
    has_data = isinstance(global_writes, Mapping) and bool(global_writes)
    return_deps = {str(value) for value in local.get("return_deps", []) or []}
    memory_values: Set[str] = set()
    memory_outputs = local.get("memory_outputs", {}) or {}
    if isinstance(memory_outputs, Mapping):
        for dependencies in memory_outputs.values():
            memory_values.update(str(value) for value in dependencies or [])
    has_storage_source = any(
        token.startswith("storage:") for token in return_deps | memory_values
    )
    has_char_path = char_device or any(
        is_char_device_path(token.split(":", 1)[-1]) for token in tokens if token.startswith("literal:")
    )

    path_literals = collect_store_literals(raw, extra_literals)
    runtime_only = is_runtime_only_store(path_literals)
    has_http_send = bool(callees & HTTP_SEND)
    has_strong_write = bool(callees & STRONG_WRITE)
    has_strong_read = bool(callees & STRONG_READ)
    has_file_write = bool(callees & STDIO_WRITE) and bool(callees & FILE_OPEN)
    if runtime_only:
        has_strong_write = bool(callees & {"ioctl"})
        has_strong_read = bool(callees & {"ioctl"})
        has_file_write = False
        get_terms = {}
        set_terms = {}
    has_mapped_store = bool(callees & CHAR_MAP) and (
        bool(callees & (FILE_OPEN | {"ioctl"})) or has_char_path
    )
    modeled = is_modeled_config_family(str(raw.get("name") or ""))
    stripped = is_stripped_name(str(raw.get("name") or ""))
    tag = str(raw.get("atomic_tag") or "")
    has_mem_out = any(str(key).startswith("mem:") for key in (memory_outputs or {}))
    has_memcpy_store = modeled and tag == "Set-Tag" and bool(callees & MEMCPY_STORE)
    in_memory_set = modeled and tag == "Set-Tag" and (has_mem_out or has_memcpy_store)
    in_memory_get = modeled and tag == "Get-Tag" and (
        has_mem_out
        or bool(local.get("return_pointer"))
        or "ret" in {str(value) for value in raw.get("boundary_facts", []) or []}
    )
    has_socket = bool(callees & SOCKET_CONFIG)
    socket_store = has_socket and (modeled or stripped)
    is_set_store = has_strong_write or has_file_write or has_mapped_store or has_data or (
        has_char_path and (has_strong_write or has_strong_read or bool(callees & CHAR_MAP) or bool(callees & FILE_OPEN))
    ) or in_memory_set or socket_store
    is_get_store = has_strong_read or has_mapped_store or has_storage_source or (
        has_char_path and (has_strong_read or bool(callees & CHAR_MAP) or bool(callees & FILE_OPEN))
    ) or in_memory_get or (
        socket_store and (tag == "Get-Tag" or bool(local.get("return_pointer")) or modeled)
    )
    persist_other = (
        has_data
        or has_char_path
        or has_mapped_store
        or in_memory_set
        or in_memory_get
        or socket_store
        or has_storage_source
    )
    send_only = has_http_send and not (
        has_strong_write or has_strong_read or has_file_write or persist_other
    )
    if send_only:
        is_set_store = False
        is_get_store = False
        get_terms = {}
        set_terms = {}

    boundary = {str(fact) for fact in raw.get("boundary_facts", []) or [] if fact}
    pointers = []
    for value in local.get("pointer_params", []) or []:
        try:
            pointers.append(int(value))
        except (TypeError, ValueError):
            continue
    param_count = int(local.get("param_count") or 0)
    candidates = pointer_facts(boundary, pointers, param_count)
    inputs = input_facts(boundary)
    outputs = output_facts(boundary, bool(local.get("return_pointer")))

    if is_set_store and not set_terms.get("value"):
        value = set()
        if isinstance(global_writes, Mapping):
            for dependencies in global_writes.values():
                value |= _boundary(dependencies or [])
        if not value:
            if in_memory_set and isinstance(memory_outputs, Mapping):
                value = {str(key) for key in memory_outputs if str(key).startswith("mem:")}
            if not value:
                value = set(candidates or inputs)
        if value:
            set_terms.setdefault("value", set()).update(value)
            if not set_terms.get("key"):
                leftover = inputs - value
                if leftover:
                    set_terms.setdefault("key", set()).update(leftover)
                else:
                    keys = {fact for fact in inputs if fact.startswith("arg:")}
                    if keys:
                        set_terms.setdefault("key", set()).update(keys)

    if is_get_store and not get_terms.get("result"):
        result: Set[str] = set()
        if any(token.startswith("storage:") for token in return_deps) or any(
            callret_callee(token) in STRONG_READ for token in return_deps
        ):
            result.add("ret")
        if isinstance(memory_outputs, Mapping):
            for output, dependencies in memory_outputs.items():
                deps = {str(value) for value in dependencies or []}
                if any(token.startswith("storage:") for token in deps) or any(
                    callret_callee(token) in STRONG_READ for token in deps
                ) or (in_memory_get and str(output).startswith("mem:")):
                    result.add(str(output))
        if has_strong_read and not result:
            result = {fact for fact in outputs if fact.startswith("mem:")}
            if "ret" in outputs or local.get("return_pointer"):
                if any(callret_callee(token) in STRONG_READ for token in return_deps):
                    result.add("ret")
        if not result:
            result = set(outputs)
        if result:
            get_terms.setdefault("result", set()).update(result)
            if not get_terms.get("key"):
                keys = {fact for fact in inputs if fact.startswith("arg:")}
                if keys:
                    get_terms.setdefault("key", set()).update(keys)

    return get_terms, set_terms


def apply_store_terminals(
    raw: MutableMapping[str, Any],
    *,
    extra_callees: Iterable[str] = (),
    extra_literals: Iterable[str] = (),
    char_device: bool = False,
) -> MutableMapping[str, Any]:
    get_terms, set_terms = complete_store_terminals(
        raw,
        extra_callees=extra_callees,
        extra_literals=extra_literals,
        char_device=char_device,
    )
    raw["get_terminals"] = {
        role: sorted(facts) for role, facts in get_terms.items() if facts
    }
    raw["set_terminals"] = {
        role: sorted(facts) for role, facts in set_terms.items() if facts
    }
    return raw
