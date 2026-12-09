"""CAF Identifier Stage 3 (FBLG): separates local function definitions from external imports and PLT trampolines."""

from __future__ import annotations

from typing import Any, Iterable, Mapping, Optional

KIND_LOCAL = "local_definition"
KIND_THUNK = "internal_thunk"
KIND_IMPORT = "external_import"

PLT_SEGMENTS = {
    ".plt",
    ".plt.got",
    ".plt.sec",
    ".MIPS.stubs",
    "extern",
    ".extern",
    ".idata",
    "UNDEF",
    "*UND*",
}

IMPORT_PREFIXES = ("__imp_", ".plt.", "imp_", "j_")
TRAMPOLINE_INSN_MAX = 6

STDLIB_FUNCTIONS = {
    "abort",
    "abs",
    "access",
    "atexit",
    "atof",
    "atoi",
    "atol",
    "bind",
    "bsearch",
    "calloc",
    "chdir",
    "chmod",
    "chown",
    "clearerr",
    "clone",
    "close",
    "closedir",
    "closelog",
    "connect",
    "dlclose",
    "dlopen",
    "dlsym",
    "dup",
    "dup2",
    "execl",
    "execle",
    "execlp",
    "execv",
    "execve",
    "execvp",
    "exit",
    "fclose",
    "fcntl",
    "fdopen",
    "feof",
    "ferror",
    "fflush",
    "fgetc",
    "fgetpos",
    "fgets",
    "fileno",
    "fopen",
    "fork",
    "fprintf",
    "fputc",
    "fputs",
    "fread",
    "free",
    "freopen",
    "fscanf",
    "fseek",
    "fsetpos",
    "fstat",
    "ftell",
    "fwrite",
    "getcwd",
    "getenv",
    "getgid",
    "getpid",
    "gets",
    "gettimeofday",
    "getuid",
    "htonl",
    "htons",
    "inet_addr",
    "inet_aton",
    "inet_ntoa",
    "ioctl",
    "isatty",
    "kill",
    "listen",
    "localtime",
    "lseek",
    "lstat",
    "malloc",
    "memchr",
    "memcmp",
    "memcpy",
    "memmove",
    "memset",
    "mkdir",
    "mmap",
    "mmap64",
    "mktime",
    "msync",
    "munmap",
    "ntohl",
    "ntohs",
    "open",
    "open64",
    "openat",
    "opendir",
    "openlog",
    "perror",
    "printf",
    "pthread_create",
    "pthread_join",
    "pthread_mutex_lock",
    "pthread_mutex_unlock",
    "putchar",
    "putenv",
    "puts",
    "qsort",
    "raise",
    "read",
    "readdir",
    "realloc",
    "recv",
    "recvfrom",
    "recvmsg",
    "remove",
    "rename",
    "rewind",
    "rmdir",
    "scanf",
    "select",
    "send",
    "sendmsg",
    "sendto",
    "setenv",
    "setgid",
    "setuid",
    "signal",
    "sleep",
    "snprintf",
    "socket",
    "sprintf",
    "sscanf",
    "stat",
    "strcasecmp",
    "strcat",
    "strchr",
    "strcmp",
    "strcpy",
    "strdup",
    "strerror",
    "strftime",
    "strlcat",
    "strlcpy",
    "strlen",
    "strncasecmp",
    "strncat",
    "strncmp",
    "strncpy",
    "strrchr",
    "strstr",
    "strtod",
    "strtok",
    "strtok_r",
    "strtol",
    "strtoul",
    "system",
    "time",
    "unlink",
    "usleep",
    "vfork",
    "vfprintf",
    "vprintf",
    "vsnprintf",
    "vsprintf",
    "vsscanf",
    "write",
    "__errno_location",
    "errno",
}

LIBRARY_NAME_PREFIXES = ("cjson_",)


def raw_function_name(name: str) -> str:
    return str(name or "").strip().split("@", 1)[0].strip()


def canonical_name(name: str) -> str:
    value = raw_function_name(name)
    for prefix in IMPORT_PREFIXES:
        if value.startswith(prefix):
            value = value[len(prefix) :]
    if value.startswith("."):
        value = value[1:]
    return value.strip()


def looks_like_import_name(name: str) -> bool:
    raw = raw_function_name(name)
    if not raw:
        return False
    if raw.startswith("."):
        return True
    return raw.startswith(IMPORT_PREFIXES)


def _complexity_field(raw: Mapping[str, Any], key: str) -> int:
    complexity = raw.get("complexity")
    if isinstance(complexity, Mapping):
        try:
            return int(complexity.get(key) or 0)
        except (TypeError, ValueError):
            return 0
    if key == "cyclomatic":
        try:
            return int(complexity or 0)
        except (TypeError, ValueError):
            return 0
    return 0


def _callret_target(token: str) -> str:
    text = str(token or "")
    if not text.startswith("callret:"):
        return ""
    return text.rsplit(":", 1)[-1]


def is_import_trampoline(
    raw: Mapping[str, Any] | None = None,
    *,
    name: str = "",
    outgoing_names: Iterable[str] = (),
) -> bool:
    record = raw or {}
    label = str(record.get("name") or name or "")
    if not label or looks_like_import_name(label):
        return False
    if record.get("is_import") or record.get("imported") or record.get("is_external"):
        return False
    instructions = _complexity_field(record, "instructions")
    cyclomatic = _complexity_field(record, "cyclomatic")
    if instructions > TRAMPOLINE_INSN_MAX:
        return False
    if instructions == 0 and cyclomatic > 1:
        return False
    cleaned = canonical_name(label)
    if not cleaned:
        return False
    targets = {str(item) for item in outgoing_names if item}
    local = record.get("local_flows", {}) or {}
    for token in local.get("return_deps", []) or []:
        target = _callret_target(str(token))
        if target:
            targets.add(target)
    for target in targets:
        if looks_like_import_name(target) and canonical_name(target) == cleaned:
            return True
    return False


def is_plt_segment(segment_name: str) -> bool:
    text = str(segment_name or "").strip()
    if not text:
        return False
    if text in PLT_SEGMENTS:
        return True
    lowered = text.lower()
    return lowered.startswith(".plt") or lowered in {"extern", ".extern", ".idata", ".mips.stubs"}


def is_stdlib_name(name: str) -> bool:
    cleaned = canonical_name(name).lower().lstrip("_")
    if cleaned in STDLIB_FUNCTIONS:
        return True
    return any(cleaned.startswith(prefix) for prefix in LIBRARY_NAME_PREFIXES)


def is_stripped_local_name(name: str) -> bool:
    cleaned = canonical_name(name).lower()
    return cleaned.startswith("sub_") or cleaned.startswith("fun_")


def classify_from_record(raw: Mapping[str, Any] | None = None, *, name: str = "") -> str:
    record = raw or {}
    label = str(record.get("name") or name or "")
    if record.get("is_import") or record.get("imported") or record.get("is_external"):
        if record.get("is_thunk") and record.get("kind") == KIND_THUNK:
            return KIND_THUNK
        return KIND_IMPORT
    if record.get("defined") is False:
        return KIND_IMPORT
    kind = str(record.get("kind") or "")
    if kind in {KIND_LOCAL, KIND_THUNK, KIND_IMPORT}:
        return kind
    if looks_like_import_name(label):
        return KIND_IMPORT
    return KIND_LOCAL


def classify_from_name(
    name: str,
    *,
    defined: Optional[bool] = None,
    imported: Optional[bool] = None,
    segment: str = "",
) -> str:
    if imported is True or defined is False:
        return KIND_IMPORT
    if is_plt_segment(segment):
        return KIND_IMPORT
    if looks_like_import_name(name):
        return KIND_IMPORT
    return KIND_LOCAL


def is_member_eligible(
    name: str,
    *,
    kind: str = "",
    defined: Optional[bool] = None,
    imported: Optional[bool] = None,
    is_import: bool = False,
    is_external: bool = False,
    is_thunk: bool = False,
) -> bool:
    resolved = kind or classify_from_name(
        name, defined=defined, imported=imported or is_import or is_external
    )
    if is_thunk and resolved != KIND_LOCAL:
        return False
    return resolved == KIND_LOCAL


def drop_non_members(names: Iterable[str]) -> list[str]:
    return [str(name) for name in names if is_member_eligible(str(name))]
