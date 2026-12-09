"""CAF Identifier Stage 1 (CCL): recovers device boot initialization chains from kernel init=, preinit, and inittab."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set

from .elf import ELF_MAGIC, is_elf

BOOT_ENTRY_NAMES = ("preinit", "preinitmt", "rcs")
BOOT_SCRIPT_ELF_NAMES = {"preinit", "preinitmt", "rcs", "rc", "init", "linuxrc"}
BOOT_ENTRY_PATHS = (
    "sbin/preinit",
    "bin/preinit",
    "etc/preinit",
    "usr/sbin/preinit",
    "sbin/preinitMT",
    "bin/preinitMT",
    "etc/preinitMT",
    "sbin/init",
    "bin/init",
    "etc/init.d/rcS",
    "etc/rcS",
    "sbin/rcS",
    "etc/init.d/rcs",
)
KERNEL_NAME_HINTS = (
    "vmlinux",
    "vmlinuz",
    "zimage",
    "uimage",
    "kernel",
    "bzimage",
    "image",
)
INITTAB_SYSINIT = re.compile(
    r"^(?:[^:#]*):(?:[^:]*):sysinit:(.+)$",
    re.IGNORECASE | re.MULTILINE,
)
INIT_CMDLINE = re.compile(rb"(?:^|[\s\x00\"'])(?:rd)?init=([^\s\x00\"']+)")
UIMAGE_MAGIC = b"\x27\x05\x19\x56"
SHELL_SOURCE = re.compile(
    r"(?:^|[\s;`|&])(?:\.|source)\s+(/[A-Za-z0-9_./+-]+|[A-Za-z0-9_./+-]+)",
)
SHELL_EXEC = re.compile(
    r"(?:^|[\s;`|&])exec\s+(/[A-Za-z0-9_./+-]+|[A-Za-z0-9_./+-]+)",
)
ABS_PATH = re.compile(r"(?:^|[\s;`|&])(/[A-Za-z0-9_./+-]+)")
MAX_SCRIPT_DEPTH = 4
SKIP_DIRS = {"proc", "sys", "dev", "tmp"}
MIN_KERNEL_BLOB_BYTES = 256 * 1024
KERNEL_SCAN_BYTES = 8 * 1024 * 1024
KERNEL_SKIP_SUFFIXES = (
    ".squashfs",
    ".jffs2",
    ".cramfs",
    ".romfs",
    ".ubi",
    ".ubifs",
    ".cpio",
    ".tar",
    ".zip",
    ".7z",
    ".gz",
    ".bz2",
    ".xz",
    ".lzma",
    ".lzo",
    ".zst",
)


def _is_regular_file(path: Path) -> bool:
    try:
        return path.is_file()
    except OSError:
        return False


def looks_like_script(path: Path) -> bool:
    if not _is_regular_file(path):
        return False
    try:
        with path.open("rb") as handle:
            head = handle.read(256)
    except OSError:
        return False
    if not head:
        return False
    if head.startswith(b"#!"):
        return True
    if b"\x00" in head:
        return False
    try:
        text = head.decode("utf-8", "ignore")
    except Exception:
        return False
    return text.lstrip().startswith("#") or "init" in text.lower()


def _inside(root: Path, path: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except (ValueError, OSError):
        return False


def normalize(path: Path) -> Path:
    return Path(os.path.normpath(str(path)))


def map_into_root(root: Path, target: str) -> Path:
    relative = target.lstrip("/") if os.path.isabs(target) else target
    return normalize(root / relative)


def resolve_firmware_link(path: Path, root: Path, *, limit: int = 8) -> Path:
    current = path
    seen: Set[Path] = set()
    for _ in range(limit):
        if current in seen:
            break
        seen.add(current)
        if not current.is_symlink():
            break
        try:
            target = os.readlink(current)
        except OSError:
            break
        if os.path.isabs(target):
            nxt = root / target.lstrip("/")
        else:
            nxt = current.parent / target
        if not _inside(root, nxt) and not nxt.exists():
            mapped = map_into_root(root, target)
            if mapped.exists():
                nxt = mapped
        current = normalize(nxt)
    return current


def kernel_search_roots(filesystem_root: Path) -> List[Path]:
    roots = [filesystem_root]
    parent = filesystem_root.parent
    name = parent.name
    if name.startswith("_") or name.endswith(".extracted"):
        roots.append(parent)
    return roots


def extract_kernel_init(filesystem_root: Path | str) -> Optional[str]:
    root = Path(filesystem_root)
    for search_root in kernel_search_roots(root):
        if not search_root.exists():
            continue
        for dirpath, dirnames, filenames in os.walk(search_root):
            dirnames[:] = sorted(name for name in dirnames if name not in SKIP_DIRS)
            for filename in sorted(filenames):
                path = Path(dirpath) / filename
                if not _looks_like_kernel(path):
                    continue
                value = _init_from_bytes(_read_prefix(path, KERNEL_SCAN_BYTES))
                if value:
                    return value
    return None


def _looks_like_kernel(path: Path) -> bool:
    name = path.name.lower()
    if name.endswith(KERNEL_SKIP_SUFFIXES):
        return False
    if not _is_regular_file(path):
        return False
    if any(hint in name for hint in KERNEL_NAME_HINTS):
        return True
    try:
        with path.open("rb") as handle:
            magic = handle.read(4)
        size = path.stat().st_size
    except OSError:
        return False
    if magic == UIMAGE_MAGIC:
        return True
    return magic != ELF_MAGIC and size >= MIN_KERNEL_BLOB_BYTES


def _read_prefix(path: Path, size: int) -> bytes:
    try:
        with path.open("rb") as handle:
            return handle.read(size)
    except OSError:
        return b""


def _init_from_bytes(data: bytes) -> Optional[str]:
    if not data:
        return None
    match = INIT_CMDLINE.search(data)
    if not match:
        return None
    value = match.group(1).decode("ascii", "ignore").strip()
    if value.startswith("/") and len(value) > 1:
        return value
    return None


READ_BD_NAME = "read_bd"
ACOS_SERVICE_NAME = "acos_service"
ACOS_SERVICE_START_MODE = "acos_service start"
READ_BD_PATHS = (
    "sbin/read_bd",
    "bin/read_bd",
    "usr/sbin/read_bd",
    "usr/bin/read_bd",
)


def recover_boot_model(filesystem_root: Path | str) -> Dict[str, Any]:
    """Recover the firmware boot chain from kernel init=, standard startup entries, and inittab sysinit scripts."""
    root = Path(filesystem_root)
    kernel_init = extract_kernel_init(root)
    entries: List[Dict[str, Any]] = []
    seen: Set[str] = set()

    if kernel_init:
        _add_entry(entries, seen, root, kernel_init, source="kernel_init")

    for relative in BOOT_ENTRY_PATHS:
        _add_entry(entries, seen, root, "/" + relative, source="well_known_path")

    for path in _walk_named_boot_files(root):
        _add_entry(entries, seen, root, str(path), source="filesystem_name")

    inittab = _find_inittab(root)
    sysinit_commands: List[str] = []
    if inittab is not None:
        sysinit_commands = parse_inittab_sysinit(inittab.read_text(errors="ignore"))
        for command in sysinit_commands:
            _add_entry(entries, seen, root, command, source="inittab_sysinit")

    _add_read_bd_entries(entries, seen, root)

    return {
        "schema_version": "0.1",
        "kernel_init": kernel_init,
        "inittab": str(inittab) if inittab is not None else None,
        "sysinit_commands": sysinit_commands,
        "entries": entries,
    }


def merge_read_bd_entries(model: Dict[str, Any], filesystem_root: Path | str) -> Dict[str, Any]:
    root = Path(filesystem_root)
    if not root.is_dir():
        return model
    entries = list(model.get("entries") or [])
    seen = {str(entry.get("path") or "") for entry in entries}
    before = len(entries)
    _add_read_bd_entries(entries, seen, root)
    if len(entries) == before:
        return model
    merged = dict(model)
    merged["entries"] = entries
    return merged


def boot_elf_binaries(model: Dict[str, Any]) -> List[str]:
    binaries: List[str] = []
    seen: Set[str] = set()
    for entry in model.get("entries") or []:
        for path in [entry.get("target"), *(entry.get("script_binaries") or [])]:
            if not path:
                continue
            resolved = str(Path(path))
            if resolved in seen or not Path(resolved).is_file() or not is_elf(Path(resolved)):
                continue
            seen.add(resolved)
            binaries.append(resolved)
    return binaries


def parse_boot_modes(boot_mode: str) -> List[str]:
    modes: List[str] = []
    seen: Set[str] = set()
    for part in (boot_mode or "").split(","):
        mode = part.strip()
        if not mode:
            continue
        key = mode.lower()
        if key in seen:
            continue
        seen.add(key)
        modes.append(mode)
    return modes


def boot_modes_for_binary(model: Dict[str, Any], binary: Path | str) -> List[str]:
    target = str(Path(binary).resolve())
    preinit: List[str] = []
    others: List[str] = []
    seen: Set[str] = set()
    for entry in model.get("entries") or []:
        if not entry.get("needs_specialization"):
            continue
        resolved = str(Path(entry.get("target") or "").resolve())
        if resolved != target:
            continue
        mode = str(entry.get("mode") or "").strip()
        if not mode:
            continue
        key = mode.lower()
        if key in seen:
            continue
        seen.add(key)
        if key in {"preinit", "preinitmt"}:
            preinit.append(mode)
        else:
            others.append(mode)
    return preinit + others


def boot_mode_for_binary(model: Dict[str, Any], binary: Path | str) -> Optional[str]:
    modes = boot_modes_for_binary(model, binary)
    return ",".join(modes) if modes else None


def parse_inittab_sysinit(text: str) -> List[str]:
    commands: List[str] = []
    for match in INITTAB_SYSINIT.finditer(text):
        process = match.group(1).strip()
        if not process or process.startswith("#"):
            continue
        command = process.split()[0]
        if command:
            commands.append(command)
    return commands


def expand_script_binaries(script: Path, root: Path, *, depth: int = 0) -> List[str]:
    if depth > MAX_SCRIPT_DEPTH or not script.is_file():
        return []
    try:
        text = script.read_text(errors="ignore")
    except OSError:
        return []
    binaries: List[str] = []
    seen: Set[str] = set()

    def add_path(path: Optional[Path], *, force: bool) -> None:
        if path is None or not path.is_file() or str(path) in seen:
            return
        if looks_like_script(path) and path != script:
            for nested in expand_script_binaries(path, root, depth=depth + 1):
                if nested not in seen:
                    seen.add(nested)
                    binaries.append(nested)
            return
        if not is_elf(path):
            return
        if not force and path.name.lower() not in BOOT_SCRIPT_ELF_NAMES:
            return
        seen.add(str(path))
        binaries.append(str(path))

    for source in SHELL_SOURCE.findall(text):
        add_path(_resolve_script_path(source, script.parent, root), force=True)
    for raw in SHELL_EXEC.findall(text):
        add_path(_resolve_script_path(raw, script.parent, root), force=True)
    for raw in ABS_PATH.findall(text):
        add_path(map_into_root(root, raw), force=False)
    return binaries


def _walk_named_boot_files(root: Path) -> Iterable[Path]:
    if not root.exists():
        return []
    found: List[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [name for name in dirnames if name not in SKIP_DIRS]
        for filename in filenames:
            if filename.lower() in BOOT_ENTRY_NAMES:
                found.append(Path(dirpath) / filename)
    return found


def _find_inittab(root: Path) -> Optional[Path]:
    for relative in ("etc/inittab", "inittab"):
        path = root / relative
        if path.is_file():
            return path
    return None


def _add_read_bd_entries(entries: List[Dict[str, Any]], seen: Set[str], root: Path) -> None:
    if not root.is_dir() or not _startup_elf_mentions(root, READ_BD_NAME):
        return
    mentions_service = _startup_elf_mentions(root, ACOS_SERVICE_NAME)
    for relative in READ_BD_PATHS:
        located = _locate(root, "/" + relative)
        if located is None or not located.is_symlink():
            continue
        target = resolve_firmware_link(located, root)
        if target.name != ACOS_SERVICE_NAME or not is_elf(target):
            continue
        _add_entry(entries, seen, root, "/" + relative, source="startup_exec")
        if mentions_service:
            _add_acos_service_start_entry(entries, seen, target)


def _add_acos_service_start_entry(
    entries: List[Dict[str, Any]], _seen: Set[str], target: Path
) -> None:
    key = str(target)
    for entry in entries:
        if entry.get("mode") == ACOS_SERVICE_START_MODE and str(entry.get("target") or "") == key:
            return
    entries.append(
        {
            "name": ACOS_SERVICE_NAME,
            "path": key,
            "kind": "elf",
            "target": key,
            "mode": ACOS_SERVICE_START_MODE,
            "needs_specialization": True,
            "script_binaries": [],
            "source": "startup_exec",
        }
    )


def _startup_elf_mentions(root: Path, token: str) -> bool:
    needle = token.encode("ascii")
    for path in _startup_elfs(root):
        if _has_exact_c_string(path, needle):
            return True
    return False


def _startup_elfs(root: Path) -> Iterable[Path]:
    found: List[Path] = []
    seen: Set[str] = set()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [name for name in dirnames if name not in SKIP_DIRS]
        for filename in filenames:
            if filename.lower() not in BOOT_SCRIPT_ELF_NAMES:
                continue
            path = Path(dirpath) / filename
            resolved = resolve_firmware_link(path, root) if path.is_symlink() else path
            if not is_elf(resolved):
                continue
            key = str(resolved)
            if key in seen:
                continue
            seen.add(key)
            found.append(resolved)
    return found


def _has_exact_c_string(path: Path, token: bytes) -> bool:
    try:
        data = path.read_bytes()
    except OSError:
        return False
    needle = token + b"\x00"
    start = 0
    while True:
        index = data.find(needle, start)
        if index < 0:
            return False
        if index == 0 or not (32 <= data[index - 1] < 127):
            return True
        start = index + 1


def _add_entry(
    entries: List[Dict[str, Any]],
    seen: Set[str],
    root: Path,
    spec: str,
    *,
    source: str,
) -> None:
    located = _locate(root, spec)
    if located is None:
        return
    key = str(located)
    if key in seen:
        return
    seen.add(key)
    entries.append(_describe_entry(located, root, source=source))


def _locate(root: Path, spec: str) -> Optional[Path]:
    if not spec:
        return None
    raw = spec.strip().split()[0]
    candidates = []
    as_path = Path(raw)
    if as_path.is_absolute() or raw.startswith("/"):
        candidates.append(map_into_root(root, raw))
    else:
        candidates.append(map_into_root(root, "/" + raw.lstrip("./")))
        candidates.append((root / raw).resolve())
        if as_path.exists():
            candidates.append(as_path)
    for candidate in candidates:
        if candidate.exists():
            return candidate
    name = Path(raw).name
    if name:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [item for item in dirnames if item not in SKIP_DIRS]
            if name in filenames:
                return Path(dirpath) / name
    return None


def _describe_entry(path: Path, root: Path, *, source: str) -> Dict[str, Any]:
    mode = path.name
    if path.is_symlink():
        kind = "symlink"
        target = resolve_firmware_link(path, root)
    elif looks_like_script(path):
        kind = "script"
        target = path
    elif is_elf(path):
        kind = "elf"
        target = path
    else:
        kind = "other"
        target = path

    script_binaries: List[str] = []
    if kind == "script":
        script_binaries = expand_script_binaries(path, root)
    elif kind == "symlink" and looks_like_script(target):
        script_binaries = expand_script_binaries(target, root)
    needs_specialization = kind in {"symlink", "elf"} and is_elf(target) and (
        mode.lower() in BOOT_ENTRY_NAMES or (kind == "symlink" and target.name != mode)
    )
    return {
        "name": path.name,
        "path": str(path),
        "kind": kind,
        "target": str(target),
        "mode": mode if needs_specialization else None,
        "needs_specialization": bool(needs_specialization),
        "script_binaries": script_binaries,
        "source": source,
    }


def _resolve_script_path(spec: str, script_dir: Path, root: Path) -> Optional[Path]:
    if spec.startswith("/"):
        mapped = map_into_root(root, spec)
        return mapped if mapped.exists() else None
    relative = script_dir / spec
    if relative.exists():
        return relative
    mapped = map_into_root(root, spec)
    return mapped if mapped.exists() else None
