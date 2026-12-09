"""CAF Identifier Stage 1 (CCL): localizes HTTP/CGI binaries, recursively resolves non-system libraries, and collects startup components."""

from __future__ import annotations

import os
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Dict, List, Optional

from .boot_model import (
    boot_elf_binaries,
    map_into_root,
    normalize,
    recover_boot_model,
    resolve_firmware_link,
)
from .constants import (
    CONFIG_CONSUMER_NAMES,
    is_cgi_script,
    CONFIG_LIBRARY_EXACT,
    CONFIG_LIBRARY_KEYWORDS,
    HTTP_SERVICE_NAMES,
    LIBRARY_PATH_HINTS,
    LIBRARY_SEARCH_DIRS,
    LIBRARY_SUFFIXES,
    SKIP_DIRS,
    STARTUP_ELF_NAMES,
    SYSTEM_LIBRARY_PREFIXES,
    is_busybox_name,
    is_non_config_library,
)
from .elf import elf_identity, is_elf, needed_libraries
from .unpack import UnpackError, resolve_filesystem_root

ORIGIN_MANAGEMENT = "management_seed"
ORIGIN_STARTUP_NAME = "startup_name"
ORIGIN_DEPENDENCY = "dependency"
ORIGIN_BOOT = "boot"
ORIGIN_CONFIG_SCAN = "config_scan"
ORIGIN_CONFIG_CONSUMER = "config_consumer"

CATEGORY_HTTP = "http_service"
CATEGORY_CGI = "cgi"
CATEGORY_DAEMON = "config_daemon"
CATEGORY_LIBRARY = "library"
CATEGORY_STARTUP = "startup"

CATEGORY_PRIORITY = (
    CATEGORY_HTTP,
    CATEGORY_CGI,
    CATEGORY_DAEMON,
    CATEGORY_STARTUP,
    CATEGORY_LIBRARY,
)
ORIGIN_PRIORITY = (
    ORIGIN_MANAGEMENT,
    ORIGIN_CONFIG_CONSUMER,
    ORIGIN_STARTUP_NAME,
    ORIGIN_BOOT,
    ORIGIN_CONFIG_SCAN,
    ORIGIN_DEPENDENCY,
)

FILE_GROUPS = OrderedDict(
    (
        ("http_services", CATEGORY_HTTP),
        ("cgi_files", CATEGORY_CGI),
        ("config_daemons", CATEGORY_DAEMON),
        ("libraries", CATEGORY_LIBRARY),
        ("startup", CATEGORY_STARTUP),
    )
)


@dataclass
class Component:
    path: Path
    category: str
    origins: List[str] = field(default_factory=list)
    aliases: List[str] = field(default_factory=list)

    def add_origin(self, origin: str) -> None:
        if origin not in self.origins:
            self.origins.append(origin)
            self.origins.sort(key=ORIGIN_PRIORITY.index)

    def add_alias(self, alias: str) -> None:
        if alias != self.path.name and alias not in self.aliases:
            self.aliases.append(alias)
            self.aliases.sort()

    def promote(self, category: str) -> None:
        if CATEGORY_PRIORITY.index(category) < CATEGORY_PRIORITY.index(self.category):
            self.category = category


def is_library_name(name: str) -> bool:
    lowered = name.lower()
    return any(suffix in lowered for suffix in LIBRARY_SUFFIXES)


def is_system_library(name: str) -> bool:
    lowered = name.lower()
    if "crypto" in lowered:
        return True
    for prefix in SYSTEM_LIBRARY_PREFIXES:
        if lowered == prefix or lowered.startswith(prefix):
            return True
    return False


def is_excluded_library(name: str) -> bool:
    return is_system_library(name) or is_non_config_library(name)


def is_config_library(name: str) -> bool:
    lowered = name.lower()
    if lowered in CONFIG_LIBRARY_EXACT:
        return True
    return any(keyword in lowered for keyword in CONFIG_LIBRARY_KEYWORDS)


def _is_cgi(path: Path) -> bool:
    return is_cgi_script(path)


def _is_management_service(path: Path) -> bool:
    lowered = path.name.lower()
    stem = lowered.rsplit(".", 1)[0]
    return lowered in HTTP_SERVICE_NAMES or stem in HTTP_SERVICE_NAMES


class CandidateExtractor:
    """Localizes management-facing executables, resolves non-system library dependencies, and collects startup entries (CCL)."""
    def __init__(self, filesystem_root: Path):
        self.root = filesystem_root
        self.components: "OrderedDict[str, Component]" = OrderedDict()
        self.dependencies: List[Dict[str, Any]] = []
        self._name_index: Dict[str, List[Path]] = {}
        self._build_index()

    def _walk(self):
        for dirpath, dirnames, filenames in os.walk(self.root, followlinks=False):
            dirnames[:] = sorted(name for name in dirnames if name not in SKIP_DIRS)
            yield Path(dirpath), sorted(filenames)

    def _build_index(self) -> None:
        for dirpath, filenames in self._walk():
            for filename in filenames:
                self._name_index.setdefault(filename, []).append(dirpath / filename)

    def _register(self, path: Path, category: str, origin: str) -> Optional[Component]:
        path = normalize(path)
        if not path.is_file() or not is_elf(path):
            return None
        key = str(path)
        component = self.components.get(key)
        if component is None:
            component = Component(path=path, category=category)
            self.components[key] = component
        else:
            component.promote(category)
        component.add_origin(origin)
        return component

    def collect_named_components(self) -> List[Component]:
        seeds: List[Component] = []
        for dirpath, filenames in self._walk():
            for filename in filenames:
                path = dirpath / filename
                if is_library_name(filename):
                    continue
                if _is_management_service(path):
                    category, origin = CATEGORY_HTTP, ORIGIN_MANAGEMENT
                elif _is_cgi(path):
                    category, origin = CATEGORY_CGI, ORIGIN_MANAGEMENT
                elif filename.lower() in CONFIG_CONSUMER_NAMES:
                    category, origin = CATEGORY_DAEMON, ORIGIN_CONFIG_CONSUMER
                elif filename.lower() in STARTUP_ELF_NAMES:
                    category, origin = CATEGORY_STARTUP, ORIGIN_STARTUP_NAME
                else:
                    continue
                target = resolve_firmware_link(path, self.root) if path.is_symlink() else path
                if category == CATEGORY_STARTUP and is_busybox_name(target):
                    continue
                component = self._register(target, category, origin)
                if component is not None:
                    component.add_alias(filename)
                    seeds.append(component)
        return seeds

    def collect_config_libraries(self) -> List[Component]:
        found: List[Component] = []
        for filename, paths in sorted(self._name_index.items()):
            lowered = filename.lower()
            if not lowered.startswith("lib") or ".so" not in lowered:
                continue
            if is_excluded_library(lowered) or not is_config_library(lowered):
                continue
            for path in paths:
                target = self._materialize(path)
                if target is None:
                    continue
                component = self._register(target, CATEGORY_LIBRARY, ORIGIN_CONFIG_SCAN)
                if component is not None:
                    found.append(component)
        return found

    def collect_boot_components(self, boot_model: Dict[str, Any]) -> List[Component]:
        seeds: List[Component] = []
        for binary in boot_elf_binaries(boot_model):
            path = Path(binary)
            if is_busybox_name(path):
                continue
            component = self._register(path, CATEGORY_STARTUP, ORIGIN_BOOT)
            if component is not None:
                seeds.append(component)
        return seeds

    def resolve_dependencies(self, seeds: List[Component]) -> None:
        seen_seeds: set[str] = set()
        for component in seeds:
            key = str(component.path)
            if key in seen_seeds:
                continue
            seen_seeds.add(key)
            for needed in needed_libraries(component.path):
                resolved = self._resolve_library(needed)
                excluded = is_excluded_library(needed) or (
                    resolved is not None and is_excluded_library(resolved.name)
                )
                self.dependencies.append(
                    {
                        "from": str(component.path),
                        "needed": needed,
                        "resolved": str(resolved) if resolved is not None else None,
                        "depth": 1,
                        "excluded": bool(excluded),
                    }
                )
                if excluded or resolved is None:
                    continue
                self._register(resolved, CATEGORY_LIBRARY, ORIGIN_DEPENDENCY)

    def _resolve_library(self, name: str) -> Optional[Path]:
        basename = PurePosixPath(name).name
        if basename != name:
            resolved = self._materialize(map_into_root(self.root, name))
            if resolved is not None:
                return resolved
        if not basename:
            return None
        for directory in LIBRARY_SEARCH_DIRS:
            base = self.root / directory
            resolved = self._materialize(base / basename)
            if resolved is not None:
                return resolved
            resolved = self._first_materialized(sorted(base.glob(f"{basename}*")))
            if resolved is not None:
                return resolved
        resolved = self._first_materialized(self._name_index.get(basename, []))
        if resolved is not None:
            return resolved
        for filename, paths in sorted(self._name_index.items()):
            if filename.startswith(basename) and len(filename) > len(basename):
                resolved = self._first_materialized(paths)
                if resolved is not None:
                    return resolved
        return None

    def _first_materialized(self, paths: List[Path]) -> Optional[Path]:
        preferred = [
            path
            for path in paths
            if any(hint in str(path) for hint in LIBRARY_PATH_HINTS)
        ]
        for path in preferred + [path for path in paths if path not in preferred]:
            resolved = self._materialize(path)
            if resolved is not None:
                return resolved
        return None

    def _materialize(self, candidate: Path) -> Optional[Path]:
        if candidate.is_symlink():
            target = resolve_firmware_link(candidate, self.root)
            return target if target.is_file() else None
        return candidate if candidate.is_file() else None


def _relative(path: Path, root: Path) -> str:
    try:
        return str(Path(path).relative_to(root))
    except ValueError:
        return str(path)


def _component_rows(
    extractor: CandidateExtractor,
    root: Path,
) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for component in extractor.components.values():
        arch, elf_type = elf_identity(component.path)
        try:
            size = component.path.stat().st_size
        except OSError:
            size = 0
        rows.append(
            {
                "path": str(component.path),
                "rel_path": _relative(component.path, root),
                "name": component.path.name,
                "category": component.category,
                "origin": ",".join(component.origins),
                "alias": ",".join(component.aliases),
                "arch": arch,
                "elf_type": elf_type,
                "size": size,
                "is_config_lib": component.category == CATEGORY_LIBRARY
                and is_config_library(component.path.name),
            }
        )
    rows.sort(key=lambda row: (row["category"], row["rel_path"]))
    return rows


def extract_candidates(
    input_path: str | Path,
    output_dir: str | Path,
    extract_tool: str = "binwalk",
) -> Dict[str, Any]:
    """Run Stage 1 Candidate Component Localization on an unpacked firmware filesystem."""
    source = Path(input_path).resolve()
    output = Path(output_dir).resolve()
    output.mkdir(parents=True, exist_ok=True)

    document: Dict[str, Any] = {
        "schema_version": "0.1",
        "stage": "extract",
        "input": str(source),
        "extract_tool": extract_tool,
    }

    if not source.exists():
        document.update(status="error", note=f"input not found: {source}")
        return document

    try:
        root, tool_used, note = resolve_filesystem_root(source, output, extract_tool)
    except UnpackError as error:
        document.update(status="error", note=str(error))
        return document

    extractor = CandidateExtractor(root)
    seeds = extractor.collect_named_components()
    boot_model = recover_boot_model(root)
    seeds.extend(extractor.collect_boot_components(boot_model))
    extractor.collect_config_libraries()
    extractor.resolve_dependencies(seeds)

    components = _component_rows(extractor, root)
    files: Dict[str, List[str]] = {
        group: [row["path"] for row in components if row["category"] == category]
        for group, category in FILE_GROUPS.items()
    }
    files["config_libraries"] = [
        row["path"] for row in components if row["is_config_lib"]
    ]

    dependencies = [
        {
            **edge,
            "from_rel": _relative(Path(edge["from"]), root),
            "resolved_rel": _relative(Path(edge["resolved"]), root)
            if edge["resolved"]
            else "",
        }
        for edge in extractor.dependencies
    ]

    document.update(
        status="ok",
        note=note,
        extract_tool_used=tool_used,
        filesystem_root=str(root),
        components=components,
        dependencies=dependencies,
        files=files,
        boot_model=boot_model,
        stats={
            "components": len(components),
            "http_services": len(files["http_services"]),
            "cgi_files": len(files["cgi_files"]),
            "config_daemons": len(files.get("config_daemons") or []),
            "libraries": len(files["libraries"]),
            "startup": len(files["startup"]),
            "config_libraries": len(files["config_libraries"]),
            "libraries_scan_only": sum(
                1
                for row in components
                if row["category"] == CATEGORY_LIBRARY
                and row["origin"] == ORIGIN_CONFIG_SCAN
            ),
            "dependency_edges": len(dependencies),
            "dependency_edges_excluded": sum(
                1 for edge in dependencies if edge["excluded"]
            ),
            "unresolved_dependencies": sum(
                1 for edge in dependencies if not edge["resolved"]
            ),
            "boot_entries": len(boot_model.get("entries") or []),
            "boot_entries_specialized": sum(
                1
                for entry in boot_model.get("entries") or []
                if entry.get("needs_specialization")
            ),
        },
    )
    return document
