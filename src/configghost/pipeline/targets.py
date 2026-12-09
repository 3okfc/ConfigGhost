"""Selects target binaries from candidates.xlsx for BGPC persistence confirmation and SGEC taint analysis."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

from openpyxl import load_workbook

from ..firmware.boot_model import boot_mode_for_binary, merge_read_bd_entries
from ..firmware.constants import (
    CONFIG_CONSUMER_NAMES,
    HTTP_SERVICE_NAMES,
    NAMED_HTTP_SERVICE_NAMES,
    NAMED_STARTUP_ENTRY_NAMES,
    NAMED_STARTUP_SERVICE_NAMES,
    ROOTFS_MARKERS,
    SKIP_DIRS,
    is_busybox_name,
    is_named_startup_service,
    is_startup_elf_name,
)
from ..firmware.elf import is_elf
from ..report.candidates_xlsx import load as load_candidates

_NAMED_BINARY_CATEGORY = {
    **{name: "startup" for name in NAMED_STARTUP_ENTRY_NAMES},
    **{name: "startup" for name in NAMED_STARTUP_SERVICE_NAMES},
    **{name: "http_service" for name in NAMED_HTTP_SERVICE_NAMES},
}


def _is_startup_target(path: Path, name: str, category: str) -> bool:
    if is_busybox_name(path) or is_busybox_name(name):
        return False
    if category == "startup":
        return True
    return (
        is_startup_elf_name(path)
        or is_startup_elf_name(name)
        or is_named_startup_service(path)
        or is_named_startup_service(name)
    )


@dataclass(frozen=True)
class TargetBinary:
    path: Path
    name: str
    category: str
    rel_path: str = ""
    boot_mode: str = ""
    run_taint: bool = True

    @property
    def is_startup(self) -> bool:
        return _is_startup_target(self.path, self.name, self.category)

    @property
    def is_prune_target(self) -> bool:
        return _keep_for_prune(self)


_TAINT_EXCLUDED_NAMES = frozenset({"wwan"})
_TAINT_HTTP_NAMES = (HTTP_SERVICE_NAMES - _TAINT_EXCLUDED_NAMES) | frozenset(
    {
        "httpd2",
        "boa_rtl8197fs",
        "websrv",
        "lighttpsd",
        "apache2",
        "mini-httpd",
        "thttpd",
        "webd",
        "webserver",
        "mongoose",
        "appweb",
        "shttpd",
        "httpd_main",
        "http_srv",
        "control-fw",
    }
)
_TAINT_STARTUP_NAMES = frozenset({"rc", "rcs", "init"})
_ILCA_ONLY_NAMES = frozenset({"acos_service"})
_SUPPLEMENT_TAINT_NAMES = frozenset({"upnp"})


def _skip_target(path: Path, name: str) -> bool:
    return is_busybox_name(path) or is_busybox_name(name)


def _is_cgi_name(name: str, path: str = "") -> bool:
    from ..firmware.constants import is_cgi_script

    return is_cgi_script(path or name)


def is_ilca_only(target: TargetBinary) -> bool:
    base = Path(target.name or target.path.name).name.lower()
    return base in _ILCA_ONLY_NAMES


def _run_taint(name: str, category: str, path: str = "") -> bool:
    base = Path(name).name.lower()
    if base in _TAINT_EXCLUDED_NAMES:
        return False
    if base in _ILCA_ONLY_NAMES:
        return True
    if (
        base in _TAINT_HTTP_NAMES
        or base in _TAINT_STARTUP_NAMES
        or base in CONFIG_CONSUMER_NAMES
    ):
        return True
    if (category or "").lower() == "cgi" or _is_cgi_name(base, path):
        return _is_cgi_name(base, path or name)
    return False


def _cell(value: object) -> str:
    return "" if value is None else str(value).strip()


def _directory(path: Path) -> Optional[Path]:
    try:
        if path.is_dir():
            return path
    except OSError:
        return None
    return None


def _firmware_root(
    workbook: Path,
    document: dict,
    targets: List[TargetBinary],
) -> Optional[Path]:
    raw = str(document.get("filesystem_root") or "").strip()
    if raw:
        path = Path(raw)
        found = _directory(path)
        if found is None and not path.is_absolute():
            found = _directory((workbook.parent / path).resolve())
        if found is not None:
            return found
    existing: List[Path] = []
    for target in targets:
        try:
            if target.path.exists():
                existing.append(target.path.resolve())
        except OSError:
            continue
    if not existing:
        return None
    try:
        common = Path(os.path.commonpath([str(item) for item in existing]))
    except ValueError:
        return None
    if _directory(common) is None:
        common = common.parent
    cursor = common
    for _ in range(12):
        if _directory(cursor) is None:
            break
        hits = sum(1 for marker in ROOTFS_MARKERS if (cursor / marker).is_dir())
        if hits >= 2:
            return cursor
        parent = cursor.parent
        if parent == cursor:
            break
        cursor = parent
    return common if _directory(common) is not None else None


def _supplement_named_binaries(
    workbook: Path,
    document: dict,
    targets: List[TargetBinary],
    seen: set[str],
) -> None:
    root = _firmware_root(workbook, document, targets)
    if root is None:
        return
    try:
        root_resolved = root.resolve()
    except OSError:
        root_resolved = root
    boot_model = _boot_model(document)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            item for item in dirnames if item not in SKIP_DIRS and not item.startswith(".")
        )
        for filename in sorted(filenames):
            ilca_only = filename.lower() in _ILCA_ONLY_NAMES
            supplement_taint = filename.lower() in _SUPPLEMENT_TAINT_NAMES
            category = _NAMED_BINARY_CATEGORY.get(filename.lower()) or ""
            if supplement_taint and not category:
                category = "daemon"
            if not category and not ilca_only:
                continue
            candidate = Path(dirpath) / filename
            if is_busybox_name(candidate):
                continue
            try:
                resolved = candidate.resolve()
            except OSError:
                continue
            if is_busybox_name(resolved):
                continue
            if not is_elf(resolved):
                continue
            key = str(resolved)
            if key in seen:
                continue
            seen.add(key)
            try:
                rel = str(resolved.relative_to(root_resolved))
            except ValueError:
                rel = filename
            targets.append(
                TargetBinary(
                    path=resolved,
                    name=filename,
                    category=category,
                    rel_path=rel,
                    boot_mode=_mode_for(boot_model, resolved),
                    run_taint=supplement_taint
                    or (ilca_only and _run_taint(filename, category, rel)),
                )
            )


def _boot_model(document: dict) -> dict:
    model = document.get("boot_model") or {}
    raw = str(document.get("filesystem_root") or "").strip()
    if not raw:
        return model
    return merge_read_bd_entries(model, Path(raw))


def _mode_for(model: dict, binary: Path | str) -> str:
    try:
        return boot_mode_for_binary(model, str(binary)) or ""
    except Exception:
        return ""


def _from_candidates(path: Path) -> List[TargetBinary]:
    document = load_candidates(path)
    boot_model = _boot_model(document)
    targets: List[TargetBinary] = []
    seen: set[str] = set()
    for row in document.get("components") or []:
        raw = str(row.get("path") or "")
        if not raw:
            continue
        binary = Path(raw)
        key = str(binary.resolve()) if binary.exists() else raw
        if key in seen:
            continue
        seen.add(key)
        name = str(row.get("name") or binary.name)
        if _skip_target(binary, name):
            continue
        category = str(row.get("category") or "")
        targets.append(
            TargetBinary(
                path=binary,
                name=name,
                category=category,
                rel_path=str(row.get("rel_path") or ""),
                boot_mode=_mode_for(boot_model, binary),
                run_taint=_run_taint(name, category, str(row.get("rel_path") or raw)),
            )
        )
    _supplement_named_binaries(path, document, targets, seen)
    return targets


def _from_generic_xlsx(path: Path) -> List[TargetBinary]:
    workbook = load_workbook(path, read_only=True, data_only=True)
    try:
        sheet = workbook[workbook.sheetnames[0]]
        rows = list(sheet.iter_rows(values_only=True))
    finally:
        workbook.close()
    if not rows:
        return []
    headers = [_cell(item) for item in rows[0]]
    path_names = {
        "path",
        "binary path",
        "binary_path",
        "file",
        "filepath",
        "binary",
    }
    path_idx = next(
        (index for index, name in enumerate(headers) if name.lower() in path_names),
        0,
    )
    category_idx = next(
        (index for index, name in enumerate(headers) if name.lower() in {"category", "role"}),
        None,
    )
    targets: List[TargetBinary] = []
    seen: set[str] = set()
    for row in rows[1:]:
        raw = _cell(row[path_idx] if path_idx < len(row) else "")
        if not raw:
            continue
        binary = Path(raw)
        key = str(binary.resolve()) if binary.exists() else raw
        if key in seen:
            continue
        seen.add(key)
        category = ""
        if category_idx is not None and category_idx < len(row):
            category = _cell(row[category_idx])
        if _skip_target(binary, binary.name):
            continue
        targets.append(
            TargetBinary(
                path=binary,
                name=binary.name,
                category=category,
                run_taint=_run_taint(binary.name, category, raw),
            )
        )
    return targets


def _keep_for_prune(target: TargetBinary) -> bool:
    base = Path(target.name or target.path.name).name.lower()
    if (target.category or "").lower() == "cgi" or base.endswith((".cgi", ".fcgi")):
        return False
    return (
        base in NAMED_STARTUP_ENTRY_NAMES
        or base in NAMED_STARTUP_SERVICE_NAMES
        or base in NAMED_HTTP_SERVICE_NAMES
    )


def load_targets(path: str | Path) -> List[TargetBinary]:
    source = Path(path).resolve()
    if not source.is_file():
        raise FileNotFoundError(f"targets workbook not found: {source}")
    workbook = load_workbook(source, read_only=True, data_only=True)
    try:
        sheets = set(workbook.sheetnames)
    finally:
        workbook.close()
    if "components" in sheets:
        return _from_candidates(source)
    return _from_generic_xlsx(source)


def load_prune_targets(path: str | Path) -> List[TargetBinary]:
    return [item for item in load_targets(path) if item.is_prune_target]
