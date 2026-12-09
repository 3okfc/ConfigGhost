"""CAF Identifier Stage 2 (SAI): extracts exported and imported ELF function symbols via pyelftools."""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List

from ..fblg.import_boundary import canonical_name, is_stripped_local_name

try:
    from elftools.elf.elffile import ELFFile
    from elftools.elf.sections import SymbolTableSection

    PYELFTOOLS_AVAILABLE = True
except ImportError:
    PYELFTOOLS_AVAILABLE = False


def normalize_function_name(name: str) -> str:
    return canonical_name(name)


def extract_function_symbols(binary_path: str | Path) -> List[Dict[str, Any]]:
    path = str(binary_path)
    if PYELFTOOLS_AVAILABLE:
        try:
            symbols = _extract_pyelftools(path)
            if symbols:
                return symbols
        except Exception:
            pass
    return _extract_readelf(path)


def defined_symbol_names(symbols: List[Dict[str, Any]]) -> List[str]:
    return [
        str(item["name"])
        for item in symbols
        if item.get("name") and item.get("defined", True) and not item.get("imported")
    ]


def imported_symbol_names(symbols: List[Dict[str, Any]]) -> List[str]:
    return [
        str(item["name"])
        for item in symbols
        if item.get("name") and (item.get("imported") or item.get("defined") is False)
    ]


def llm_symbol_names(names: List[str]) -> List[str]:
    return [
        str(name)
        for name in names
        if name and not is_stripped_local_name(str(name))
    ]


def _record(
    name: str,
    source: str,
    binding: str,
    address: int,
    size: int,
    *,
    defined: bool,
    section: str = "",
) -> Dict[str, Any]:
    bind = str(binding or "")
    exported = defined and bind.upper() in {"GLOBAL", "WEAK", "STB_GLOBAL", "STB_WEAK"}
    return {
        "name": name,
        "source": source,
        "binding": bind,
        "address": f"0x{int(address):X}",
        "size": int(size),
        "section": section,
        "defined": bool(defined),
        "imported": not defined,
        "exported": exported,
    }


def _keep(current: Dict[str, Any] | None, incoming: Dict[str, Any]) -> Dict[str, Any]:
    if current is None:
        return incoming
    if incoming.get("defined") and not current.get("defined"):
        return incoming
    if incoming.get("defined") == current.get("defined") and incoming.get("exported"):
        return incoming
    return current


def _extract_pyelftools(binary_path: str) -> List[Dict[str, Any]]:
    symbols: Dict[str, Dict[str, Any]] = {}
    with open(binary_path, "rb") as handle:
        elf = ELFFile(handle)
        for section_name in (".symtab", ".dynsym"):
            section = elf.get_section_by_name(section_name)
            if not section or not isinstance(section, SymbolTableSection):
                continue
            for symbol in section.iter_symbols():
                if symbol["st_info"]["type"] != "STT_FUNC":
                    continue
                name = str(symbol.name or "").strip()
                if not name:
                    continue
                undefined = symbol["st_shndx"] in (0, "SHN_UNDEF")
                key = f"{canonical_name(name)}|{'imp' if undefined else 'def'}"
                symbols[key] = _keep(
                    symbols.get(key),
                    _record(
                        name,
                        section_name,
                        str(symbol["st_info"]["bind"]),
                        int(symbol["st_value"]),
                        int(symbol["st_size"]),
                        defined=not undefined,
                        section=str(symbol["st_shndx"]),
                    ),
                )
        if not any(item.get("defined") for item in symbols.values()):
            from elftools.elf.dynamic import DynamicSegment

            for segment in elf.iter_segments():
                if not isinstance(segment, DynamicSegment):
                    continue
                for symbol in segment.iter_symbols():
                    if symbol["st_info"]["type"] != "STT_FUNC":
                        continue
                    name = str(symbol.name or "").strip()
                    if not name:
                        continue
                    undefined = symbol["st_shndx"] in (0, "SHN_UNDEF")
                    key = f"{canonical_name(name)}|{'imp' if undefined else 'def'}"
                    symbols[key] = _keep(
                        symbols.get(key),
                        _record(
                            name,
                            "PT_DYNAMIC",
                            str(symbol["st_info"]["bind"]),
                            int(symbol["st_value"]),
                            int(symbol["st_size"]),
                            defined=not undefined,
                            section=str(symbol["st_shndx"]),
                        ),
                    )
                break
    return sorted(symbols.values(), key=lambda item: (not item["defined"], item["name"]))


def _extract_readelf(binary_path: str) -> List[Dict[str, Any]]:
    readelf = shutil.which("readelf")
    if not readelf:
        return []
    try:
        result = subprocess.run(
            [readelf, "-Ws", binary_path],
            capture_output=True,
            text=True,
            timeout=20,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if result.returncode != 0:
        return []
    pattern = re.compile(
        r"^\s*\d+:\s+([0-9a-fA-F]+)\s+(\d+)\s+FUNC\s+(\S+)\s+\S+\s+(\S+)\s+(.+?)\s*$"
    )
    symbols: Dict[str, Dict[str, Any]] = {}
    for line in result.stdout.splitlines():
        match = pattern.match(line)
        if not match:
            continue
        value, size, binding, ndx, name = match.groups()
        name = str(name or "").strip()
        if not name:
            continue
        undefined = ndx == "UND"
        key = f"{canonical_name(name)}|{'imp' if undefined else 'def'}"
        symbols[key] = _keep(
            symbols.get(key),
            _record(
                name,
                "readelf",
                binding,
                int(value, 16),
                int(size),
                defined=not undefined,
                section=ndx,
            ),
        )
    return sorted(symbols.values(), key=lambda item: (not item["defined"], item["name"]))
