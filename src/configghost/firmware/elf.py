"""CAF Identifier Stage 1 (CCL): inspects ELF metadata and DT_NEEDED shared-library dependencies."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import List, Tuple

ELF_MAGIC = b"\x7fELF"

_E_MACHINE = {
    3: "x86",
    62: "x86_64",
    40: "arm",
    183: "aarch64",
    8: "mips",
    10: "mips",
    20: "ppc",
    21: "ppc64",
    243: "riscv",
    42: "superh",
    2: "sparc",
}

_E_TYPE = {1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}


def is_elf(path: Path) -> bool:
    try:
        if not path.is_file():
            return False
        with path.open("rb") as handle:
            return handle.read(4) == ELF_MAGIC
    except OSError:
        return False


def elf_identity(path: Path) -> Tuple[str, str]:
    try:
        with path.open("rb") as handle:
            header = handle.read(20)
    except OSError:
        return "", ""
    if len(header) < 20 or header[:4] != ELF_MAGIC:
        return "", ""
    little_endian = header[5] != 2
    order = "little" if little_endian else "big"
    e_type = int.from_bytes(header[16:18], order)
    e_machine = int.from_bytes(header[18:20], order)
    arch = _E_MACHINE.get(e_machine, f"machine_{e_machine}")
    if header[4] == 2:
        arch = f"{arch}_64" if not arch.endswith("64") else arch
    return arch, _E_TYPE.get(e_type, f"type_{e_type}")


def needed_libraries(path: Path) -> List[str]:
    readelf = shutil.which("readelf")
    if not readelf:
        return []
    try:
        result = subprocess.run(
            [readelf, "-d", str(path)],
            capture_output=True,
            text=True,
            timeout=15,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if result.returncode != 0:
        return []
    names: List[str] = []
    for line in result.stdout.splitlines():
        if "(NEEDED)" not in line:
            continue
        start = line.find("[")
        end = line.find("]", start + 1)
        if start != -1 and end != -1:
            name = line[start + 1 : end].strip()
            if name:
                names.append(name)
    return names
