"""IDA Pro logging and JSON serialization helpers."""

from __future__ import annotations

import json
import os
from typing import Any


def ensure_dir(dirpath: str | None) -> bool:
    if dirpath:
        os.makedirs(dirpath, exist_ok=True)
    return True


def format_addr(addr: int, width: int = 8) -> str:
    return f"0x{addr:0{width}X}"


def save_json(
    data: Any,
    filepath: str,
    indent: int = 2,
    ensure_ascii: bool = False,
    encoding: str = "utf-8",
) -> bool:
    directory = os.path.dirname(filepath)
    if directory:
        os.makedirs(directory, exist_ok=True)
    with open(filepath, "w", encoding=encoding) as handle:
        json.dump(data, handle, indent=indent, ensure_ascii=ensure_ascii)
    return True


def print_info(msg: str) -> None:
    print(f"[*] {msg}")


def print_warning(msg: str) -> None:
    print(f"[!] {msg}")


def print_success(msg: str) -> None:
    print(f"[+] {msg}")
