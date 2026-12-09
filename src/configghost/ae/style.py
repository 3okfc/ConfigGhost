"""Lightweight ANSI color styling and status tags for AE command output."""

from __future__ import annotations

import os
import sys

_RESET = "\033[0m"
_BOLD = "\033[1m"
_DIM = "\033[2m"
_RED = "\033[31m"
_GREEN = "\033[32m"
_YELLOW = "\033[33m"
_BLUE = "\033[34m"
_CYAN = "\033[36m"
_BRIGHT_GREEN = "\033[92m"
_BRIGHT_YELLOW = "\033[93m"
_BRIGHT_RED = "\033[91m"
_BRIGHT_CYAN = "\033[96m"


def color_enabled() -> bool:
    if os.environ.get("NO_COLOR") is not None:
        return False
    if os.environ.get("TERM", "").lower() == "dumb":
        return False
    if os.environ.get("FORCE_COLOR") or os.environ.get("CLICOLOR_FORCE"):
        return True
    try:
        return bool(sys.stdout.isatty())
    except Exception:
        return False


def paint(text: str, *codes: str) -> str:
    if not codes or not color_enabled():
        return text
    return f"{''.join(codes)}{text}{_RESET}"


def bold(text: str) -> str:
    return paint(text, _BOLD)


def dim(text: str) -> str:
    return paint(text, _DIM)


def cyan(text: str) -> str:
    return paint(text, _BRIGHT_CYAN)


def green(text: str) -> str:
    return paint(text, _BRIGHT_GREEN)


def yellow(text: str) -> str:
    return paint(text, _BRIGHT_YELLOW)


def red(text: str) -> str:
    return paint(text, _BRIGHT_RED)


def blue(text: str) -> str:
    return paint(text, _BLUE)


def tag_info() -> str:
    return paint("[*]", _BOLD, _BRIGHT_CYAN)


def tag_ok() -> str:
    return paint("[+]", _BOLD, _BRIGHT_GREEN)


def tag_warn() -> str:
    return paint("[!]", _BOLD, _BRIGHT_YELLOW)


def tag_err() -> str:
    return paint("[-]", _BOLD, _BRIGHT_RED)


def info(message: str) -> str:
    return f"{tag_info()} {message}"


def ok(message: str) -> str:
    return f"{tag_ok()} {message}"


def warn(message: str) -> str:
    return f"{tag_warn()} {message}"


def err(message: str) -> str:
    return f"{tag_err()} {message}"


def format_bar(filled: int, width: int, *, status: str = "running") -> str:
    filled = max(0, min(filled, width))
    done_part = "#" * filled
    rest_part = "." * (width - filled)
    low = (status or "").strip().lower()
    if low in {"done", "ok"}:
        done_styled = paint(done_part, _BRIGHT_GREEN)
    elif low in {"warn", "skip", "skipped"}:
        done_styled = paint(done_part, _BRIGHT_YELLOW)
    elif low in {"error", "fail", "failed"}:
        done_styled = paint(done_part, _BRIGHT_RED)
    else:
        done_styled = paint(done_part, _CYAN)
    return f"{dim('[')}{done_styled}{dim(rest_part)}{dim(']')}"


def format_status(status: str, width: int = 7) -> str:
    padded = f"{status:<{width}}"
    low = (status or "").strip().lower()
    if low in {"done", "ok"}:
        return paint(padded, _BOLD, _BRIGHT_GREEN)
    if low in {"warn", "skip", "skipped"}:
        return paint(padded, _BOLD, _BRIGHT_YELLOW)
    if low in {"error", "fail", "failed"}:
        return paint(padded, _BOLD, _BRIGHT_RED)
    return paint(padded, _BRIGHT_CYAN)
