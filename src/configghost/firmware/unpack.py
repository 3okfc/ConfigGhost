"""CAF Identifier Stage 1 (CCL): unpacks firmware images and locates the root filesystem."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import List, Optional, Tuple

from .constants import (
    MIN_NAMED_ROOTFS_SCORE,
    ROOTFS_DIR_PREFIXES,
    ROOTFS_MARKERS,
    SKIP_DIRS,
)

UNPACK_TIMEOUT_SECONDS = 900


class UnpackError(RuntimeError):
    pass


def unpack(firmware: Path, destination: Path, tool: str) -> Tuple[Path, str]:
    destination.mkdir(parents=True, exist_ok=True)
    if tool == "binwalk":
        command = ["binwalk", "-e", "-M", "-C", str(destination), str(firmware)]
    elif tool == "unblob":
        command = ["unblob", "-e", str(destination), str(firmware)]
    else:
        raise UnpackError(f"unknown extract tool: {tool}")
    if shutil.which(command[0]) is None:
        raise UnpackError(f"{command[0]} not found on PATH")
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=UNPACK_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired as error:
        raise UnpackError(f"{command[0]} timed out") from error
    note = "" if result.returncode == 0 else f"{command[0]} exited {result.returncode}"
    return destination, note


def find_rootfs(search_root: Path) -> Optional[Path]:
    scored = []
    for candidate in _candidate_dirs(search_root):
        score = _rootfs_score(candidate)
        if score < 2:
            continue
        depth = len(candidate.relative_to(search_root).parts)
        scored.append((candidate, score, depth))
    if not scored:
        return None
    named = [
        item
        for item in scored
        if item[1] >= MIN_NAMED_ROOTFS_SCORE and _has_rootfs_name(item[0])
    ]
    ranked = sorted(
        named or scored,
        key=lambda item: (-item[1], item[2], len(item[0].name), item[0].name),
    )
    return ranked[0][0]


def _has_rootfs_name(candidate: Path) -> bool:
    name = candidate.name.lower()
    return any(name.startswith(prefix) for prefix in ROOTFS_DIR_PREFIXES)


def _candidate_dirs(search_root: Path) -> List[Path]:
    dirs = [search_root]
    for dirpath, dirnames, _ in os.walk(search_root):
        dirnames[:] = sorted(name for name in dirnames if name not in SKIP_DIRS)
        current = Path(dirpath)
        if len(current.relative_to(search_root).parts) >= 6:
            dirnames[:] = []
            continue
        dirs.extend(current / name for name in dirnames)
    return dirs


def _rootfs_score(candidate: Path) -> int:
    score = 0
    for marker in ROOTFS_MARKERS:
        if (candidate / marker).is_dir():
            score += 1
    return score


def resolve_filesystem_root(
    input_path: Path,
    work_dir: Path,
    tool: str,
) -> Tuple[Path, str, str]:
    if input_path.is_dir():
        located = find_rootfs(input_path)
        root = located or input_path
        note = "" if located else "no rootfs markers found; using input directory"
        return root, "none", note

    unpack_dir = work_dir / "extracted"
    unpacked, note = unpack(input_path, unpack_dir, tool)
    located = find_rootfs(unpacked)
    if located is None:
        raise UnpackError(f"no root filesystem found under {unpacked}")
    return located, tool, note
