"""Launches headless IDA Pro to extract call graphs, atomic tags, and FBLG boundary flow summaries."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Optional


def find_ida(configured: str = "") -> Optional[str]:
    candidates = [
        configured,
        os.environ.get("IDAT64_PATH", ""),
        os.environ.get("IDA_PATH", ""),
        str(Path.home() / "ida-pro-9.3/idat"),
        str(Path.home() / "ida-pro-9.3/idat64"),
        str(Path.home() / "ida-pro-9.0/idat"),
        str(Path.home() / "ida-pro-9.0/idat64"),
        "/opt/ida/idat64",
        "/opt/ida/idat",
    ]
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return candidate
    return shutil.which("idat64") or shutil.which("idat")


def analyze_binary(
    binary_path: str | Path,
    output_dir: str | Path,
    *,
    ida_path: str = "",
) -> int:
    binary = Path(binary_path).resolve()
    output = Path(output_dir).resolve()
    output.mkdir(parents=True, exist_ok=True)
    summaries = output / "fblg_flow_summaries.json"
    if summaries.is_file():
        return 0
    ida = find_ida(ida_path)
    if not ida:
        raise FileNotFoundError("IDA headless executable not found; set IDAT64_PATH")

    package_src = Path(__file__).resolve().parents[2]
    entry = Path(__file__).resolve().parent / "entry.py"
    database = output / f"{binary.name}.i64"
    input_target = database if database.exists() else binary
    log_path = output / "ida_configghost.log"
    env = os.environ.copy()
    env.update(
        {
            "CONFIGGHOST_PACKAGE_SRC": str(package_src),
            "CONFIGGHOST_OUTPUT_DIR": str(output),
        }
    )
    command = [ida, "-A", f"-S{entry}", f"-L{log_path}"]
    if not database.exists():
        command.append(f"-o{database}")
    command.append(str(input_target))
    result = subprocess.run(command, cwd=output, env=env, check=False)
    if result.returncode != 0:
        raise RuntimeError(
            f"IDA worker failed for {binary.name} with exit code {result.returncode}"
        )
    return result.returncode
