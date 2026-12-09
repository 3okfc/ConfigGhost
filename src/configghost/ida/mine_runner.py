"""Launches headless IDA Pro for Exploitable LCA Analyzer (BGPC persistence confirmation and SGEC taint analysis)."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

from .runner import find_ida


def _prepare_database(
    binary: Path,
    output: Path,
    existing_database: str | Path | None,
) -> Path:
    dest_db = output / f"{binary.name}.i64"
    if dest_db.is_file():
        return dest_db
    if not existing_database:
        return dest_db
    src_db = Path(existing_database).resolve()
    if not src_db.is_file():
        return dest_db
    if src_db == dest_db.resolve():
        return dest_db
    shutil.copy2(src_db, dest_db)
    return dest_db


def analyze_for_mine(
    binary_path: str | Path,
    output_dir: str | Path,
    *,
    catalog_xlsx: str | Path,
    ida_path: str = "",
    firmware: str = "",
    boot_mode: str = "",
    enable_ilca: bool = True,
    enable_taint: bool = True,
    skip_step2: bool = False,
    root_function: str = "main",
    auto_root: bool = False,
    external_volatile_keys: str | Path | None = None,
    existing_database: str | Path | None = None,
) -> int:
    binary = Path(binary_path).resolve()
    output = Path(output_dir).resolve()
    output.mkdir(parents=True, exist_ok=True)
    ida = find_ida(ida_path)
    if not ida:
        raise FileNotFoundError("IDA headless executable not found; set IDAT64_PATH")

    package_src = Path(__file__).resolve().parents[2]
    entry = Path(__file__).resolve().parent / "mine_entry.py"
    database = _prepare_database(binary, output, existing_database)
    input_target = database if database.is_file() else binary
    log_path = output / "ida_mine.log"
    env = os.environ.copy()
    env.update(
        {
            "CONFIGGHOST_PACKAGE_SRC": str(package_src),
            "CONFIGGHOST_OUTPUT_DIR": str(output),
            "CONFIGGHOST_SOURCE_XLSX": str(Path(catalog_xlsx).resolve()),
            "CONFIGGHOST_SETTER_XLSX": str(Path(catalog_xlsx).resolve()),
            "CONFIGGHOST_CURRENT_FIRMWARE": firmware,
            "CONFIGGHOST_ENABLE_ILCA": "1" if enable_ilca else "0",
            "CONFIGGHOST_ENABLE_TAINT": "1" if enable_taint else "0",
            "CONFIGGHOST_ILCA_SKIP_STEP2": "1" if skip_step2 else "0",
            "CONFIGGHOST_ILCA_ROOT": root_function,
            "CONFIGGHOST_ILCA_AUTO_ROOT": "1" if auto_root else "0",
            "CONFIGGHOST_BOOT_MODE": boot_mode or "",
        }
    )
    if external_volatile_keys:
        env["CONFIGGHOST_EXTERNAL_VOLATILE_KEYS"] = str(Path(external_volatile_keys).resolve())

    command = [ida, "-A", f"-S{entry}", f"-L{log_path}"]
    if not database.is_file():
        command.append(f"-o{database}")
    command.append(str(input_target))

    import subprocess

    result = subprocess.run(command, cwd=output, env=env, check=False)
    if result.returncode != 0:
        raise RuntimeError(
            f"IDA mine worker failed for {binary.name} with exit code {result.returncode}"
        )
    return result.returncode
