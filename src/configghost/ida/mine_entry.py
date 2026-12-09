"""Headless IDA Pro entry script coordinating BGPC (Stage 1) and SGEC (Stage 2) on one binary."""

from __future__ import annotations

import os
import sys
import traceback
from pathlib import Path

import idaapi
import idc


def _env_bool(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    return default if value is None else value.lower() in {"1", "true", "yes", "on"}


def _external_volatile_keys() -> set[str]:
    path = os.environ.get("CONFIGGHOST_EXTERNAL_VOLATILE_KEYS", "")
    if not path or not Path(path).exists():
        return set()
    try:
        import json

        document = json.loads(Path(path).read_text(encoding="utf-8"))
        return {str(value) for value in document.get("volatile_keys", []) or []}
    except Exception as exc:
        print(f"[!] ConfigGhost: failed to load external volatile keys: {exc}")
        return set()


def main() -> int:
    package_src = os.environ.get("CONFIGGHOST_PACKAGE_SRC")
    if package_src and package_src not in sys.path:
        sys.path.insert(0, package_src)

    output_dir = Path(os.environ["CONFIGGHOST_OUTPUT_DIR"]).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    binary_name = idc.get_root_filename() or output_dir.name

    source_xlsx = os.environ.get("CONFIGGHOST_SOURCE_XLSX", "")
    setter_xlsx = os.environ.get("CONFIGGHOST_SETTER_XLSX", "")
    if source_xlsx:
        os.environ["CONFIGGHOST_SOURCE_CONFIG_XLSX"] = source_xlsx
    if setter_xlsx:
        os.environ["CONFIGGHOST_SETTER_CONFIG_XLSX"] = setter_xlsx
    os.environ["CONFIGGHOST_CURRENT_BINARY"] = binary_name

    idaapi.auto_wait()

    enable_ilca = _env_bool("CONFIGGHOST_ENABLE_ILCA", True)
    enable_taint = _env_bool("CONFIGGHOST_ENABLE_TAINT", True)
    skip_step2 = _env_bool("CONFIGGHOST_ILCA_SKIP_STEP2", False)
    root_func = os.environ.get("CONFIGGHOST_ILCA_ROOT", "main")
    auto_root = _env_bool("CONFIGGHOST_ILCA_AUTO_ROOT", False)
    boot_mode = os.environ.get("CONFIGGHOST_BOOT_MODE", "")

    if enable_taint:
        from configghost.taint import analyzer

        analyzer.run(
            output_dir=str(output_dir),
            enable_ilca=enable_ilca,
            ilca_skip_step2=skip_step2,
            ilca_root_func=root_func,
            ilca_auto_root=auto_root,
            ilca_boot_mode=boot_mode,
            external_volatile_keys=_external_volatile_keys(),
        )
    elif enable_ilca:
        from configghost.taint.volatility_pruner import run_ilca_only

        run_ilca_only(
            output_dir=str(output_dir),
            skip_step2=skip_step2,
            root_func=root_func,
            boot_mode=boot_mode,
        )
    (output_dir / "analysis_complete.json").write_text(
        '{"schema_version":"0.1","stage":"mine.ida"}\n',
        encoding="utf-8",
    )
    return 0


def run_and_exit() -> None:
    try:
        code = main()
    except Exception:
        traceback.print_exc()
        code = 1
    idc.qexit(code)


if __name__ == "__main__":
    run_and_exit()
