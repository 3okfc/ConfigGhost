"""JSON artifact serialization and run-manifest persistence."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

SCHEMA_VERSION = "0.1"


def save_json(path: str | Path, data: Any) -> Path:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_suffix(destination.suffix + ".tmp")
    with temporary.open("w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2, ensure_ascii=False, sort_keys=True)
    temporary.replace(destination)
    return destination


def load_json(path: str | Path, default: Any = None) -> Any:
    source = Path(path)
    if not source.exists():
        return default
    with source.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def stub_document(stage: str, **fields: Any) -> Dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "stage": stage,
        "status": "not_implemented",
        **fields,
    }


def write_manifest(
    output_dir: str | Path,
    *,
    command: str,
    input_path: str | Path,
    config: Dict[str, Any],
) -> Path:
    return save_json(
        Path(output_dir) / "run_manifest.json",
        {
            "schema_version": SCHEMA_VERSION,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "command": command,
            "input": str(Path(input_path).resolve()),
            "config": config,
        },
    )
