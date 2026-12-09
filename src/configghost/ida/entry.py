"""Headless IDA Pro entry script for CAF Identifier Stage 3 (FBLG) feature extraction."""

from __future__ import annotations

import os
import sys
import traceback
from pathlib import Path

import idaapi
import idc


def main() -> int:
    package_src = os.environ.get("CONFIGGHOST_PACKAGE_SRC")
    if package_src and package_src not in sys.path:
        sys.path.insert(0, package_src)

    from configghost.ida.fcaf.callgraph_extractor import CallGraphExtractor
    from configghost.ida.fcaf.flow_extractor import FlowSummaryExtractor
    from configghost.ida.fcaf.taint_analyzer import AtomicBehaviorTagger

    output_dir = Path(os.environ["CONFIGGHOST_OUTPUT_DIR"]).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    idaapi.auto_wait()
    CallGraphExtractor(str(output_dir)).extract_all()
    AtomicBehaviorTagger(str(output_dir), use_dataflow_analysis=True).extract_all()
    FlowSummaryExtractor(str(output_dir)).extract_all()
    (output_dir / "analysis_complete.json").write_text(
        '{"schema_version":"0.1","stage":"fblg.ida"}\n',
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
