"""Five-step NDSS 2027 AE workflow for Tables III-VII."""

from __future__ import annotations

from pathlib import Path
from typing import List, Optional

from ..core.artifacts import save_json, write_manifest
from ..core.config import AppConfig
from . import (
    step1_fcaf,
    step2_fcaf_ablation1,
    step3_vuln_mining,
    step5_pruning_ablation,
    step6_runtime,
    style,
)
from .llm_check import check_llm_api_key
from .models import Step3Result
from .progress import Progress
from .tables import (
    PaperTable,
    print_table,
    table_iii,
    table_iv,
    table_v,
    table_vi,
    table_vii,
    write_table,
    write_workbook,
)
from .workspace import build_states, load_states

DEFAULT_XLSX_NAME = "configghost_ae_results.xlsx"
TABLE3_NAME = "table_III_caf_identifier.xlsx"
TABLE4_NAME = "table_IV_caf_ablation.xlsx"
TABLE5_NAME = "table_V_lca_analyzer.xlsx"
TABLE6_NAME = "table_VI_bgpc_ablation.xlsx"
TABLE7_NAME = "table_VII_runtime.xlsx"


def run_caf_identifier(
    input_path: str | Path,
    output_dir: str | Path,
    config: AppConfig,
    *,
    dataset: str | None = None,
    check_llm: bool = True,
) -> PaperTable:
    """CAF Identifier: CCL, SAI, and FBLG. Reproduces Table III."""
    if check_llm:
        check_llm_api_key(config)
    output = Path(output_dir).resolve()
    output.mkdir(parents=True, exist_ok=True)
    states = build_states(input_path, output, dataset=dataset)
    write_manifest(
        output,
        command="caf_identifier",
        input_path=Path(input_path).resolve(),
        config=config.to_dict(),
    )
    print(
        style.info(
            f"{style.bold('CAF Identifier')}: {len(states)} firmware image(s). "
            f"Output: {style.cyan(str(output))}"
        ),
        flush=True,
    )
    step1_fcaf.run(
        states,
        config,
        output,
        on_progress=Progress("CAF Identifier").update,
    )
    table = table_iii(states)
    path = write_table(output / TABLE3_NAME, table)
    print_table(table)
    print(style.ok(f"Workbook: {style.green(str(path))}"), flush=True)
    return table


def run_caf_ablation(
    work_dir: str | Path,
    config: AppConfig,
    *,
    output_dir: str | Path | None = None,
    run_unpaired_llm: bool = True,
    check_llm: bool = True,
) -> PaperTable:
    """Ablation of CAF Identifier. Reproduces Table IV."""
    if run_unpaired_llm and check_llm:
        check_llm_api_key(config)
    output = _output_dir(work_dir, output_dir)
    states = load_states(work_dir)
    print(
        style.info(
            f"{style.bold('Ablation of CAF Identifier')}: {len(states)} firmware image(s)."
        ),
        flush=True,
    )
    step2 = step2_fcaf_ablation1.run(
        states,
        _empty_step1(),
        config,
        output,
        run_unpaired_llm=run_unpaired_llm,
        on_progress=Progress("CAF ablation").update,
    )
    table = table_iv(step2)
    path = write_table(output / TABLE4_NAME, table)
    print_table(table)
    print(style.ok(f"Workbook: {style.green(str(path))}"), flush=True)
    return table


def run_lca_analyzer(
    work_dir: str | Path,
    config: AppConfig,
    *,
    output_dir: str | Path | None = None,
    catalog: Path | None = None,
) -> PaperTable:
    """Exploitable LCA Analyzer (BGPC and SGEC). Reproduces Table V."""
    output = _output_dir(work_dir, output_dir)
    states = load_states(work_dir)
    print(
        style.info(
            f"{style.bold('Exploitable LCA Analyzer')}: {len(states)} firmware image(s)."
        ),
        flush=True,
    )
    step3_vuln_mining.run(
        states,
        config,
        output,
        catalog_override=catalog,
        on_progress=Progress("LCA Analyzer").update,
    )
    states = load_states(work_dir)
    table = table_v(states)
    path = write_table(output / TABLE5_NAME, table)
    print_table(table)
    print(style.ok(f"Workbook: {style.green(str(path))}"), flush=True)
    return table


def run_bgpc_ablation(
    work_dir: str | Path,
    config: AppConfig,
    *,
    output_dir: str | Path | None = None,
    catalog: Path | None = None,
    rerun_without_bgpc: bool = False,
) -> PaperTable:
    """Ablation of BGPC Stage 1. Reproduces Table VI."""
    output = _output_dir(work_dir, output_dir)
    states = load_states(work_dir)
    if not any((state.work / "vulnerabilities.json").is_file() for state in states):
        print(
            style.warn(
                "No vulnerabilities.json under the work directory. "
                "Run run_lca_analyzer.py first."
            ),
            flush=True,
        )
    print(
        style.info(
            f"{style.bold('Ablation of Stage 1 (BGPC)')}: {len(states)} firmware image(s)."
        ),
        flush=True,
    )
    step5 = step5_pruning_ablation.run(
        states,
        _empty_step3(),
        config,
        output,
        catalog_override=catalog,
        rerun_without_bgpc=rerun_without_bgpc,
        on_progress=Progress("BGPC ablation").update,
    )
    table = table_vi(states, step5)
    path = write_table(output / TABLE6_NAME, table)
    print_table(table)
    print(style.ok(f"Workbook: {style.green(str(path))}"), flush=True)
    return table


def run_runtime(
    work_dir: str | Path,
    *,
    output_dir: str | Path | None = None,
) -> PaperTable:
    """Static-analysis runtime of CCL, SAI, FBLG, BGPC, and SGEC. Reproduces Table VII."""
    output = _output_dir(work_dir, output_dir)
    states = load_states(work_dir)
    print(
        style.info(
            f"{style.bold('Static-analysis runtime')}: {len(states)} firmware image(s)."
        ),
        flush=True,
    )
    step6_runtime.run(
        states,
        output,
        on_progress=Progress("Runtime").update,
    )
    table = table_vii(states)
    path = write_table(output / TABLE7_NAME, table)
    print_table(table)
    print(style.ok(f"Workbook: {style.green(str(path))}"), flush=True)
    return table


def run_ae_pipeline(
    *,
    input_path: str | Path,
    output_dir: str | Path,
    config: AppConfig,
    dataset: str | None = None,
    catalog_override: Optional[Path] = None,
    hardcoded_cafs_xlsx: Optional[Path] = None,
    llm_anchors_xlsx: Optional[Path] = None,
    output_xlsx: str | Path | None = None,
    run_unpaired_llm: bool = True,
    rerun_without_bgpc: bool = False,
    llm_call=None,
    summaries_provider=None,
    console=None,
    enable_tui_live=None,
    tui=None,
):
    """Run all five AE steps and write one workbook with Tables III-VII."""
    del hardcoded_cafs_xlsx, llm_anchors_xlsx, llm_call, summaries_provider
    del console, enable_tui_live, tui
    output = Path(output_dir).resolve()
    tables: List[PaperTable] = [
        run_caf_identifier(
            input_path,
            output,
            config,
            dataset=dataset,
            check_llm=True,
        ),
        run_caf_ablation(
            output,
            config,
            output_dir=output,
            run_unpaired_llm=run_unpaired_llm,
            check_llm=False,
        ),
        run_lca_analyzer(
            output,
            config,
            output_dir=output,
            catalog=catalog_override,
        ),
        run_bgpc_ablation(
            output,
            config,
            output_dir=output,
            catalog=catalog_override,
            rerun_without_bgpc=rerun_without_bgpc,
        ),
        run_runtime(output, output_dir=output),
    ]
    xlsx_path = (
        Path(output_xlsx).resolve()
        if output_xlsx is not None
        else (output / DEFAULT_XLSX_NAME).resolve()
    )
    write_workbook(xlsx_path, tables)
    print(style.ok(f"Combined workbook: {style.green(str(xlsx_path))}"), flush=True)
    save_json(
        output / "analysis_results.json",
        {
            "combined_workbook": str(xlsx_path),
            "table_III": str((output / TABLE3_NAME).resolve()),
            "table_IV": str((output / TABLE4_NAME).resolve()),
            "table_V": str((output / TABLE5_NAME).resolve()),
            "table_VI": str((output / TABLE6_NAME).resolve()),
            "table_VII": str((output / TABLE7_NAME).resolve()),
        },
    )
    return xlsx_path


def _output_dir(work_dir: str | Path, output_dir: str | Path | None) -> Path:
    output = Path(output_dir).resolve() if output_dir is not None else Path(work_dir).resolve()
    output.mkdir(parents=True, exist_ok=True)
    return output


def _empty_step1():
    from .models import Step1Result

    return Step1Result()


def _empty_step3() -> Step3Result:
    return Step3Result()
