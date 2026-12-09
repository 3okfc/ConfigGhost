"""Command-line interface for running ConfigGhost stages and the NDSS 2027 AE pipeline."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .ae.llm_check import apply_llm_env
from .ae.runner import run_ae_pipeline
from .core.config import load_config
from .pipeline.firmware import run_analyze, run_fblg, run_identify
from .pipeline.mine import default_catalog_path, run_mine
from .report import candidates_xlsx, dataset_summary, pairs_xlsx
from .stages import extract


def _project_root() -> Path:
    candidate = Path(__file__).resolve().parents[2]
    if (candidate / "config" / "default.yaml").is_file():
        return candidate
    cwd = Path.cwd()
    if (cwd / "config" / "default.yaml").is_file():
        return cwd
    return candidate


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="configghost",
        description="Recover configuration functions from firmware; write workbooks under -o.",
    )
    parser.add_argument("--config", help="YAML configuration file")
    subparsers = parser.add_subparsers(dest="command", required=True)

    analyze = subparsers.add_parser(
        "analyze",
        help="Run the full pipeline on a firmware file or a folder of firmwares",
    )
    analyze.add_argument("input", help="Firmware image, unpacked rootfs, or dataset folder")
    analyze.add_argument("-o", "--output", required=True)
    analyze.add_argument("--dataset", help="Dataset label written into the member workbook")
    analyze.set_defaults(handler=_cmd_analyze)

    firmware = subparsers.add_parser("firmware", help="Alias for analyze")
    firmware.add_argument("input")
    firmware.add_argument("-o", "--output", required=True)
    firmware.add_argument("--dataset")
    firmware.set_defaults(handler=_cmd_analyze)

    stage1 = subparsers.add_parser(
        "extract",
        help="Stage 1 only: unpack and write candidates.xlsx",
    )
    stage1.add_argument("input")
    stage1.add_argument("-o", "--output", required=True)
    stage1.set_defaults(handler=_cmd_extract)

    stage2 = subparsers.add_parser(
        "identify",
        help="Stage 2 only: read candidates.xlsx and write config_pairs.xlsx",
    )
    stage2.add_argument("candidates_xlsx")
    stage2.add_argument("-o", "--output", required=True)
    stage2.set_defaults(handler=_cmd_identify)

    fblg = subparsers.add_parser(
        "fblg",
        help="Stage 3 only: read candidates.xlsx + config_pairs.xlsx and write FBLG products",
    )
    fblg.add_argument("candidates_xlsx")
    fblg.add_argument("-o", "--output", required=True)
    fblg.add_argument("--pairs", help="Existing config_pairs.xlsx (otherwise Stage 2 is run)")
    fblg.set_defaults(handler=_cmd_fblg)

    mine = subparsers.add_parser(
        "mine",
        help="BGPC pruning + SGEC taint: targets.xlsx + catalog.xlsx → pruning.xlsx + vulnerabilities.xlsx",
    )
    mine.add_argument(
        "targets_xlsx",
        help="candidates.xlsx (or a workbook whose first path-like column lists binaries)",
    )
    mine.add_argument(
        "catalog_xlsx",
        nargs="?",
        help="Read/write parameter catalog (default: catalogs/config_functions.xlsx)",
    )
    mine.add_argument("-o", "--output", required=True)
    mine.add_argument("--dataset")
    mine.add_argument("--device")
    mine.set_defaults(handler=_cmd_mine)

    summarize = subparsers.add_parser(
        "summarize",
        help="After a dataset mine: write Alerts and Pruned sheets from vulnerabilities.xlsx files",
    )
    summarize.add_argument(
        "source",
        help="A mine output directory, or one vulnerabilities.xlsx",
    )
    summarize.add_argument("-o", "--output", required=True, help="Summary workbook path")
    summarize.set_defaults(handler=_cmd_summarize)

    ae = subparsers.add_parser(
        "ae",
        help="Run the five AE experiments and write one workbook (Tables III-VII)",
    )
    ae.add_argument("-i", "--input", dest="input", help="ConfigGhost-dataset directory")
    ae.add_argument("input_pos", nargs="?", default=None, help=argparse.SUPPRESS)
    ae.add_argument("-o", "--output", required=True, help="Output directory")
    ae.add_argument("--output-xlsx", help="Combined workbook path")
    ae.add_argument("--dataset", help="Dataset label override")
    ae.add_argument("--catalog", help="Base CAF catalog workbook")
    ae.add_argument("--skip-ablation1-llm", action="store_true")
    ae.add_argument("--rerun-bgpc-ablation", action="store_true")
    ae.set_defaults(handler=_cmd_ae)
    return parser


def _load(args: argparse.Namespace):
    config_path = Path(args.config) if args.config else _project_root() / "config/default.yaml"
    config = load_config(config_path)
    apply_llm_env(config)
    return config


def _cmd_analyze(args: argparse.Namespace) -> int:
    index = run_analyze(
        args.input,
        args.output,
        _load(args),
        dataset=getattr(args, "dataset", None),
    )
    print(f"config_functions: {index.get('config_functions.xlsx', '')}")
    print(f"timing: {index.get('timing.xlsx', '')}")
    return 0


def _cmd_extract(args: argparse.Namespace) -> int:
    config = _load(args)
    output = Path(args.output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    document = extract.run(args.input, output, config.extract_tool)
    workbook = candidates_xlsx.write(output / "candidates.xlsx", document)
    stats = document.get("stats") or {}
    print(f"filesystem_root: {document.get('filesystem_root')}")
    print(
        "components: {total} (http={http}, cgi={cgi}, lib={lib}, startup={startup})".format(
            total=stats.get("components", 0),
            http=stats.get("http_services", 0),
            cgi=stats.get("cgi_files", 0),
            lib=stats.get("libraries", 0),
            startup=stats.get("startup", 0),
        )
    )
    print(f"boot entries: {stats.get('boot_entries', 0)}")
    print(f"workbook: {workbook}")
    return 0 if document.get("status") == "ok" else 1


def _cmd_identify(args: argparse.Namespace) -> int:
    workbook = run_identify(args.candidates_xlsx, args.output, _load(args))
    document = pairs_xlsx.load(workbook)
    stats = document.get("stats") or {}
    print(f"candidates: {args.candidates_xlsx}")
    print(
        "pairs: {pairs} (analyzed={analyzed}, no_symbols={skip}, no_key={key})".format(
            pairs=stats.get("pair_count", 0),
            analyzed=stats.get("analyzed", 0),
            skip=stats.get("skipped_no_symbols", 0),
            key=stats.get("skipped_no_key", 0),
        )
    )
    print(f"workbook: {workbook}")
    return 0


def _cmd_fblg(args: argparse.Namespace) -> int:
    index = run_fblg(
        args.candidates_xlsx,
        args.output,
        _load(args),
        pairs_xlsx_path=args.pairs,
    )
    print(f"candidates: {args.candidates_xlsx}")
    print(f"config_pairs: {index.get('config_pairs.xlsx', '')}")
    print(f"fblg: {index.get('fblg.xlsx', '')}")
    print(f"config_functions: {index.get('config_functions.xlsx', '')}")
    print(f"timing: {index.get('timing.xlsx', '')}")
    return 0


def _cmd_summarize(args: argparse.Namespace) -> int:
    workbook = dataset_summary.write_dataset_summary(args.source, args.output)
    print(f"summary: {workbook}")
    return 0


def _cmd_ae(args: argparse.Namespace) -> int:
    input_path = args.input or args.input_pos
    if not input_path:
        raise SystemExit("configghost ae requires an input path via -i / --input")
    config = _load(args)
    xlsx_path = run_ae_pipeline(
        input_path=input_path,
        output_dir=Path(args.output),
        config=config,
        dataset=args.dataset,
        catalog_override=Path(args.catalog) if args.catalog else None,
        output_xlsx=args.output_xlsx,
        run_unpaired_llm=not args.skip_ablation1_llm,
        rerun_without_bgpc=args.rerun_bgpc_ablation,
    )
    print(f"ae_results: {xlsx_path}")
    return 0


def _cmd_mine(args: argparse.Namespace) -> int:
    catalog = args.catalog_xlsx or str(default_catalog_path())
    index = run_mine(
        args.targets_xlsx,
        catalog,
        args.output,
        _load(args),
        dataset=getattr(args, "dataset", None) or "",
        device_model=getattr(args, "device", None) or "",
    )
    print(f"pruning: {index.get('pruning.xlsx', '')}")
    print(f"vulnerabilities: {index.get('vulnerabilities.xlsx', '')}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.handler(args))


if __name__ == "__main__":
    sys.exit(main())
