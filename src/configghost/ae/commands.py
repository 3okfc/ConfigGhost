"""Command-line entry points for the five AE experiments and run_all.py."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Optional, Sequence

from ..core.config import AppConfig, load_config
from .llm_check import apply_llm_env
from .runner import (
    run_ae_pipeline,
    run_bgpc_ablation,
    run_caf_ablation,
    run_caf_identifier,
    run_lca_analyzer,
    run_runtime,
)


def repo_root_from(explicit: Optional[Path] = None) -> Path:
    if explicit is not None:
        return explicit.resolve()
    candidate = Path(__file__).resolve().parents[3]
    if (candidate / "config" / "default.yaml").is_file():
        return candidate
    cwd = Path.cwd()
    if (cwd / "config" / "default.yaml").is_file():
        return cwd
    return candidate


def load_app_config(repo: Path, config_path: Optional[str]) -> AppConfig:
    path = Path(config_path) if config_path else repo / "config" / "default.yaml"
    config = load_config(path)
    apply_llm_env(config)
    return config


def _add_config(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--config",
        help="YAML configuration file (default: config/default.yaml)",
    )


def main_caf_identifier(argv: Sequence[str] | None = None, *, repo: Optional[Path] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="run_caf_identifier.py",
        description=(
            "CAF Identifier: Candidate Component Localization (CCL), "
            "Semantic Anchor Identification (SAI), and FBLG recovery. "
            "Prints Table III."
        ),
    )
    parser.add_argument("-i", "--input", required=True, help="ConfigGhost-dataset directory")
    parser.add_argument("-o", "--output", required=True, help="Output directory")
    parser.add_argument("--dataset", help="Dataset label override")
    _add_config(parser)
    args = parser.parse_args(argv)
    root = repo_root_from(repo)
    config = load_app_config(root, args.config)
    run_caf_identifier(args.input, args.output, config, dataset=args.dataset, check_llm=True)
    return 0


def main_caf_ablation(argv: Sequence[str] | None = None, *, repo: Optional[Path] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="run_caf_ablation.py",
        description=(
            "Ablation of CAF Identifier: semantic pairing, FBLG recovery, "
            "and the structural guard. Input is the CAF Identifier output directory. "
            "Prints Table IV."
        ),
    )
    parser.add_argument(
        "-i",
        "--input",
        required=True,
        help="CAF Identifier output directory",
    )
    parser.add_argument("-o", "--output", help="Output directory (default: the input directory)")
    parser.add_argument(
        "--skip-unpaired-llm",
        action="store_true",
        help="Skip the LLM-unpaired query and report that row as zero",
    )
    _add_config(parser)
    args = parser.parse_args(argv)
    root = repo_root_from(repo)
    config = load_app_config(root, args.config)
    run_caf_ablation(
        args.input,
        config,
        output_dir=args.output,
        run_unpaired_llm=not args.skip_unpaired_llm,
        check_llm=True,
    )
    return 0


def main_lca_analyzer(argv: Sequence[str] | None = None, *, repo: Optional[Path] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="run_lca_analyzer.py",
        description=(
            "Exploitable LCA Analyzer: Boot-Guided Persistence Confirmation (BGPC) "
            "and Sink-Guided Exploitability Confirmation (SGEC). "
            "Input is the CAF Identifier output directory. Prints Table V."
        ),
    )
    parser.add_argument("-i", "--input", required=True, help="CAF Identifier output directory")
    parser.add_argument("-o", "--output", help="Output directory (default: the input directory)")
    parser.add_argument("--catalog", help="Base CAF catalog (default: catalogs/config_functions.xlsx)")
    _add_config(parser)
    args = parser.parse_args(argv)
    root = repo_root_from(repo)
    config = load_app_config(root, args.config)
    catalog = Path(args.catalog) if args.catalog else None
    run_lca_analyzer(args.input, config, output_dir=args.output, catalog=catalog)
    return 0


def main_bgpc_ablation(argv: Sequence[str] | None = None, *, repo: Optional[Path] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="run_bgpc_ablation.py",
        description=(
            "Ablation of Stage 1, Boot-Guided Persistence Confirmation. "
            "Input is the CAF Identifier output directory after the Exploitable LCA Analyzer. "
            "Prints Table VI."
        ),
    )
    parser.add_argument("-i", "--input", required=True, help="CAF Identifier output directory")
    parser.add_argument("-o", "--output", help="Output directory (default: the input directory)")
    parser.add_argument("--catalog", help="Base CAF catalog used when re-running without BGPC")
    parser.add_argument(
        "--rerun",
        action="store_true",
        help="Re-run SGEC with BGPC disabled instead of using the saved alert diff",
    )
    _add_config(parser)
    args = parser.parse_args(argv)
    root = repo_root_from(repo)
    config = load_app_config(root, args.config)
    catalog = Path(args.catalog) if args.catalog else None
    run_bgpc_ablation(
        args.input,
        config,
        output_dir=args.output,
        catalog=catalog,
        rerun_without_bgpc=args.rerun,
    )
    return 0


def main_runtime(argv: Sequence[str] | None = None, *, repo: Optional[Path] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="run_runtime.py",
        description=(
            "Static-analysis runtime across CCL, SAI, FBLG, BGPC, and SGEC. "
            "Input is the CAF Identifier output directory. Prints Table VII."
        ),
    )
    parser.add_argument("-i", "--input", required=True, help="CAF Identifier output directory")
    parser.add_argument("-o", "--output", help="Output directory (default: the input directory)")
    args = parser.parse_args(argv)
    del repo
    run_runtime(args.input, output_dir=args.output)
    return 0


def main_all(argv: Sequence[str] | None = None, *, repo: Optional[Path] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="run_all.py",
        description=(
            "Run CAF Identifier, the CAF Identifier ablation, the Exploitable LCA Analyzer, "
            "the BGPC ablation, and the runtime measurement. "
            "Prints Tables III-VII and writes one combined workbook."
        ),
    )
    parser.add_argument("-i", "--input", required=True, help="ConfigGhost-dataset directory")
    parser.add_argument("-o", "--output", required=True, help="Output directory")
    parser.add_argument("--dataset", help="Dataset label override")
    parser.add_argument("--catalog", help="Base CAF catalog (default: catalogs/config_functions.xlsx)")
    parser.add_argument("--output-xlsx", help="Combined workbook path")
    parser.add_argument(
        "--skip-unpaired-llm",
        action="store_true",
        help="Skip the LLM-unpaired query in the CAF Identifier ablation",
    )
    parser.add_argument(
        "--rerun-bgpc",
        action="store_true",
        help="Re-run SGEC with BGPC disabled for Table VI",
    )
    _add_config(parser)
    args = parser.parse_args(argv)
    root = repo_root_from(repo)
    config = load_app_config(root, args.config)
    run_ae_pipeline(
        input_path=args.input,
        output_dir=args.output,
        config=config,
        dataset=args.dataset,
        catalog_override=Path(args.catalog) if args.catalog else None,
        output_xlsx=args.output_xlsx,
        run_unpaired_llm=not args.skip_unpaired_llm,
        rerun_without_bgpc=args.rerun_bgpc,
    )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    return main_all(argv)


if __name__ == "__main__":
    sys.exit(main())
