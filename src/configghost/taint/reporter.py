"""Exploitable LCA Analyzer Stage 2 (SGEC): writes confirmed unsafe flows and filtered findings."""

import csv
import json
import os
from datetime import datetime

from .config import SOURCE_MAP
from .datatypes import Vulnerability, AnalysisStats


def _source_key_text(vuln, missing: str) -> str:
    cfg = SOURCE_MAP.get(vuln.source_func or "")
    if cfg and getattr(cfg, "buf_fill", False) and vuln.sink_func == vuln.source_func:
        return vuln.source_key or ""
    return vuln.source_key or missing


def save_reports(vulns: list, stats: AnalysisStats,
                 binary_name: str, output_dir: str):
    os.makedirs(output_dir, exist_ok=True)
    _save_csv(vulns, output_dir)
    _save_json(vulns, stats, binary_name, output_dir)
    _print_summary(vulns, stats)


def _save_csv(vulns: list, output_dir: str):
    csv_path = os.path.join(output_dir, "vuln_report.csv")
    fields = [
        "Vulnerable", "Vulnerability_Type", "Function_Name", "Address",
        "Source_Key", "Source_Function", "Sink_Function",
        "FP_Filter_Reason", "Execution_Path",
    ]
    sorted_vulns = sorted(vulns, key=lambda v: v.is_vulnerable, reverse=True)

    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for v in sorted_vulns:
            writer.writerow({
                "Vulnerable": str(v.is_vulnerable),
                "Vulnerability_Type": v.vuln_type,
                "Function_Name": v.func_name,
                "Address": hex(v.sink_addr),
                "Source_Key": _source_key_text(v, "N/A"),
                "Source_Function": v.source_func or "N/A",
                "Sink_Function": v.sink_func,
                "FP_Filter_Reason": v.fp_reason,
                "Execution_Path": v.path_str(),
            })
    print(f"[+] CSV report: {csv_path}")


def _save_json(vulns: list, stats: AnalysisStats,
               binary_name: str, output_dir: str):
    json_path = os.path.join(output_dir, "vuln_report.json")

    true_vulns = [v for v in vulns if v.is_vulnerable]
    filtered = [v for v in vulns if not v.is_vulnerable]

    report = {
        "metadata": {
            "tool": "ConfigGhost",
            "binary": binary_name,
            "timestamp": datetime.now().isoformat(),
        },
        "statistics": {
            "total_functions": stats.total_functions,
            "analyzed_functions": stats.analyzed_functions,
            "decompile_failures": stats.decompile_failures,
            "sources_found": stats.sources_found,
            "vulnerabilities_confirmed": len(true_vulns),
            "false_positives_filtered": len(filtered),
            "vulns_pruned_by_ilca": stats.vulns_pruned_by_ilca,
            "analysis_time_seconds": round(stats.analysis_time, 2),
        },
        "vulnerabilities": [v.to_dict() for v in true_vulns],
        "filtered": [v.to_dict() for v in filtered],
    }

    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    print(f"[+] JSON report: {json_path}")


def _print_summary(vulns: list, stats: AnalysisStats):
    true_vulns = [v for v in vulns if v.is_vulnerable]
    filtered = [v for v in vulns if not v.is_vulnerable]

    print()
    print("=" * 60)
    print("  ConfigGhost analysis report")
    print("=" * 60)
    print(f"  Total functions: {stats.total_functions}")
    print(f"  Analyzed: {stats.analyzed_functions}")
    print(f"  Decompile failures: {stats.decompile_failures}")
    print(f"  Sources found: {stats.sources_found}")
    print(f"  Confirmed findings: {len(true_vulns)}")
    print(f"  Filtered FPs: {len(filtered)}")
    if stats.vulns_pruned_by_ilca > 0:
        print(f"  BGPC pruned: {stats.vulns_pruned_by_ilca}")
    print(f"  Analysis time: {stats.analysis_time:.1f}s")
    print("=" * 60)

    if true_vulns:
        print()
        by_type = {}
        for v in true_vulns:
            by_type.setdefault(v.vuln_type, []).append(v)

        for vtype, vs in by_type.items():
            print(f"  [{vtype.upper()}] ({len(vs)} findings)")
            for v in vs[:10]:
                print(f"    {v.func_name} @ {hex(v.sink_addr)}")
                print(f"      Source: {v.source_func}(\"{_source_key_text(v, '?')}\")")
                print(f"      Sink: {v.sink_func}")
            if len(vs) > 10:
                print(f"    ... and {len(vs) - 10} more")
        print()

    if filtered:
        reasons = {}
        for v in filtered:
            key = v.fp_reason.split(":")[0].strip() if ":" in v.fp_reason else v.fp_reason
            reasons[key] = reasons.get(key, 0) + 1
        print("  FP filter reason counts:")
        for reason, count in sorted(reasons.items(), key=lambda x: -x[1]):
            print(f"    {reason}: {count}")
        print()
