#!/usr/bin/env python3
"""
Analyze TOMWare v2 iterative lab runs (Schema v2 module_events.json + lab_runs_index.json).
Separates normal Windows OS calls from target-originated malware evasion attempts,
produces CSV + Markdown diagnostic reports for iterative tuning and paper tables.
"""
from __future__ import annotations

import csv
import json
import sys
from pathlib import Path


def load_json(path: Path) -> dict | list | None:
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except Exception:
        return None


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: python3 analyze_lab_runs.py <lab_output_dir>")
        return 1

    lab_dir = Path(sys.argv[1]).resolve()
    index_path = lab_dir / "lab_runs_index.json"
    runs = load_json(index_path)
    if not isinstance(runs, list):
        print(f"ERROR: Could not read run list from {index_path}")
        return 1

    rows = []
    technique_totals: dict[str, dict[str, int]] = {}

    for rec in runs:
        run_dir = Path(rec.get("run_dir", ""))
        # Support analyzing logs copied from Windows VM to macOS by falling back to relative structure.
        mc_path = run_dir / "module_events.json"
        if not mc_path.exists():
            stem = Path(rec["sample_name"]).stem
            cond_folder = "tomware_da" if rec["condition"] == "TOMWare_DA" else "pin_baseline"
            mc_path = lab_dir / stem / cond_folder / "module_events.json"

        mc = load_json(mc_path) if mc_path.exists() else None
        verdict = (mc or {}).get("evasion_verdict", {})
        tax = (mc or {}).get("taxonomy_coverage", {})

        triggered_leaves = []
        for group_name, leaves in tax.items():
            if not isinstance(leaves, dict):
                continue
            for leaf_name, stats in leaves.items():
                t_calls = int(stats.get("target_calls", 0))
                s_calls = int(stats.get("system_calls", 0))
                mitigated = int(stats.get("mitigated", 0))
                d_sys = int(stats.get("direct_syscalls", 0))
                if t_calls > 0 or d_sys > 0:
                    triggered_leaves.append(f"{leaf_name}({t_calls})")
                agg = technique_totals.setdefault(
                    leaf_name, {"target_calls": 0, "system_calls": 0, "mitigated": 0, "direct_syscalls": 0}
                )
                agg["target_calls"] += t_calls
                agg["system_calls"] += s_calls
                agg["mitigated"] += mitigated
                agg["direct_syscalls"] += d_sys

        rows.append({
            "sample_name": rec.get("sample_name"),
            "sample_class": rec.get("sample_class"),
            "condition": rec.get("condition"),
            "outcome": rec.get("outcome"),
            "exit_code": rec.get("exit_code"),
            "wall_ms": rec.get("wall_ms"),
            "peak_ws_mb": rec.get("peak_ws_mb"),
            "evasion_detected": verdict.get("evasion_detected", ""),
            "distinct_target_techniques": verdict.get("distinct_target_techniques", ""),
            "target_evasion_calls": verdict.get("total_target_evasion_calls", ""),
            "system_noise_calls": verdict.get("total_system_noise_calls", ""),
            "direct_syscalls": verdict.get("direct_syscalls_detected", ""),
            "triggered_leaves": "; ".join(triggered_leaves),
        })

    csv_out = lab_dir / "lab_diagnostic_report.csv"
    if rows:
        with csv_out.open("w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            writer.writeheader()
            writer.writerows(rows)

    md_out = lab_dir / "lab_diagnostic_report.md"
    lines = [
        "# TOMWare v2 — Iterative Lab Diagnostic Report",
        "",
        "## Per-Sample Summary (Normal OS Noise vs Target Evasion)",
        "",
        "| Sample | Class | Condition | Outcome | Wall (ms) | Evasion? | Target Calls | OS Noise | Direct Syscalls | Triggered Taxonomy Leaves |",
        "|--------|-------|-----------|---------|-----------|----------|--------------|----------|-----------------|---------------------------|",
    ]
    for r in rows:
        lines.append(
            f"| `{r['sample_name']}` | {r['sample_class']} | {r['condition']} | {r['outcome']} "
            f"| {r['wall_ms']} | {r['evasion_detected']} | {r['target_evasion_calls']} "
            f"| {r['system_noise_calls']} | {r['direct_syscalls']} | {r['triggered_leaves']} |"
        )

    lines.extend([
        "",
        "## Taxonomy Technique Frequency Across Runs",
        "",
        "| Taxonomy Leaf | Target Evasion Calls | OS System Noise | Direct Syscalls | Mitigated |",
        "|---------------|----------------------|-----------------|-----------------|-----------|",
    ])
    for leaf, st in sorted(technique_totals.items(), key=lambda kv: kv[1]["target_calls"], reverse=True):
        lines.append(
            f"| `{leaf}` | {st['target_calls']} | {st['system_calls']} | {st['direct_syscalls']} | {st['mitigated']} |"
        )

    md_out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Wrote: {csv_out}")
    print(f"Wrote: {md_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
