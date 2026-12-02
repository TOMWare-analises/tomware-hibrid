#!/usr/bin/env python3
"""
TOMWare v2 — Hybrid 2-Phase Orchestrator (Static Triage -> Dynamic Interception)

Phase 1 (Static):
  Runs tomware_static_triage.py to classify static evasion indicators into the
  3 taxonomy modules:
    - Transp-Structural (-ms)
    - Transp-Temporal   (-mt)
    - Overhead          (-mo)

Phase 2 (Dynamic A/B):
  - Round 1: Pin ONLY (no countermeasures) -> observe if Pin is detected
  - Round 2: Pin + TOMWare.dll with ONLY the modules selected in Phase 1 + -mc
  - Report : Compares Phase 1 predictions vs Phase 2 runtime interceptions per module.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List

from tomware_static_triage import analyze_pe_bytes, read_sample_bytes


def run_cmd(cmd: List[str], timeout_sec: int = 30) -> Dict[str, Any]:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec)
        return {
            "returncode": proc.returncode,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
            "timed_out": False,
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "returncode": -1,
            "stdout": (exc.stdout or "") if isinstance(exc.stdout, str) else "",
            "stderr": (exc.stderr or "") if isinstance(exc.stderr, str) else "",
            "timed_out": True,
        }


def summarize_telemetry_by_module(events: Dict[str, Any]) -> Dict[str, Any]:
    cov = events.get("taxonomy_coverage", {})
    mapping = {
        "Transp-Structural": cov.get("transparency_structural", {}),
        "Transp-Temporal": cov.get("transparency_temporal", {}),
        "Overhead": cov.get("overhead", {}),
    }
    summary: Dict[str, Any] = {}
    for mod_name, leaves in mapping.items():
        active_leaves = {}
        total_intercepted = 0
        total_mitigated = 0
        total_target = 0
        for leaf, stats in leaves.items():
            inter = int(stats.get("intercepted", 0))
            mit = int(stats.get("mitigated", 0))
            tgt = int(stats.get("target_calls", 0))
            total_intercepted += inter
            total_mitigated += mit
            total_target += tgt
            if inter > 0 or mit > 0 or tgt > 0:
                active_leaves[leaf] = stats
        summary[mod_name] = {
            "total_intercepted": total_intercepted,
            "total_mitigated": total_mitigated,
            "total_target_calls": total_target,
            "active_leaves": active_leaves,
        }
    return summary


def main() -> int:
    ap = argparse.ArgumentParser(description="TOMWare v2 Hybrid 2-Phase Orchestrator")
    ap.add_argument("--sample", required=True, help="Path to target Windows x64 PE executable")
    ap.add_argument("--sample-args", default="", help="Space-separated arguments passed to the target executable")
    ap.add_argument("--pin", required=True, help="Path to pin.exe")
    ap.add_argument("--tomware-dll", required=True, help="Path to TOMWare.dll")
    ap.add_argument("--out-dir", default="hybrid_results", help="Output directory for JSON reports")
    ap.add_argument("--modules", default="", help="Optional comma-separated module override: Transp-Structural,Transp-Temporal,Overhead")
    ap.add_argument("--timeout", type=int, default=30, help="Per-run timeout in seconds")
    args = ap.parse_args()

    sample_args = args.sample_args.split() if args.sample_args.strip() else []
    mod_to_flag = {
        "Transp-Structural": "-ms", "ms": "-ms", "-ms": "-ms",
        "Transp-Temporal": "-mt", "mt": "-mt", "-mt": "-mt",
        "Overhead": "-mo", "mo": "-mo", "-mo": "-mo",
    }
    forced_flags: List[str] = []
    if args.modules.strip():
        for tok in args.modules.split(","):
            tok = tok.strip()
            if tok in mod_to_flag and mod_to_flag[tok] not in forced_flags:
                forced_flags.append(mod_to_flag[tok])

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    tag = Path(args.sample).stem
    if sample_args:
        tag += "_" + "_".join(a.lstrip("-") for a in sample_args if not a.startswith("--"))

    print(f"================ [PHASE 1: STATIC TRIAGE] {args.sample} ================")
    data = read_sample_bytes(args.sample)
    triage = analyze_pe_bytes(data, os.path.basename(args.sample))
    flags = forced_flags if forced_flags else triage["recommended_flags"]
    if not flags:
        flags = ["-ms", "-mt", "-mo"]

    triage_path = out_dir / f"{tag}_phase1_static.json"
    triage_path.write_text(json.dumps(triage, indent=2), encoding="utf-8")

    print(f"  Arch: {triage['arch']} | Entropy: {triage['entropy']} | Packed: {triage['is_packed_or_obfuscated']}")
    for mod in ("Transp-Structural", "Transp-Temporal", "Overhead"):
        m = triage["modules"][mod]
        status = "ACTIVATE" if m["flag"] in flags else "IDLE"
        print(f"  - {mod:18s} ({m['flag']}): {status:8s} | static_leaves={list(m['indicators'].keys())}")
    print(f"  Selected Phase 2 Flags: {' '.join(flags)}")

    print(f"\n================ [PHASE 2: DYNAMIC A/B INTERCEPTION] ================")
    round1_cmd = [args.pin, "-t", args.tomware_dll, "-q", "--", args.sample, *sample_args]
    print("  [Round 1] Pin ONLY (no modules)...")
    r1 = run_cmd(round1_cmd, timeout_sec=args.timeout)
    print(f"    ExitCode={r1['returncode']} | TimedOut={r1['timed_out']}")
    for line in r1["stdout"].strip().splitlines():
        print(f"    | {line}")

    events_path = out_dir / f"{tag}_phase2_events.json"
    round2_cmd = [
        args.pin, "-t", args.tomware_dll, *flags, "-mc", "-mcf", str(events_path), "-q",
        "--", args.sample, *sample_args,
    ]
    print(f"  [Round 2] Pin + TOMWare ({' '.join(flags)} -mc)...")
    r2 = run_cmd(round2_cmd, timeout_sec=args.timeout)
    print(f"    ExitCode={r2['returncode']} | TimedOut={r2['timed_out']}")
    for line in r2["stdout"].strip().splitlines():
        print(f"    | {line}")

    events: Dict[str, Any] = {}
    module_summary: Dict[str, Any] = {}
    if events_path.exists():
        events = json.loads(events_path.read_text(encoding="utf-8"))
        module_summary = summarize_telemetry_by_module(events)

    report = {
        "sample": args.sample,
        "sample_args": args.sample_args,
        "phase1_static_triage": triage,
        "phase2_selected_flags": flags,
        "phase2_round1_pin_only": {"returncode": r1["returncode"], "timed_out": r1["timed_out"]},
        "phase2_round2_tomware": {"returncode": r2["returncode"], "timed_out": r2["timed_out"]},
        "phase2_module_actions": module_summary,
        "evasion_verdict": events.get("evasion_verdict", {}),
    }
    report_path = out_dir / f"{tag}_hybrid_report.json"
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print("\n================ [HYBRID SUMMARY BY MODULE] ================")
    for mod in ("Transp-Structural", "Transp-Temporal", "Overhead"):
        ms = module_summary.get(mod, {})
        print(
            f"  - {mod:18s}: intercepted={ms.get('total_intercepted', 0):5d} | "
            f"mitigated={ms.get('total_mitigated', 0):5d} | "
            f"target_calls={ms.get('total_target_calls', 0):3d} | "
            f"leaves={list(ms.get('active_leaves', {}).keys())}"
        )
    print("  Evasion Verdict:", json.dumps(report["evasion_verdict"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
