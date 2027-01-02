#!/usr/bin/env python3
"""Read-only extraction for the JISA scientific audit of the Pin Dike campaign.

Reads dataset files, the manifest, and result zips. Writes only under the audit
work directory. Does not execute samples and does not modify original results.
"""
from __future__ import annotations

import csv
import hashlib
import json
import struct
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

DIKE = Path(r"C:\Users\laert\TOMWare\sample_downloads\benign\DikeDataset")
MANIFEST = Path(r"C:\Users\laert\TOMWare-SPEC2006\experiments\dike_pilot\dike_full_manifest.csv")
ZIP_ROOT = Path(r"C:\Users\laert\TOMWare\vm_results\corpus_strata\dike_full")
WORK = Path(r"C:\Users\laert\TOMWare\docs\manuscripts\jisa_scientific_audit\_work")

MACHINE = {
    0x14C: "x86",
    0x8664: "x64",
    0x200: "ia64",
    0x1C0: "arm",
    0xAA64: "arm64",
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def pe_info(path: Path) -> dict:
    info = {
        "mz": False,
        "pe": False,
        "machine": "",
        "arch": "NOT_PE",
        "subsystem": "",
        "characteristics": "",
        "is_dll": "",
    }
    try:
        data = path.read_bytes()[:4096]
    except OSError as exc:
        info["arch"] = f"READ_ERROR:{exc}"
        return info
    if len(data) < 64 or data[:2] != b"MZ":
        return info
    info["mz"] = True
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\0\0":
        info["arch"] = "MZ_NOT_PE"
        return info
    info["pe"] = True
    machine = struct.unpack_from("<H", data, e_lfanew + 4)[0]
    chars = struct.unpack_from("<H", data, e_lfanew + 22)[0]
    info["machine"] = f"0x{machine:04X}"
    info["arch"] = MACHINE.get(machine, f"other_{machine:04X}")
    info["characteristics"] = f"0x{chars:04X}"
    info["is_dll"] = bool(chars & 0x2000)
    opt_magic_off = e_lfanew + 24
    if opt_magic_off + 70 <= len(data):
        magic = struct.unpack_from("<H", data, opt_magic_off)[0]
        sub_off = opt_magic_off + (68 if magic in (0x10B, 0x20B) else None or 0)
        if magic in (0x10B, 0x20B) and sub_off + 2 <= len(data):
            info["subsystem"] = str(struct.unpack_from("<H", data, sub_off)[0])
    return info


def load_labels() -> dict:
    out = {}
    for cat in ("benign", "malware"):
        path = DIKE / "labels" / f"{cat}.csv"
        with path.open(encoding="utf-8", newline="") as fh:
            for row in csv.DictReader(fh):
                out[row["hash"].upper()] = {"label_file": cat, **row}
    return out


def load_json(zf: zipfile.ZipFile, suffix: str):
    names = [n for n in zf.namelist() if n.endswith(suffix)]
    if not names:
        return None, None
    with zf.open(names[0]) as fh:
        return json.loads(fh.read().decode("utf-8")), names[0]


def na(value):
    if value is None or value == "":
        return "NA"
    return value


def extract_zip(zp: Path) -> dict:
    rec = {
        "zip_path": str(zp),
        "category": zp.parent.name,
        "label": zp.stem,
        "zip_bytes": zp.stat().st_size,
        "zip_mtime_local": datetime.fromtimestamp(zp.stat().st_mtime).isoformat(timespec="seconds"),
        "zip_ok": False,
        "zip_error": "",
        "zip_entries": "",
        "unusual_extensions": "",
        "has_hybrid": False,
        "has_behavioral": False,
        "has_phase1": False,
        "has_phase2": False,
        "has_terminal": False,
        "has_ui_events": False,
        "has_sysmon_name": False,
    }
    try:
        with zipfile.ZipFile(zp) as zf:
            bad = zf.testzip()
            names = zf.namelist()
            rec["zip_entries"] = "|".join(names)
            rec["zip_ok"] = bad is None
            if bad:
                rec["zip_error"] = f"CRC_FAIL:{bad}"
            exts = sorted({Path(n).suffix.lower() for n in names})
            unusual = [e for e in exts if e not in {".json", ".txt", ".csv", ""}]
            rec["unusual_extensions"] = "|".join(unusual)
            rec["has_sysmon_name"] = any("sysmon" in n.lower() for n in names)
            hybrid, _ = load_json(zf, "_hybrid_report.json")
            behav, _ = load_json(zf, "_behavioral_eval.json")
            phase1, _ = load_json(zf, "_phase1_static.json")
            events, _ = load_json(zf, "_phase2_events.json")
            rec["has_hybrid"] = hybrid is not None
            rec["has_behavioral"] = behav is not None
            rec["has_phase1"] = phase1 is not None
            rec["has_phase2"] = events is not None
            rec["has_terminal"] = any(n.endswith("terminal_output.txt") for n in names)
            rec["has_ui_events"] = any(n.endswith("ui_events.csv") for n in names)
    except Exception as exc:
        rec["zip_error"] = str(exc)
        return rec

    if not hybrid:
        rec["zip_error"] = rec["zip_error"] or "MISSING_HYBRID"
        return rec

    prov = hybrid.get("run_provenance") or {}
    p1 = hybrid.get("phase1_static_triage") or {}
    r1 = hybrid.get("phase2_round1_pin_only") or {}
    r2 = hybrid.get("phase2_round2_tomware") or {}
    sci = hybrid.get("scientific_validation") or {}
    val = sci.get("experimental_validity") or {}
    oh = hybrid.get("overhead_wall_clock") or {}
    tel = hybrid.get("telemetry_integrity") or {}
    life = hybrid.get("run_lifecycle") or {}
    temp = hybrid.get("temporal_domains") or {}
    e1 = r1.get("exit_classification") or {}
    e2 = r2.get("exit_classification") or {}
    flags = hybrid.get("phase2_selected_flags") or []
    timeout = prov.get("timeout_policy") or {}

    rec.update(
        {
            "schema_version": hybrid.get("schema_version"),
            "experiment_id": prov.get("experiment_id"),
            "run_id": prov.get("run_id"),
            "protocol_version": prov.get("protocol_version"),
            "protocol_status": prov.get("protocol_status"),
            "sample_sha256": prov.get("sample_sha256"),
            "pin_sha256": prov.get("pin_sha256"),
            "pintool_sha256": prov.get("pintool_sha256"),
            "timeout_s": timeout.get("max_timeout_s"),
            "idle_s": timeout.get("idle_stop_s"),
            "experiment_start_utc": prov.get("experiment_start_utc"),
            "experiment_end_utc": prov.get("experiment_end_utc"),
            "arch_report": p1.get("arch"),
            "eligibility_report": p1.get("execution_eligibility"),
            "skip_reasons": "|".join(p1.get("execution_skip_reasons") or [])
            if isinstance(p1.get("execution_skip_reasons"), list)
            else p1.get("execution_skip_reasons"),
            "flags": " ".join(flags) if isinstance(flags, list) else flags,
            "r1_started": life.get("round1_started"),
            "r2_started": life.get("round2_started"),
            "r1_exit": e1.get("exit_reason") or val.get("r1_exit_reason"),
            "r2_exit": e2.get("exit_reason") or val.get("r2_exit_reason"),
            "r1_exit_hybrid_field": val.get("r1_exit_reason"),
            "r2_exit_hybrid_field": val.get("r2_exit_reason"),
            "r1_completeness": e1.get("run_completeness"),
            "r2_completeness": e2.get("run_completeness"),
            "r1_obs_from_exit": e1.get("experimental_validity"),
            "r2_obs_from_exit": e2.get("experimental_validity"),
            "r1_returncode": r1.get("returncode"),
            "r2_returncode": r2.get("returncode"),
            "r1_timed_out": r1.get("timed_out"),
            "r2_timed_out": r2.get("timed_out"),
            "r1_idle_stopped": r1.get("idle_stopped"),
            "r2_idle_stopped": r2.get("idle_stopped"),
            "r1_elapsed_ms": r1.get("elapsed_ms"),
            "r2_elapsed_ms": r2.get("elapsed_ms"),
            "r1_elapsed_wall_ms": r1.get("elapsed_wall_ms"),
            "r2_elapsed_wall_ms": r2.get("elapsed_wall_ms"),
            "r1_elapsed_poll_ms": r1.get("elapsed_poll_ms"),
            "r2_elapsed_poll_ms": r2.get("elapsed_poll_ms"),
            "r1_timing_source": r1.get("timing_source"),
            "r2_timing_source": r2.get("timing_source"),
            "r1_peak_memory_mb": r1.get("peak_mem_mb"),
            "r2_peak_memory_mb": r2.get("peak_mem_mb"),
            "r1_observation_validity": val.get("observation_validity_r1"),
            "r2_observation_validity": val.get("observation_validity_r2"),
            "comparison_validity": val.get("comparison_validity"),
            "combined_experimental_validity": sci.get("combined_experimental_validity"),
            "overhead_comparable": oh.get("comparable"),
            "overhead_pin_ms": oh.get("pin_ms"),
            "overhead_tomware_ms": oh.get("tomware_ms"),
            "overhead_delta_ms": oh.get("delta_ms"),
            "overhead_ratio": oh.get("ratio"),
            "overhead_note": oh.get("note"),
            "lab_wall_clock_r1_ms": temp.get("lab_wall_clock_r1_ms"),
            "lab_wall_clock_r2_ms": temp.get("lab_wall_clock_r2_ms"),
            "telemetry_status": tel.get("telemetry_status") or sci.get("telemetry_integrity_status"),
            "events_persisted": tel.get("events_persisted"),
            "target_calls_total": tel.get("target_calls_total"),
            "forensic_log_truncated": tel.get("forensic_log_truncated"),
            "detail_event_log_truncated": tel.get("detail_event_log_truncated"),
            "aggregate_counters_complete": tel.get("aggregate_counters_complete"),
            "detail_event_cap": tel.get("detail_event_cap"),
            "estimated_unlogged_events": tel.get("estimated_unlogged_events"),
            "l2": sci.get("interventions_recorded_l2"),
            "l3": sci.get("effects_verified_l3"),
            "efficacy": sci.get("overall_efficacy_status"),
            "transparency": sci.get("overall_transparency_status"),
            "counter_consistent": (hybrid.get("counter_consistency_audit") or {}).get("consistent")
            if isinstance(hybrid.get("counter_consistency_audit"), dict)
            else None,
        }
    )
    if behav:
        rec.update(
            {
                "behavioral_eligibility": behav.get("eligibility"),
                "behavioral_pairwise": behav.get("pairwise_class"),
                "behavioral_l3": behav.get("L3"),
                "behavioral_provenance": behav.get("telemetry_provenance"),
                "behavioral_sysmon_note": behav.get("sysmon_note"),
                "behavioral_metric_version": behav.get("metric_version"),
            }
        )
        rounds = behav.get("rounds") or {}
        for rnd in ("R1", "R2"):
            rr = rounds.get(rnd) or {}
            rec[f"behavioral_{rnd.lower()}_state"] = rr.get("state")
            rec[f"behavioral_{rnd.lower()}_collection"] = rr.get("behavior_collection")
    if events:
        rec["phase2_schema"] = events.get("schema_version") or events.get("schema")
        rec["phase2_has_sysmon"] = "sysmon" in json.dumps(events).lower()
    if phase1:
        rec["phase1_arch"] = phase1.get("arch")
        rec["phase1_eligibility"] = phase1.get("execution_eligibility")
    return rec


def main() -> None:
    WORK.mkdir(parents=True, exist_ok=True)
    labels = load_labels()
    manifest = list(csv.DictReader(MANIFEST.open(encoding="utf-8", newline="")))
    man_by_label = {(r["category"], r["label"]): r for r in manifest}

    dataset_rows = []
    hash_counts = Counter()
    for cat in ("benign", "malware"):
        folder = DIKE / "files" / cat
        for path in sorted(folder.iterdir()):
            if not path.is_file():
                continue
            digest = sha256_file(path)
            hash_counts[digest] += 1
            pe = pe_info(path) if path.suffix.lower() == ".exe" else {
                "mz": False,
                "pe": False,
                "machine": "",
                "arch": "OLE_OR_NON_EXE",
                "subsystem": "",
                "characteristics": "",
                "is_dll": "",
            }
            lab = labels.get(digest, {})
            label16 = digest[:16].lower()
            man = man_by_label.get((cat, label16))
            dataset_rows.append(
                {
                    "category_folder": cat,
                    "filename": path.name,
                    "extension": path.suffix.lower(),
                    "size_bytes": path.stat().st_size,
                    "sha256": digest,
                    "label16": label16,
                    "label_file": lab.get("label_file", "NA"),
                    "label_type": lab.get("type", "NA"),
                    "malice": lab.get("malice", "NA"),
                    "family_generic": lab.get("generic", "NA"),
                    "family_trojan": lab.get("trojan", "NA"),
                    "family_ransomware": lab.get("ransomware", "NA"),
                    "family_worm": lab.get("worm", "NA"),
                    "family_backdoor": lab.get("backdoor", "NA"),
                    "family_spyware": lab.get("spyware", "NA"),
                    "family_rootkit": lab.get("rootkit", "NA"),
                    "family_encrypter": lab.get("encrypter", "NA"),
                    "family_downloader": lab.get("downloader", "NA"),
                    "mz": pe["mz"],
                    "pe": pe["pe"],
                    "machine": pe["machine"],
                    "arch": pe["arch"],
                    "subsystem": pe["subsystem"],
                    "is_dll": pe["is_dll"],
                    "in_manifest": bool(man),
                    "manifest_eligibility": man.get("eligibility") if man else "NA",
                    "filename_matches_sha256": path.stem.upper() == digest,
                }
            )

    zip_rows = []
    zips = sorted(ZIP_ROOT.glob("*/*.zip"))
    for i, zp in enumerate(zips, 1):
        zip_rows.append(extract_zip(zp))
        if i % 500 == 0:
            print(f"extracted {i}/{len(zips)}", flush=True)

    def write_csv(path: Path, rows: list[dict]) -> None:
        fields = []
        seen = set()
        for row in rows:
            for key in row:
                if key not in seen:
                    seen.add(key)
                    fields.append(key)
        with path.open("w", encoding="utf-8", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
            w.writeheader()
            for row in rows:
                w.writerow({k: na(row.get(k)) for k in fields})

    write_csv(WORK / "dataset_files.csv", dataset_rows)
    write_csv(WORK / "zip_extract.csv", zip_rows)
    write_csv(WORK / "manifest_copy.csv", manifest)

    summary = {
        "extracted_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "dataset_files": len(dataset_rows),
        "dataset_unique_sha256": len(hash_counts),
        "dataset_duplicate_sha256": sum(1 for _, n in hash_counts.items() if n > 1),
        "manifest_rows": len(manifest),
        "zips": len(zip_rows),
        "zip_ok": sum(1 for r in zip_rows if r.get("zip_ok") is True),
        "zip_errors": sum(1 for r in zip_rows if r.get("zip_error")),
        "hybrid_present": sum(1 for r in zip_rows if r.get("has_hybrid") is True),
    }
    (WORK / "extract_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
