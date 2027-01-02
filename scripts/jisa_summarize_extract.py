#!/usr/bin/env python3
"""Summarize the read-only JISA extract. Does not touch original results."""
from __future__ import annotations

import csv
import json
import math
from collections import Counter, defaultdict
from pathlib import Path

WORK = Path(r"C:\Users\laert\TOMWare\docs\manuscripts\jisa_scientific_audit\_work")


def load(name):
    with (WORK / name).open(encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def num(v):
    if v in (None, "", "NA", "NOT_APPLICABLE"):
        return None
    try:
        return float(v)
    except ValueError:
        return None


def main():
    ds = load("dataset_files.csv")
    zips = load("zip_extract.csv")
    man = load("manifest_copy.csv")
    zip_by = {(r["category"], r["label"]): r for r in zips}

    print("DATASET", len(ds), Counter(r["category_folder"] for r in ds), Counter(r["extension"] for r in ds))
    print("ARCH_EXE", Counter((r["category_folder"], r["arch"]) for r in ds if r["extension"] == ".exe"))
    print("FILENAME_SHA_MISMATCH", sum(1 for r in ds if r["filename_matches_sha256"] != "True"))
    print("LABEL_MISSING", sum(1 for r in ds if r["label_file"] == "NA"))
    print("FOLDER_VS_LABELFILE", sum(1 for r in ds if r["label_file"] not in ("NA", r["category_folder"])))
    print("BENIGN_MALICE_NONZERO", sum(1 for r in ds if r["category_folder"] == "benign" and r["malice"] not in ("NA", "0", "0.0")))
    print("MALWARE_MALICE_ZERO", sum(1 for r in ds if r["category_folder"] == "malware" and r["malice"] in ("0", "0.0")))
    print("DLL", sum(1 for r in ds if r["is_dll"] == "True"))
    print("MANIFEST", len(man), Counter(r["category"] for r in man), Counter(r["eligibility"] for r in man))
    print("MANIFEST_SHA_EMPTY", sum(1 for r in man if not r.get("sha256")))
    print("MANIFEST_ARCH_EMPTY", sum(1 for r in man if not r.get("arch")))

    missing = [r for r in man if (r["category"], r["label"]) not in zip_by]
    print("MISSING", len(missing), Counter(r["category"] for r in missing))
    print("EXTRA_ZIPS", sum(1 for r in zips if (r["category"], r["label"]) not in {(m["category"], m["label"]) for m in man}))

    def c(field, rows=zips):
        return dict(Counter(r.get(field) or "NA" for r in rows))

    for field in [
        "protocol_version", "schema_version", "pin_sha256", "pintool_sha256", "timeout_s", "idle_s",
        "arch_report", "r1_exit", "r2_exit", "comparison_validity", "r1_observation_validity",
        "r2_observation_validity", "telemetry_status", "behavioral_eligibility", "behavioral_l3",
        "efficacy", "overhead_comparable", "r1_timing_source", "r2_timing_source", "flags",
        "detail_event_log_truncated", "aggregate_counters_complete", "has_sysmon_name",
        "behavioral_r1_collection", "behavioral_r2_collection",
    ]:
        print(field, c(field))

    print("PINTOOL_X_ARCH")
    print(Counter((r["pintool_sha256"][:8], r["arch_report"]) for r in zips))
    print("PINTOOL_X_CAT")
    print(Counter((r["pintool_sha256"][:8], r["category"]) for r in zips))

    starts = sorted(r["experiment_start_utc"] for r in zips if r.get("experiment_start_utc") not in (None, "", "NA"))
    print("START_MIN", starts[0] if starts else None, "START_MAX", starts[-1] if starts else None)
    print("ZIP_MTIME_MIN", min(r["zip_mtime_local"] for r in zips), "MAX", max(r["zip_mtime_local"] for r in zips))

    # pintool by day
    by_day = defaultdict(Counter)
    for r in zips:
        day = (r.get("experiment_start_utc") or "")[:10]
        by_day[day][r["pintool_sha256"][:8]] += 1
    print("PINTOOL_BY_DAY")
    for day in sorted(by_day):
        print(day, dict(by_day[day]))

    # comparable timing
    comp = []
    for r in zips:
        if r.get("overhead_comparable") == "True":
            t1 = num(r.get("overhead_pin_ms"))
            t2 = num(r.get("overhead_tomware_ms"))
            ratio = num(r.get("overhead_ratio"))
            if t1 and t1 > 0 and t2 is not None and ratio is not None:
                comp.append((r, t1, t2, ratio, t2 - t1, ((t2 - t1) / t1) * 100))
    ratios = sorted(x[3] for x in comp)
    print("COMPARABLE", len(comp))
    if ratios:
        mid = len(ratios) // 2
        med = ratios[mid] if len(ratios) % 2 else (ratios[mid - 1] + ratios[mid]) / 2
        print("RATIO_MEDIAN", med, "MIN", ratios[0], "MAX", ratios[-1], "MEAN", sum(ratios) / len(ratios))
        print("RATIO_LT1", sum(1 for x in ratios if x < 1))

    # validity vs overhead gate
    print("VALID_AND_COMPARABLE", sum(1 for r in zips if r["comparison_validity"] == "VALID" and r["overhead_comparable"] == "True"))
    print("VALID_NOT_COMPARABLE", sum(1 for r in zips if r["comparison_validity"] == "VALID" and r["overhead_comparable"] != "True"))
    print("COMPARABLE_NOT_VALID", sum(1 for r in zips if r["overhead_comparable"] == "True" and r["comparison_validity"] != "VALID"))

    # NORMAL_EXIT vs return code
    for rnd in ("r1", "r2"):
        normal = [r for r in zips if r[f"{rnd}_exit"] == "NORMAL_EXIT"]
        rc0 = sum(1 for r in normal if r[f"{rnd}_returncode"] in ("0", "0.0"))
        rc_nonzero = sum(1 for r in normal if r[f"{rnd}_returncode"] not in ("0", "0.0", "NA", ""))
        print(f"{rnd}_NORMAL", len(normal), "rc0", rc0, "rc_nonzero", rc_nonzero, "rc_values", Counter(r[f"{rnd}_returncode"] for r in normal))

    # exit field consistency
    print("R1_EXIT_MISMATCH", sum(1 for r in zips if r["r1_exit"] != r["r1_exit_hybrid_field"]))
    print("R2_EXIT_MISMATCH", sum(1 for r in zips if r["r2_exit"] != r["r2_exit_hybrid_field"]))
    print("PHASE1_ARCH_MISMATCH", sum(1 for r in zips if r.get("phase1_arch") not in (None, "", "NA") and r.get("phase1_arch") != r.get("arch_report")))

    # lifecycle
    print("R1_STARTED", c("r1_started"))
    print("R2_STARTED", c("r2_started"))
    print("R1_STARTED_BY_EXIT", Counter((r["r1_exit"], r["r1_started"]) for r in zips))

    # truncation
    print("TRUNC_TRUE", sum(1 for r in zips if r.get("detail_event_log_truncated") == "True"))
    print("FORENSIC_TRUNC", sum(1 for r in zips if r.get("forensic_log_truncated") == "True"))
    print("BEHAV_N", sum(1 for r in zips if r.get("has_behavioral") == "True"))
    print("EXCLUDED_NO_TELEMETRY", sum(1 for r in zips if r.get("behavioral_eligibility") == "EXCLUDED_NO_TELEMETRY"))
    print("L3_VALUES", c("l3"))
    print("BEHAV_L3", c("behavioral_l3"))

    # unusual extensions
    print("UNUSUAL", Counter(r.get("unusual_extensions") or "" for r in zips))
    print("ENTRIES_SAMPLE", zips[0]["zip_entries"])

    # sample sha vs dataset
    ds_by16 = {(r["category_folder"], r["label16"]): r for r in ds}
    sha_mismatch = 0
    sha_missing = 0
    for r in zips:
        d = ds_by16.get((r["category"], r["label"]))
        if not d:
            sha_missing += 1
        elif r.get("sample_sha256") not in (None, "", "NA") and r["sample_sha256"] != d["sha256"]:
            sha_mismatch += 1
    print("REPORT_SHA_MISMATCH", sha_mismatch, "ZIP_NOT_IN_DATASET", sha_missing)
    print("REPORT_SHA_NA", sum(1 for r in zips if r.get("sample_sha256") in (None, "", "NA")))

    # dates by pintool
    for h in sorted({r["pintool_sha256"] for r in zips}):
        sub = [r["experiment_start_utc"] for r in zips if r["pintool_sha256"] == h and r.get("experiment_start_utc") not in (None, "", "NA")]
        print("HASH_PERIOD", h[:8], min(sub), max(sub), len(sub))

    # transition
    print("TRANSITIONS")
    trans = Counter((r["r1_exit"], r["r2_exit"]) for r in zips)
    for k, n in trans.most_common():
        print(k, n)

    # missing indices
    print("MISSING_INDEX_MINMAX")
    idxs = []
    for i, r in enumerate(man, 1):
        if (r["category"], r["label"]) not in zip_by:
            idxs.append(i)
    print(min(idxs), max(idxs), "holes_before_9691", sum(1 for i in idxs if i < 9691), "tail", sum(1 for i in idxs if i >= 9691))

    # elapsed vs overhead times
    mismatch_time = 0
    for r, t1, t2, ratio, delta, pct in comp:
        e1 = num(r.get("r1_elapsed_ms"))
        e2 = num(r.get("r2_elapsed_ms"))
        if e1 is None or abs(e1 - t1) > 0.15 or e2 is None or abs(e2 - t2) > 0.15:
            mismatch_time += 1
    print("COMPARABLE_TIME_NE_ELAPSED", mismatch_time)

    # selection bias sketch
    print("COMPARABLE_BY_CAT", Counter(x[0]["category"] for x in comp))
    print("COMPARABLE_BY_ARCH", Counter(x[0]["arch_report"] for x in comp))
    print("COMPARABLE_BY_PINTOOL", Counter(x[0]["pintool_sha256"][:8] for x in comp))
    print("COMPARABLE_BY_FLAGS", Counter(x[0]["flags"] for x in comp))

    # idle freeze inconsistency already known
    print("IDLE_VALUES", c("idle_s"))
    print("TIMEOUT_VALUES", c("timeout_s"))

    # experiment id range
    ids = [r.get("experiment_id") for r in zips]
    print("EXPERIMENT_ID_SAMPLE", ids[0], ids[-1], "unique", len(set(ids)))

    # behavioral collection
    print("SYSNOTE", Counter((r.get("behavioral_sysmon_note") or "NA")[:40] for r in zips))

    # counter consistency
    print("COUNTER", c("counter_consistent"))

    # r2 telemetry failure record
    tf = [r for r in zips if r["r2_exit"] == "TELEMETRY_FAILURE" or r["comparison_validity"] == "INVALID_TELEMETRY_MISSING"]
    print("TELEMETRY_FAIL_ROWS", [(r["category"], r["label"], r["r1_exit"], r["r2_exit"], r["telemetry_status"]) for r in tf])

    # manifest path existence already known
    print("DATASET_IN_MANIFEST", sum(1 for r in ds if r["in_manifest"] == "True"))
    print("EXE_NOT_IN_MANIFEST", sum(1 for r in ds if r["extension"] == ".exe" and r["in_manifest"] != "True"))
    print("OLE_IN_MANIFEST", sum(1 for r in ds if r["extension"] == ".ole" and r["in_manifest"] == "True"))


if __name__ == "__main__":
    main()
