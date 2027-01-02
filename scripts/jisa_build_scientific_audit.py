#!/usr/bin/env python3
"""Build the JISA scientific audit package from the read-only extract.

Reads only the extract and documentary files. Writes audit outputs.
Does not execute samples and does not modify original campaign results.
"""
from __future__ import annotations

import csv
import hashlib
import json
import math
import random
import statistics
import zipfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

WORK = Path(r"C:\Users\laert\TOMWare\docs\manuscripts\jisa_scientific_audit\_work")
OUT = Path(r"C:\Users\laert\TOMWare\docs\manuscripts\jisa_scientific_audit")
MANIFEST = Path(r"C:\Users\laert\TOMWare-SPEC2006\experiments\dike_pilot\dike_full_manifest.csv")
SEED = 20270101
BOOT = 4000

PIN_SHA = "920A730ABAC4E30D13F2ED75C92F0538FB53FD85273C40B64991A89DCE0BB819"
TOOL_X64 = "F06BCC27645757F8C223057C22838110DCD0C738332EB6850235F2736939C1E5"
TOOL_X86 = "D8EA43EA009E284F017948C52489CB9EEB2AE07CA12CA7A937DFBF0802C89A4C"


def load(path: Path):
    with path.open(encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def write_csv(path: Path, rows: list[dict], fields: list[str] | None = None) -> None:
    if fields is None:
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
            w.writerow({k: ("NA" if row.get(k) in (None, "") else row.get(k)) for k in fields})


def fnum(v):
    if v in (None, "", "NA", "NOT_APPLICABLE"):
        return None
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def pctile(xs, p):
    ys = sorted(xs)
    if not ys:
        return None
    if len(ys) == 1:
        return ys[0]
    k = (len(ys) - 1) * p
    lo = math.floor(k)
    hi = math.ceil(k)
    if lo == hi:
        return ys[lo]
    return ys[lo] * (hi - k) + ys[hi] * (k - lo)


def describe(xs):
    xs = [x for x in xs if x is not None]
    n = len(xs)
    if n == 0:
        return {"n": 0}
    mean = statistics.fmean(xs)
    sd = statistics.stdev(xs) if n > 1 else 0.0
    q1 = pctile(xs, 0.25)
    q3 = pctile(xs, 0.75)
    return {
        "n": n,
        "mean": mean,
        "median": pctile(xs, 0.50),
        "sd": sd,
        "q1": q1,
        "q3": q3,
        "iqr": q3 - q1,
        "p90": pctile(xs, 0.90),
        "p95": pctile(xs, 0.95),
        "min": min(xs),
        "max": max(xs),
    }


def bootstrap_ci(xs, stat="median", seed=SEED, reps=BOOT):
    xs = [x for x in xs if x is not None]
    if len(xs) < 2:
        return (None, None)
    rng = random.Random(seed)
    n = len(xs)
    stats = []
    for _ in range(reps):
        sample = [xs[rng.randrange(n)] for _ in range(n)]
        stats.append(pctile(sample, 0.5) if stat == "median" else statistics.fmean(sample))
    stats.sort()
    lo = stats[int(0.025 * reps)]
    hi = stats[min(reps - 1, int(0.975 * reps))]
    return lo, hi


def skewness(xs):
    xs = [x for x in xs if x is not None]
    n = len(xs)
    if n < 3:
        return None
    mean = statistics.fmean(xs)
    sd = statistics.stdev(xs)
    if sd == 0:
        return 0.0
    return (n / ((n - 1) * (n - 2))) * sum(((x - mean) / sd) ** 3 for x in xs)


def chi2_sf(x, df):
    """Survival function of chi-square via regularized gamma, sufficient for audit reporting."""
    if x <= 0:
        return 1.0
    # series / continued fraction for upper incomplete gamma
    a = df / 2.0
    z = x / 2.0
    if z < a + 1:
        term = 1.0 / a
        total = term
        for n in range(1, 200):
            term *= z / (a + n)
            total += term
            if abs(term) < 1e-14 * abs(total):
                break
        lower = total * math.exp(-z + a * math.log(z) - math.lgamma(a))
        return max(0.0, min(1.0, 1.0 - lower))
    # continued fraction for upper gamma
    tiny = 1e-30
    b = z + 1 - a
    c = 1 / tiny
    d = 1 / b
    h = d
    for i in range(1, 200):
        an = -i * (i - a)
        b += 2
        d = an * d + b
        if abs(d) < tiny:
            d = tiny
        c = b + an / c
        if abs(c) < tiny:
            c = tiny
        d = 1 / d
        delta = d * c
        h *= delta
        if abs(delta - 1) < 1e-12:
            break
    upper = math.exp(-z + a * math.log(z) - math.lgamma(a)) * h
    return max(0.0, min(1.0, upper))


def mcnemar(b, c):
    # continuity-corrected McNemar
    if b + c == 0:
        return {"b": b, "c": c, "statistic": None, "df": 1, "p": None, "note": "no discordant pairs"}
    stat = (abs(b - c) - 1) ** 2 / (b + c)
    return {"b": b, "c": c, "statistic": stat, "df": 1, "p": chi2_sf(stat, 1)}


def stuart_maxwell(matrix, labels):
    k = len(labels)
    # d_i = row_i - col_i for i=1..k-1
    rows = [sum(matrix[i][j] for j in range(k)) for i in range(k)]
    cols = [sum(matrix[i][j] for i in range(k)) for j in range(k)]
    d = [rows[i] - cols[i] for i in range(k - 1)]
    # covariance
    cov = [[0.0] * (k - 1) for _ in range(k - 1)]
    for i in range(k - 1):
        for j in range(k - 1):
            if i == j:
                cov[i][j] = rows[i] + cols[i] - 2 * matrix[i][i]
            else:
                cov[i][j] = -(matrix[i][j] + matrix[j][i])
    # invert covariance
    n = k - 1
    aug = [cov[i][:] + [1.0 if i == j else 0.0 for j in range(n)] for i in range(n)]
    for col in range(n):
        pivot = max(range(col, n), key=lambda r: abs(aug[r][col]))
        if abs(aug[pivot][col]) < 1e-12:
            return {"statistic": None, "df": n, "p": None, "note": "singular covariance"}
        aug[col], aug[pivot] = aug[pivot], aug[col]
        div = aug[col][col]
        aug[col] = [v / div for v in aug[col]]
        for r in range(n):
            if r == col:
                continue
            factor = aug[r][col]
            aug[r] = [aug[r][c] - factor * aug[col][c] for c in range(2 * n)]
    inv = [row[n:] for row in aug]
    stat = 0.0
    for i in range(n):
        for j in range(n):
            stat += d[i] * inv[i][j] * d[j]
    return {"statistic": stat, "df": n, "p": chi2_sf(stat, n), "labels": labels}


def fmt(x, nd=4):
    if x is None:
        return "NA"
    if isinstance(x, float):
        return f"{x:.{nd}f}"
    return str(x)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    ds = load(WORK / "dataset_files.csv")
    zips = load(WORK / "zip_extract.csv")
    man = list(csv.DictReader(MANIFEST.open(encoding="utf-8", newline="")))
    zip_by = {(r["category"], r["label"]): r for r in zips}
    ds_by = {(r["category_folder"], r["label16"]): r for r in ds}
    ds_by_sha = {r["sha256"]: r for r in ds}

    # ---------- dataset audit ----------
    dataset_rows = []
    for i, m in enumerate(man, 1):
        d = ds_by.get((m["category"], m["label"]), {})
        z = zip_by.get((m["category"], m["label"]))
        dataset_rows.append(
            {
                "record_scope": "manifest_selected",
                "manifest_index": i,
                "sample_id": m["label"],
                "sha256": d.get("sha256", "NA"),
                "category": m["category"],
                "dataset": "DikeDataset",
                "extension": d.get("extension", "NA"),
                "size_bytes": d.get("size_bytes", m.get("size") or "NA"),
                "arch_static": d.get("arch", "NA"),
                "subsystem_pe": d.get("subsystem", "NA"),
                "is_dll": d.get("is_dll", "NA"),
                "label_file": d.get("label_file", "NA"),
                "malice": d.get("malice", "NA"),
                "family_metadata": "present" if d.get("family_generic") not in (None, "", "NA") else "NA",
                "manifest_eligibility": m.get("eligibility") or "NA",
                "manifest_sha256": m.get("sha256") or "NA",
                "manifest_arch": m.get("arch") or "NA",
                "catalogued": "yes",
                "selected": "yes",
                "submitted": "yes" if z else ("no" if i >= 9691 else "NA"),
                "report_available": "yes" if z else "no",
                "r1_started_lifecycle_flag": z.get("r1_started") if z else "NA",
                "r2_started_lifecycle_flag": z.get("r2_started") if z else "NA",
                "r1_exit": z.get("r1_exit") if z else "NA",
                "r2_exit": z.get("r2_exit") if z else "NA",
                "comparison_validity": z.get("comparison_validity") if z else "NA",
                "absence_note": absence_note(i, m, d, z),
            }
        )
    # catalogued but not selected: OLE
    for d in ds:
        if d["in_manifest"] == "True":
            continue
        dataset_rows.append(
            {
                "record_scope": "catalogued_not_selected",
                "manifest_index": "NA",
                "sample_id": d["label16"],
                "sha256": d["sha256"],
                "category": d["category_folder"],
                "dataset": "DikeDataset",
                "extension": d["extension"],
                "size_bytes": d["size_bytes"],
                "arch_static": d["arch"],
                "subsystem_pe": d["subsystem"],
                "is_dll": d["is_dll"],
                "label_file": d["label_file"],
                "malice": d["malice"],
                "family_metadata": "present",
                "manifest_eligibility": "NA",
                "manifest_sha256": "NA",
                "manifest_arch": "NA",
                "catalogued": "yes",
                "selected": "no",
                "submitted": "no",
                "report_available": "no",
                "r1_started_lifecycle_flag": "NA",
                "r2_started_lifecycle_flag": "NA",
                "r1_exit": "NA",
                "r2_exit": "NA",
                "comparison_validity": "NA",
                "absence_note": "OLE or non-selected catalog file; excluded by manifest rule dike_full_stratum_all_exe",
            }
        )
    write_csv(OUT / "dataset_audit.csv", dataset_rows)

    # ---------- master ----------
    master = []
    for i, m in enumerate(man, 1):
        d = ds_by.get((m["category"], m["label"]), {})
        z = zip_by.get((m["category"], m["label"]))
        row = {k: "NA" for k in MASTER_FIELDS}
        row.update(
            {
                "sample_id": m["label"],
                "sha256": d.get("sha256", "NA"),
                "category": m["category"],
                "architecture": (z.get("arch_report") if z else d.get("arch")) or "NA",
                "dataset": "DikeDataset",
                "manifest_status": m.get("eligibility") or "NA",
                "report_available": "yes" if z else "no",
                "manifest_index": i,
            }
        )
        if z:
            comparable = z.get("overhead_comparable") == "True"
            t1 = fnum(z.get("overhead_pin_ms")) if comparable else None
            t2 = fnum(z.get("overhead_tomware_ms")) if comparable else None
            delta = (t2 - t1) if comparable and t1 is not None and t2 is not None else None
            ratio = (t2 / t1) if comparable and t1 not in (None, 0) and t2 is not None else None
            ohp = ((t2 - t1) / t1 * 100) if comparable and t1 not in (None, 0) and t2 is not None else None
            notes = []
            if z.get("pintool_sha256") == TOOL_X64 and z.get("arch_report") == "x86":
                notes.append("x86_report_carries_x64_pintool_hash")
            if z.get("r1_exit") == "NORMAL_EXIT" and z.get("r1_returncode") not in ("0", "0.0"):
                notes.append("r1_NORMAL_EXIT_nonzero_returncode")
            if z.get("r2_exit") == "NORMAL_EXIT" and z.get("r2_returncode") not in ("0", "0.0"):
                notes.append("r2_NORMAL_EXIT_nonzero_returncode")
            if z.get("experiment_id") == "TOMWare-Corpus-3161":
                notes.append("experiment_id_default_TOMWare-Corpus-3161")
            if z.get("detail_event_log_truncated") == "True":
                notes.append("detail_event_log_truncated")
            row.update(
                {
                    "experiment_id": z.get("experiment_id"),
                    "run_id": z.get("run_id"),
                    "protocol_version": z.get("protocol_version"),
                    "pin_sha256": z.get("pin_sha256"),
                    "pintool_sha256": z.get("pintool_sha256"),
                    "experiment_date": z.get("experiment_start_utc"),
                    "r1_exit_reason": z.get("r1_exit"),
                    "r2_exit_reason": z.get("r2_exit"),
                    "r1_exit_code": z.get("r1_returncode"),
                    "r2_exit_code": z.get("r2_returncode"),
                    "r1_elapsed_ms": z.get("r1_elapsed_ms"),
                    "r2_elapsed_ms": z.get("r2_elapsed_ms"),
                    "r1_peak_memory_mb": z.get("r1_peak_memory_mb"),
                    "r2_peak_memory_mb": z.get("r2_peak_memory_mb"),
                    "r1_observation_validity": z.get("r1_observation_validity"),
                    "r2_observation_validity": z.get("r2_observation_validity"),
                    "comparison_validity": z.get("comparison_validity"),
                    "timing_comparable": "yes" if comparable else "no",
                    "delta_ms": fmt(delta, 1) if delta is not None else "NA",
                    "runtime_ratio": fmt(ratio, 4) if ratio is not None else "NA",
                    "overhead_percent": fmt(ohp, 2) if ohp is not None else "NA",
                    "telemetry_status": z.get("telemetry_status"),
                    "telemetry_available": "yes" if z.get("telemetry_status") in ("OK", "OK_WITH_CAVEATS") else "no",
                    "event_truncated": z.get("detail_event_log_truncated"),
                    "behavioral_evidence_available": "no",
                    "behavioral_evaluation_status": z.get("behavioral_eligibility")
                    if z.get("has_behavioral") == "True"
                    else "BEHAVIORAL_FILE_ABSENT",
                    "experimental_notes": ";".join(notes) if notes else "NA",
                    "architecture": z.get("arch_report") or d.get("arch") or "NA",
                }
            )
        else:
            row["experimental_notes"] = absence_note(i, m, d, None)
            row["behavioral_evidence_available"] = "NA"
            row["timing_comparable"] = "NA"
        master.append(row)
    write_csv(OUT / "JISA_master_results.csv", master, MASTER_FIELDS)
    write_csv(OUT / "JISA_data_dictionary.csv", DICTIONARY)

    # ---------- pintool ----------
    pintool_rows = []
    for z in zips:
        role = "unknown"
        if z["pintool_sha256"] == TOOL_X86:
            role = "TOMWare32.dll_x86_freeze_hash"
        elif z["pintool_sha256"] == TOOL_X64 and z.get("r1_exit") == "SAMPLE_NOT_EXECUTABLE" and z.get("arch_report") == "x86":
            role = "x64_hash_recorded_because_phase2_skipped"
        elif z["pintool_sha256"] == TOOL_X64:
            role = "TOMWare.dll_x64_freeze_hash"
        pintool_rows.append(
            {
                "sample_id": z["label"],
                "category": z["category"],
                "arch_report": z.get("arch_report"),
                "pintool_sha256": z.get("pintool_sha256"),
                "pintool_role": role,
                "pin_sha256": z.get("pin_sha256"),
                "experiment_start_utc": z.get("experiment_start_utc"),
                "r1_exit": z.get("r1_exit"),
                "r2_exit": z.get("r2_exit"),
                "comparison_validity": z.get("comparison_validity"),
                "timing_comparable": z.get("overhead_comparable"),
                "phase2_executed": "no" if z.get("r1_exit") == "SAMPLE_NOT_EXECUTABLE" else "yes",
            }
        )
    write_csv(OUT / "pintool_version_audit.csv", pintool_rows)

    # ---------- execution states ----------
    write_csv(OUT / "execution_state_dictionary.csv", STATE_DICT)
    state_audit = []
    for z in zips:
        issues = []
        if z.get("r1_exit") != z.get("r1_exit_hybrid_field"):
            issues.append("r1_exit_field_mismatch")
        if z.get("r2_exit") != z.get("r2_exit_hybrid_field"):
            issues.append("r2_exit_field_mismatch")
        if z.get("r1_exit") == "NORMAL_EXIT" and z.get("r1_returncode") not in ("0",):
            issues.append("r1_normal_exit_nonzero_code")
        if z.get("r2_exit") == "NORMAL_EXIT" and z.get("r2_returncode") not in ("0",):
            issues.append("r2_normal_exit_nonzero_code")
        if z.get("comparison_validity") == "VALID" and not (
            z.get("r1_exit") == "NORMAL_EXIT" and z.get("r2_exit") == "NORMAL_EXIT"
        ):
            issues.append("valid_without_dual_normal_exit")
        if z.get("overhead_comparable") == "True" and z.get("comparison_validity") != "VALID":
            issues.append("comparable_without_valid")
        t1 = fnum(z.get("r1_elapsed_ms"))
        if z.get("r1_exit") == "HARD_TIMEOUT" and t1 is not None and t1 < 590000:
            issues.append("hard_timeout_elapsed_below_590s")
        state_audit.append(
            {
                "sample_id": z["label"],
                "category": z["category"],
                "r1_exit": z.get("r1_exit"),
                "r2_exit": z.get("r2_exit"),
                "r1_returncode": z.get("r1_returncode"),
                "r2_returncode": z.get("r2_returncode"),
                "r1_timed_out": z.get("r1_timed_out"),
                "r2_timed_out": z.get("r2_timed_out"),
                "r1_idle_stopped": z.get("r1_idle_stopped"),
                "r2_idle_stopped": z.get("r2_idle_stopped"),
                "r1_elapsed_ms": z.get("r1_elapsed_ms"),
                "r2_elapsed_ms": z.get("r2_elapsed_ms"),
                "r1_observation_validity": z.get("r1_observation_validity"),
                "r2_observation_validity": z.get("r2_observation_validity"),
                "comparison_validity": z.get("comparison_validity"),
                "r1_lifecycle_started_flag": z.get("r1_started"),
                "consistency_issues": ";".join(issues) if issues else "none_detected",
            }
        )
    write_csv(OUT / "execution_state_audit.csv", state_audit)

    # ---------- validity ----------
    validity_rows = []
    for z in zips:
        expected = expected_comparison(z.get("r1_exit"), z.get("r2_exit"), z.get("r1_observation_validity"), z.get("r2_observation_validity"))
        validity_rows.append(
            {
                "sample_id": z["label"],
                "category": z["category"],
                "r1_exit": z.get("r1_exit"),
                "r2_exit": z.get("r2_exit"),
                "observation_validity_r1": z.get("r1_observation_validity"),
                "observation_validity_r2": z.get("r2_observation_validity"),
                "comparison_validity": z.get("comparison_validity"),
                "timing_comparable": "yes" if z.get("overhead_comparable") == "True" else "no",
                "recorded_matches_dual_normal_rule": "yes"
                if (
                    (z.get("comparison_validity") == "VALID")
                    == (z.get("r1_exit") == "NORMAL_EXIT" and z.get("r2_exit") == "NORMAL_EXIT")
                )
                else "no",
                "expected_comparison_from_exit_pair": expected,
                "matches_expected": "yes" if expected == z.get("comparison_validity") else "check",
            }
        )
    write_csv(OUT / "experimental_validity.csv", validity_rows)

    # ---------- telemetry ----------
    tel_rows = []
    for z in zips:
        tel_rows.append(
            {
                "sample_id": z["label"],
                "category": z["category"],
                "telemetry_status": z.get("telemetry_status"),
                "events_persisted": z.get("events_persisted"),
                "target_calls_total": z.get("target_calls_total"),
                "detail_event_log_truncated": z.get("detail_event_log_truncated"),
                "aggregate_counters_complete": z.get("aggregate_counters_complete"),
                "detail_event_cap": z.get("detail_event_cap"),
                "estimated_unlogged_events": z.get("estimated_unlogged_events"),
                "sysmon_filename_present": z.get("has_sysmon_name"),
                "behavioral_file_present": z.get("has_behavioral"),
                "behavioral_eligibility": z.get("behavioral_eligibility"),
                "behavioral_l3": z.get("behavioral_l3"),
                "behavior_collection_r1": z.get("behavioral_r1_collection"),
                "behavior_collection_r2": z.get("behavioral_r2_collection"),
                "sysmon_note": z.get("behavioral_sysmon_note"),
                "l3_effects_verified": z.get("l3"),
                "efficacy_status": z.get("efficacy"),
                "counter_consistent": z.get("counter_consistent"),
            }
        )
    write_csv(OUT / "telemetry_audit.csv", tel_rows)

    # ---------- timing ----------
    timing_rows = []
    comparable_recs = []
    for z in zips:
        comparable = z.get("overhead_comparable") == "True"
        t1 = fnum(z.get("r1_elapsed_ms"))
        t2 = fnum(z.get("r2_elapsed_ms"))
        rec = {
            "sample_id": z["label"],
            "category": z["category"],
            "architecture": z.get("arch_report"),
            "pintool_sha256": z.get("pintool_sha256"),
            "flags": z.get("flags"),
            "r1_exit": z.get("r1_exit"),
            "r2_exit": z.get("r2_exit"),
            "r1_timing_source": z.get("r1_timing_source"),
            "r2_timing_source": z.get("r2_timing_source"),
            "r1_elapsed_ms": z.get("r1_elapsed_ms"),
            "r2_elapsed_ms": z.get("r2_elapsed_ms"),
            "r1_elapsed_wall_ms": z.get("r1_elapsed_wall_ms"),
            "r2_elapsed_wall_ms": z.get("r2_elapsed_wall_ms"),
            "r1_elapsed_poll_ms": z.get("r1_elapsed_poll_ms"),
            "r2_elapsed_poll_ms": z.get("r2_elapsed_poll_ms"),
            "timing_comparable": "yes" if comparable else "no",
            "delta_ms": "NA",
            "runtime_ratio": "NA",
            "overhead_percent": "NA",
            "censoring": censoring(z),
        }
        if comparable and t1 not in (None, 0) and t2 is not None:
            delta = t2 - t1
            ratio = t2 / t1
            ohp = (delta / t1) * 100
            rec["delta_ms"] = round(delta, 1)
            rec["runtime_ratio"] = round(ratio, 6)
            rec["overhead_percent"] = round(ohp, 4)
            comparable_recs.append(
                {
                    "sample_id": z["label"],
                    "category": z["category"],
                    "architecture": z.get("arch_report"),
                    "pintool": z.get("pintool_sha256"),
                    "flags": z.get("flags"),
                    "t1": t1,
                    "t2": t2,
                    "delta": delta,
                    "ratio": ratio,
                    "ohp": ohp,
                    "r1_rc": z.get("r1_returncode"),
                    "r2_rc": z.get("r2_returncode"),
                }
            )
        timing_rows.append(rec)
    write_csv(OUT / "timing_audit.csv", timing_rows)

    # ---------- statistics ----------
    stats_rows = []
    series = {
        "r1_elapsed_ms_comparable": [r["t1"] for r in comparable_recs],
        "r2_elapsed_ms_comparable": [r["t2"] for r in comparable_recs],
        "delta_ms_comparable": [r["delta"] for r in comparable_recs],
        "runtime_ratio_comparable": [r["ratio"] for r in comparable_recs],
        "overhead_percent_comparable": [r["ohp"] for r in comparable_recs],
    }
    for name, xs in series.items():
        d = describe(xs)
        med_lo, med_hi = bootstrap_ci(xs, "median")
        mean_lo, mean_hi = bootstrap_ci(xs, "mean")
        stats_rows.append(
            {
                "metric": name,
                "stratum": "comparable_pairs",
                **{k: fmt(v, 6) if isinstance(v, float) else v for k, v in d.items()},
                "median_ci95_low": fmt(med_lo, 6),
                "median_ci95_high": fmt(med_hi, 6),
                "mean_ci95_low": fmt(mean_lo, 6),
                "mean_ci95_high": fmt(mean_hi, 6),
                "bootstrap_reps": BOOT,
                "bootstrap_seed": SEED,
                "skewness": fmt(skewness(xs), 4),
            }
        )
    for stratum_name, pred in [
        ("benign", lambda r: r["category"] == "benign"),
        ("malware", lambda r: r["category"] == "malware"),
        ("x86", lambda r: r["architecture"] == "x86"),
        ("x64", lambda r: r["architecture"] == "x64"),
        ("pintool_x86", lambda r: r["pintool"] == TOOL_X86),
        ("pintool_x64", lambda r: r["pintool"] == TOOL_X64),
        ("flags_ms_mt_mo", lambda r: r["flags"] == "-ms -mt -mo"),
        ("both_returncode_zero", lambda r: r["r1_rc"] == "0" and r["r2_rc"] == "0"),
    ]:
        xs = [r["ratio"] for r in comparable_recs if pred(r)]
        d = describe(xs)
        med_lo, med_hi = bootstrap_ci(xs, "median", seed=SEED + 1)
        stats_rows.append(
            {
                "metric": "runtime_ratio_comparable",
                "stratum": stratum_name,
                **{k: fmt(v, 6) if isinstance(v, float) else v for k, v in d.items()},
                "median_ci95_low": fmt(med_lo, 6),
                "median_ci95_high": fmt(med_hi, 6),
                "mean_ci95_low": "NA",
                "mean_ci95_high": "NA",
                "bootstrap_reps": BOOT,
                "bootstrap_seed": SEED + 1,
                "skewness": fmt(skewness(xs), 4),
            }
        )
    write_csv(OUT / "descriptive_statistics.csv", stats_rows)

    # transitions and exit distributions
    exits = ["NORMAL_EXIT", "APPLICATION_CRASH", "IDLE_STOP", "HARD_TIMEOUT", "NOT_LAUNCHED", "SAMPLE_NOT_EXECUTABLE", "TELEMETRY_FAILURE"]
    trans_rows = []
    for scope, subset in [
        ("all_collected", zips),
        ("benign", [z for z in zips if z["category"] == "benign"]),
        ("malware", [z for z in zips if z["category"] == "malware"]),
        ("pintool_x86_hash", [z for z in zips if z["pintool_sha256"] == TOOL_X86]),
        ("pintool_x64_hash", [z for z in zips if z["pintool_sha256"] == TOOL_X64]),
    ]:
        counts = Counter((z["r1_exit"], z["r2_exit"]) for z in subset)
        for a in exits:
            for b in exits:
                trans_rows.append(
                    {
                        "scope": scope,
                        "r1_exit": a,
                        "r2_exit": b,
                        "n": counts.get((a, b), 0),
                        "scope_n": len(subset),
                    }
                )
    write_csv(OUT / "transition_matrix.csv", trans_rows)

    # tests
    launched = [z for z in zips if z["r1_exit"] != "SAMPLE_NOT_EXECUTABLE"]
    b = sum(1 for z in launched if z["r1_exit"] == "NORMAL_EXIT" and z["r2_exit"] != "NORMAL_EXIT")
    c = sum(1 for z in launched if z["r1_exit"] != "NORMAL_EXIT" and z["r2_exit"] == "NORMAL_EXIT")
    mc = mcnemar(b, c)
    observed = []
    for name in exits:
        if any(z["r1_exit"] == name or z["r2_exit"] == name for z in launched):
            observed.append(name)
    labels = observed
    mat = [[0] * len(labels) for _ in labels]
    idx = {name: i for i, name in enumerate(labels)}
    for z in launched:
        if z["r1_exit"] in idx and z["r2_exit"] in idx:
            mat[idx[z["r1_exit"]]][idx[z["r2_exit"]]] += 1
    sm = stuart_maxwell(mat, labels)
    sm["states_used"] = labels
    sm["states_omitted_because_absent"] = [name for name in exits if name not in labels]
    deltas = [r["delta"] for r in comparable_recs]
    delta_skew = skewness(deltas)
    wilcoxon_ok = delta_skew is not None and abs(delta_skew) <= 1.0

    summary = {
        "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "manifest_n": len(man),
        "catalog_n": len(ds),
        "zip_n": len(zips),
        "comparable_n": len(comparable_recs),
        "ratio_median": describe([r["ratio"] for r in comparable_recs]).get("median"),
        "ratio_median_ci": bootstrap_ci([r["ratio"] for r in comparable_recs], "median"),
        "delta_skewness": delta_skew,
        "wilcoxon_applied": False,
        "wilcoxon_assumption_symmetry_met": wilcoxon_ok,
        "mcnemar": mc,
        "stuart_maxwell": sm,
        "mcnemar_pairs": len(launched),
    }
    (WORK / "stats_summary.json").write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")

    write_reports(ds, zips, man, comparable_recs, stats_rows, summary, state_audit, validity_rows)
    print(json.dumps({k: summary[k] for k in ("manifest_n", "zip_n", "comparable_n", "ratio_median", "delta_skewness")}, indent=2))


def absence_note(index, manifest_row, dataset_row, zip_row):
    if zip_row:
        return "NA"
    arch = dataset_row.get("arch")
    if arch == "NOT_PE":
        return "no_result_zip; file extension .exe but static header is not MZ; campaign runner skips non-MZ files before VM execution"
    if index >= 9691:
        return "no_result_zip; manifest index after last collected index 9690; closure record states campaign stopped before this tail"
    if index < 9691:
        return "no_result_zip; hole before campaign stop; contemporaneous failure log for this label was not found"
    return "no_result_zip"


def expected_comparison(r1, r2, v1, v2):
    if r1 == "SAMPLE_NOT_EXECUTABLE" and r2 == "SAMPLE_NOT_EXECUTABLE":
        return "INVALID_SAMPLE_NOT_EXECUTABLE"
    if v2 and str(v2).startswith("INVALID"):
        return v2
    if v1 and str(v1).startswith("INVALID"):
        return v1
    if r1 == "NORMAL_EXIT" and r2 == "NORMAL_EXIT":
        return "VALID"
    return "VALID_PARTIAL_OBSERVATION"


def censoring(z):
    flags = []
    for rnd in ("r1", "r2"):
        reason = z.get(f"{rnd}_exit")
        if reason in ("HARD_TIMEOUT", "IDLE_STOP"):
            flags.append(f"{rnd}_{reason}")
    return ";".join(flags) if flags else "none"


MASTER_FIELDS = [
    "sample_id",
    "sha256",
    "category",
    "architecture",
    "dataset",
    "manifest_status",
    "report_available",
    "experiment_id",
    "run_id",
    "protocol_version",
    "pin_sha256",
    "pintool_sha256",
    "experiment_date",
    "r1_exit_reason",
    "r2_exit_reason",
    "r1_exit_code",
    "r2_exit_code",
    "r1_elapsed_ms",
    "r2_elapsed_ms",
    "r1_peak_memory_mb",
    "r2_peak_memory_mb",
    "r1_observation_validity",
    "r2_observation_validity",
    "comparison_validity",
    "timing_comparable",
    "delta_ms",
    "runtime_ratio",
    "overhead_percent",
    "telemetry_status",
    "telemetry_available",
    "event_truncated",
    "behavioral_evidence_available",
    "behavioral_evaluation_status",
    "experimental_notes",
    "manifest_index",
]

DICTIONARY = [
    {"variable": "sample_id", "definition": "First 16 hexadecimal characters of the sample SHA-256, as used by the campaign manifest and result zip name.", "unit": "identifier", "missing": "NA"},
    {"variable": "sha256", "definition": "SHA-256 of the catalogued file bytes, computed during this audit. The campaign manifest sha256 column is empty.", "unit": "hex", "missing": "NA"},
    {"variable": "category", "definition": "DikeDataset folder label: benign or malware.", "unit": "category", "missing": "NA"},
    {"variable": "architecture", "definition": "Architecture recorded in the hybrid report when a report exists; otherwise the static PE machine class computed in this audit.", "unit": "category", "missing": "NA"},
    {"variable": "dataset", "definition": "Dataset name.", "unit": "constant", "missing": "NA"},
    {"variable": "manifest_status", "definition": "Eligibility field recorded in dike_full_manifest.csv.", "unit": "category", "missing": "NA"},
    {"variable": "report_available", "definition": "yes if a result zip exists for the manifest label.", "unit": "yes/no", "missing": "NA"},
    {"variable": "experiment_id", "definition": "run_provenance.experiment_id from the hybrid report.", "unit": "identifier", "missing": "NA"},
    {"variable": "run_id", "definition": "run_provenance.run_id from the hybrid report.", "unit": "identifier", "missing": "NA"},
    {"variable": "protocol_version", "definition": "Protocol version recorded in the hybrid report.", "unit": "identifier", "missing": "NA"},
    {"variable": "pin_sha256", "definition": "SHA-256 of pin.exe recorded in the hybrid report.", "unit": "hex", "missing": "NA"},
    {"variable": "pintool_sha256", "definition": "SHA-256 of the Pintool path selected by the orchestrator. When Phase 2 is skipped, the default x64 DLL hash is recorded even for some x86 labels.", "unit": "hex", "missing": "NA"},
    {"variable": "experiment_date", "definition": "experiment_start_utc from the hybrid report.", "unit": "UTC timestamp", "missing": "NA"},
    {"variable": "r1_exit_reason", "definition": "Round 1 exit_classification.exit_reason.", "unit": "category", "missing": "NA"},
    {"variable": "r2_exit_reason", "definition": "Round 2 exit_classification.exit_reason.", "unit": "category", "missing": "NA"},
    {"variable": "r1_exit_code", "definition": "Round 1 process return code as recorded.", "unit": "integer", "missing": "NA"},
    {"variable": "r2_exit_code", "definition": "Round 2 process return code as recorded.", "unit": "integer", "missing": "NA"},
    {"variable": "r1_elapsed_ms", "definition": "Round 1 elapsed_ms used by the hybrid report. For launched rounds the recorded timing_source is kernel_GetProcessTimes.", "unit": "milliseconds", "missing": "NA"},
    {"variable": "r2_elapsed_ms", "definition": "Round 2 elapsed_ms.", "unit": "milliseconds", "missing": "NA"},
    {"variable": "r1_peak_memory_mb", "definition": "Round 1 peak_mem_mb as recorded.", "unit": "megabytes", "missing": "NA"},
    {"variable": "r2_peak_memory_mb", "definition": "Round 2 peak_mem_mb as recorded.", "unit": "megabytes", "missing": "NA"},
    {"variable": "r1_observation_validity", "definition": "Per-round observation validity for Round 1.", "unit": "category", "missing": "NA"},
    {"variable": "r2_observation_validity", "definition": "Per-round observation validity for Round 2.", "unit": "category", "missing": "NA"},
    {"variable": "comparison_validity", "definition": "Paired comparison validity.", "unit": "category", "missing": "NA"},
    {"variable": "timing_comparable", "definition": "yes only when overhead_wall_clock.comparable is true, which the protocol grants only for NORMAL_EXIT/NORMAL_EXIT.", "unit": "yes/no", "missing": "NA if no report"},
    {"variable": "delta_ms", "definition": "T_R2 - T_R1 using the comparable overhead times. Computed only for timing-comparable pairs.", "unit": "milliseconds", "missing": "NA"},
    {"variable": "runtime_ratio", "definition": "T_R2 / T_R1 for timing-comparable pairs.", "unit": "ratio", "missing": "NA"},
    {"variable": "overhead_percent", "definition": "((T_R2 - T_R1) / T_R1) * 100 for timing-comparable pairs.", "unit": "percent", "missing": "NA"},
    {"variable": "telemetry_status", "definition": "telemetry_integrity.telemetry_status.", "unit": "category", "missing": "NA"},
    {"variable": "telemetry_available", "definition": "yes when telemetry_status is OK or OK_WITH_CAVEATS.", "unit": "yes/no", "missing": "NA"},
    {"variable": "event_truncated", "definition": "detail_event_log_truncated from telemetry integrity.", "unit": "boolean or NOT_AVAILABLE", "missing": "NA"},
    {"variable": "behavioral_evidence_available", "definition": "Independent behavioral evidence. Set to no for every collected report because Sysmon was not collected. Absence of telemetry is not treated as absence of behavior.", "unit": "yes/no", "missing": "NA if no report"},
    {"variable": "behavioral_evaluation_status", "definition": "behavioral_eval eligibility when that file exists; otherwise BEHAVIORAL_FILE_ABSENT.", "unit": "category", "missing": "NA"},
    {"variable": "experimental_notes", "definition": "Audit flags derived from the report. NA means no audit flag.", "unit": "text", "missing": "NA"},
    {"variable": "manifest_index", "definition": "1-based row order in dike_full_manifest.csv.", "unit": "integer", "missing": "NA"},
]

STATE_DICT = [
    {"state": "NORMAL_EXIT", "definition": "Process ended without timeout or idle stop, and the return code is 0 or an integer from 1 to 255 that is not a recognized crash NTSTATUS.", "mutually_exclusive_within_round": "yes", "priority_note": "Assigned only after SAMPLE_NOT_EXECUTABLE, NOT_LAUNCHED, instrumentation crash, idle stop, hard timeout, and recognized crash codes are ruled out.", "requires_exit_code_zero": "no", "observation_validity": "VALID", "source": "framework/tomware_scientific_model.py classify_exit_reason"},
    {"state": "APPLICATION_CRASH", "definition": "Return code matches a recognized crash NTSTATUS, or a non-zero code outside 1..255 that was not classified earlier.", "mutually_exclusive_within_round": "yes", "priority_note": "After launch-failure and timeout checks.", "requires_exit_code_zero": "no", "observation_validity": "VALID_PARTIAL_OBSERVATION", "source": "framework/tomware_scientific_model.py"},
    {"state": "IDLE_STOP", "definition": "Runner stopped the round because the idle/resident rule fired.", "mutually_exclusive_within_round": "yes", "priority_note": "Checked before hard timeout and crash codes.", "requires_exit_code_zero": "no", "observation_validity": "VALID_PARTIAL_OBSERVATION", "source": "framework/tomware_scientific_model.py"},
    {"state": "HARD_TIMEOUT", "definition": "Round reached the configured maximum timeout.", "mutually_exclusive_within_round": "yes", "priority_note": "After idle stop.", "requires_exit_code_zero": "no", "observation_validity": "VALID_PARTIAL_OBSERVATION", "source": "framework/tomware_scientific_model.py"},
    {"state": "NOT_LAUNCHED", "definition": "Pin failed to launch the sample, including loader errors such as System error 216 and return codes -2 or -3.", "mutually_exclusive_within_round": "yes", "priority_note": "Preferred over APPLICATION_CRASH and TELEMETRY_FAILURE.", "requires_exit_code_zero": "no", "observation_validity": "INVALID_NOT_LAUNCHED", "source": "framework/tomware_scientific_model.py"},
    {"state": "SAMPLE_NOT_EXECUTABLE", "definition": "Phase 1 marked the sample not executable; Phase 2 was skipped.", "mutually_exclusive_within_round": "yes", "priority_note": "Checked first.", "requires_exit_code_zero": "no", "observation_validity": "INVALID_SAMPLE_NOT_EXECUTABLE", "source": "framework/tomware_scientific_model.py"},
    {"state": "TELEMETRY_FAILURE", "definition": "Round 2 telemetry was expected and absent, and the exit was not already NOT_LAUNCHED or SAMPLE_NOT_EXECUTABLE.", "mutually_exclusive_within_round": "yes", "priority_note": "Applied after the primary exit classification, without overriding launch or eligibility failures.", "requires_exit_code_zero": "no", "observation_validity": "INVALID_TELEMETRY_MISSING", "source": "framework/tomware_scientific_model.py"},
]


def write_reports(ds, zips, man, comparable, stats_rows, summary, state_audit, validity_rows):
    n_zip = len(zips)
    n_man = len(man)
    missing = n_man - n_zip
    ratio = describe([r["ratio"] for r in comparable])
    med_lo, med_hi = summary["ratio_median_ci"]
    r2_exit = Counter(z["r2_exit"] for z in zips)
    r1_exit = Counter(z["r1_exit"] for z in zips)
    validity = Counter(z["comparison_validity"] for z in zips)
    tel = Counter(z["telemetry_status"] for z in zips)
    issues = sum(1 for r in state_audit if r["consistency_issues"] != "none_detected")
    valid_mismatch = sum(1 for r in validity_rows if r["recorded_matches_dual_normal_rule"] != "yes")
    expected_mismatch = sum(1 for r in validity_rows if r["matches_expected"] != "yes")

    (OUT / "pintool_version_report.md").write_text(
        f"""# Auditoria das versões da Pintool

Classificação geral: **PARTIALLY_CONFIRMED**

## Identificadores

| Papel | SHA-256 | Relatórios | Evidência |
|---|---|---:|---|
| `TOMWare.dll` x64 | `{TOOL_X64}` | {sum(1 for z in zips if z['pintool_sha256']==TOOL_X64)} | hash atual do arquivo local e `protocol_freeze_3.2.0-scientific.json` |
| `TOMWare32.dll` x86 | `{TOOL_X86}` | {sum(1 for z in zips if z['pintool_sha256']==TOOL_X86)} | hash atual do arquivo local e o mesmo freeze |

Os dois hashes aparecem durante todo o período 2026-12-17 a 2026-12-26 UTC. Não há um corte temporal em que um hash substitua o outro.

## O que os hashes representam

O freeze registra esses dois hashes como os binários x64 e x86 da mesma campanha científica. Os arquivos locais atuais têm os mesmos hashes e timestamps de 2026-12-10. Isso confirma a identidade dos binários presentes hoje. Não confirma, por rebuild, que o código-fonte atual reproduz esses binários. O working tree tem alterações posteriores não commitadas.

Commit associado no freeze: `0b7baa47848141da5e054f92ae6e56dcb2d6128e`. Os relatórios da campanha Dike não gravam o commit. A correspondência commit-binário é **PARTIALLY_CONFIRMED**.

Data de compilação documental: timestamp dos arquivos DLL, 2026-12-10. Log de compilação da campanha: **NOT_AVAILABLE**.

## Distribuição

- Hash x86 `D8EA43EA...`: 7796 relatórios, todos com `arch_report=x86`.
- Hash x64 `F06BCC27...`: 1879 relatórios.
- Desses 1879, 522 estão rotulados x64, 8 `unknown`, 1 `0x200`, e 1348 estão rotulados x86.
- Os 1348 relatórios x86 com hash x64 são todos `SAMPLE_NOT_EXECUTABLE`. O orquestrador só seleciona `TOMWare32.dll` quando a amostra não é `SAMPLE_NOT_EXECUTABLE`. Nesses casos a Fase 2 não executa a Pintool, e o hash gravado é o da DLL padrão x64.

## Agregação

Os dois hashes não são duas versões sucessivas da mesma DLL. São builds de arquitetura, mais um hash padrão gravado quando a execução dinâmica foi pulada.

É metodologicamente aceitável agregar os resultados somente com estratificação por arquitetura e com a ressalva de que 1348 registros x86 não executaram a Pintool x86. Overhead comparável: {sum(1 for r in comparable if r['pintool']==TOOL_X86)} pares com hash x86 e {sum(1 for r in comparable if r['pintool']==TOOL_X64)} pares com hash x64.

Não há documentação de troca de compilador, dependência ou protocolo no meio da campanha Dike. O protocolo gravado é `3.2.0-scientific` em todos os 9675 relatórios. A equivalência funcional bit a bit entre as builds x86 e x64 não foi verificada nesta auditoria.

Limitação a declarar: o hash da Pintool, sozinho, não identifica a arquitetura executada quando a Fase 2 foi pulada.
""",
        encoding="utf-8",
    )

    (OUT / "experimental_environment.md").write_text(
        """# Ambiente experimental

Somente registros existentes. A máquina atual da auditoria não foi usada para preencher lacunas da campanha.

## Host

| Item | Valor | Classificação | Origem |
|---|---|---|---|
| Sistema operacional | NOT_AVAILABLE | NOT_AVAILABLE | nenhum relatório da campanha Dike registra o host |
| Versão e build | NOT_AVAILABLE | NOT_AVAILABLE | idem |
| Processador | NOT_AVAILABLE | NOT_AVAILABLE | idem |
| Núcleos | NOT_AVAILABLE | NOT_AVAILABLE | idem |
| Memória RAM | NOT_AVAILABLE | NOT_AVAILABLE | idem |
| Armazenamento | NOT_AVAILABLE | NOT_AVAILABLE | idem |
| Virtualização | VMware Workstation, caminho `C:\\Program Files (x86)\\VMware\\VMware Workstation\\vmrun.exe` | PARTIALLY_CONFIRMED | `run_dike_pilot_isolated.ps1` |
| Versão do VMware | NOT_AVAILABLE | NOT_AVAILABLE | versão não gravada nos artefatos lidos |

## Máquina virtual

| Item | Valor | Classificação | Origem |
|---|---|---|---|
| Sistema | Windows, guestOS `windows9-64` | CONFIRMED | VMX atual `TOMWare-Win10-x64.vmx` |
| Build observada no guest | Microsoft Windows NT 10.0.19045.0 | CONFIRMED | `terminal_output.txt` do primeiro pacote benigno `002ce0d28ec990aa` |
| Arquitetura | x64 | CONFIRMED | VMX `guestOS` e nome da VM |
| RAM | 8192 MB | CONFIRMED | VMX `memsize` |
| vCPU | 4 | CONFIRMED | VMX `numvcpus` |
| Snapshot | `tomware_v3_ready` | CONFIRMED | script da campanha e `run_one.ps1` |
| Restauração | stop hard, `revertToSnapshot`, start, antes de cada amostra | CONFIRMED | `run_dike_pilot_isolated.ps1` |
| Isolamento | `ethernet0.present = FALSE`; pastas compartilhadas ausentes no VMX lido | CONFIRMED para o VMX atual | VMX e script, que aborta se a regra falhar |
| Conta guest | conta de laboratório registrada nos transcripts | CONFIRMED | transcript; valor de senha omitido deste pacote |

A política `docs/LABORATORY_ISOLATION_POLICY.md` descreve a mesma VM, mas a verificação direta ali datada é 2026-12-10, anterior à campanha Dike. O VMX atual confirma a configuração no momento desta auditoria. Não há um dump do VMX dentro de cada zip.

## Software

| Item | Valor | Classificação | Origem |
|---|---|---|---|
| Intel Pin | 3.28; `pin.exe` SHA-256 `920A730ABAC4E30D13F2ED75C92F0538FB53FD85273C40B64991A89DCE0BB819` | CONFIRMED | hash em todos os 9675 relatórios e hash atual de `pin\\pin.exe`; `pin\\README` identifica Pin 3.28 |
| Build completa do Pin | pacote local `pinadx-vsextension-3.28.98749-g6643ecee5` presente no diretório `pin` | PARTIALLY_CONFIRMED | nome do arquivo local; os relatórios gravam o hash, não o número 98749 |
| TOMWare.M | hashes x64 e x86 acima | CONFIRMED para os binários | freeze e arquivos locais |
| Compilador | toolset `v142` no `TOMWare.vcxproj` | PARTIALLY_CONFIRMED | projeto atual; versão exata do compilador usada em 2026-12-10 não está em log |
| Visual Studio | NOT_AVAILABLE como versão completa | NOT_AVAILABLE | apenas o toolset do projeto |
| Python da campanha | NOT_AVAILABLE | NOT_AVAILABLE | transcript do guest não registra a versão |
| Python desta auditoria | 3.12.10 | não é dado da campanha | usado só para ler artefatos |
| Protocolo | `3.2.0-scientific` | CONFIRMED | 9675 relatórios |
| Commit | `0b7baa47848141da5e054f92ae6e56dcb2d6128e` no freeze | PARTIALLY_CONFIRMED | freeze JSON; ausente dos relatórios Dike |
| Repositório remoto local | `https://github.com/TOMWare-analises/TOMWare.git` | CONFIRMED para o remoto configurado | `git remote -v` |
| URL citada no pedido | `https://github.com/TOMWare-analises/tomware-hibrid-Pin` | REQUIRES_AUTHOR_CLARIFICATION | não é o remoto local |

Dependências Python da campanha: NOT_AVAILABLE. O guest usa `C:\\TOMWare\\python\\python.exe`, sem versão gravada no relatório.
""",
        encoding="utf-8",
    )

    (OUT / "experimental_protocol_audit.md").write_text(
        f"""# Auditoria do protocolo experimental

## Unidade e rodadas

| Questão | Resposta | Evidência | Classificação |
|---|---|---|---|
| Unidade experimental | uma amostra do manifesto, um par R1/R2 | um zip por label; 9675 zips, zero labels duplicados | CONFIRMED |
| Rodadas previstas | 2: R1 Pin com knobs off; R2 Pin com flags selecionadas, `-mc -mcf` | campos `phase2_round1_pin_only` e `phase2_round2_tomware` | CONFIRMED |
| Rodadas realizadas | 9675 relatórios contêm os dois blocos. Em 1359 casos a Fase 2 foi pulada como `SAMPLE_NOT_EXECUTABLE` | extract | CONFIRMED |
| Repetições independentes | 1 par por amostra; nenhuma repetição | um zip por label | CONFIRMED |
| Ordem | R1 e depois R2 | estrutura do relatório e orquestrador | CONFIRMED |
| Randomização ou contrabalanceamento | não há semente nem ordem alternada nos artefatos Dike | manifesto em ordem fixa; script percorre o CSV | CONFIRMED |
| Restauração entre amostras | stop, revert `tomware_v3_ready`, start | `run_dike_pilot_isolated.ps1` | CONFIRMED |
| Restauração entre R1 e R2 | não há revert entre as duas rodadas da mesma amostra | `run_one.ps1` chama o orquestrador uma vez; o revert está no loop externo, por amostra | CONFIRMED |
| Persistência entre R1 e R2 | possível: mesma sessão da VM, sem restauração intermediária | mesmo script | CONFIRMED como possibilidade de desenho; efeito não medido |
| Interrupção | lock `dike_pilot.lock`; encerramento registrado depois em `dike_full_closure_summary.txt` | closure 2026-12-26 | PARTIALLY_CONFIRMED |
| Resultado incompleto | zip coletado mesmo assim quando o guest produz o pacote; estados parciais ficam no relatório | 6696 `VALID_PARTIAL_OBSERVATION` | CONFIRMED |
| Retomada | o runner pula label se o zip já existe, salvo `-ForceRerun` | script | CONFIRMED |
| Escolha do registro final | o primeiro zip preservado; não há regra de múltiplas tentativas nos zips finais | zero labels duplicados em `dike_full` | CONFIRMED para o arquivo final; tentativas descartadas, se houve, não estão nesse diretório |
| Controle de qualidade | auditoria posterior de 2026-12-26; esta auditoria releu os 9675 zips | `results/audits/dike_full_*` | CONFIRMED |
| Protocolo congelado | `protocol_freeze_3.2.0-scientific.json`, status `FROZEN_FOR_CORPUS_CAMPAIGN`, 2026-12-11 | arquivo de freeze | CONFIRMED como documento; ver inconsistência de idle |

## Inconsistência de idle stop

O freeze registra `idle_stop_s = 30`. Os 9675 relatórios Dike registram `idle_stop_s = 45`. O runner `run_dike_pilot_isolated.ps1` passa `-IdleTimeoutSec 45`. O default de `run_one.ps1` é 30, mas a campanha passa o valor do runner.

Classificação: **INCONSISTENT**. O valor efetivamente gravado na campanha Dike é 45 s. O documento de freeze não descreve essa campanha.

`experiment/protocol/protocol.md` descreve outra campanha, de 100 PE e 9000 execuções, e não é o protocolo Dike.

Timeout máximo: 600 s em todos os relatórios. **CONFIRMED**.

Identificador de experimento: todos os relatórios trazem `TOMWare-Corpus-3161`, que é o default do orquestrador quando `TOMWARE_EXPERIMENT_ID` não está definido. Esse identificador não distingue a campanha Dike do freeze N=3133. **INCONSISTENT** como identificador exclusivo da campanha Dike.
""",
        encoding="utf-8",
    )

    (OUT / "behavioral_evidence_report.md").write_text(
        f"""# Evidência comportamental e telemetria

## Fontes

| Fonte | Finalidade | Disponível na campanha | Habilitada | Classificação |
|---|---|---|---|---|
| Telemetria interna da Pintool (`phase2_events`, contadores) | observação L1 e intervenção L2 | sim, nos pacotes | sim, na R2 | CONFIRMED |
| `ui_events.csv` | janelas novas no guest | sim, nos zips | sim | CONFIRMED |
| `terminal_output.txt` | transcript do guest | sim, 9675 | sim | CONFIRMED |
| Sysmon | evidência comportamental independente | não | não | CONFIRMED |
| Avaliação comportamental | classificador sobre Sysmon | arquivo presente em 8123 pacotes | o classificador rodou, mas a coleta Sysmon está `NOT_AVAILABLE` | CONFIRMED |

Sysmon não aparece em nenhum nome de arquivo dos 9675 zips. Os 8123 arquivos de avaliação comportamental registram `behavior_collection=NOT_AVAILABLE` e a nota de que Sysmon não foi coletado. Não foi encontrado diretório separado de Sysmon para esta campanha.

## Contagens verificadas

- Telemetria `OK`: {tel.get('OK', 0)}
- `OK_WITH_CAVEATS`: {tel.get('OK_WITH_CAVEATS', 0)}
- `COLLECTION_FAILED`: {tel.get('COLLECTION_FAILED', 0)}
- Truncamento do log detalhado: {sum(1 for z in zips if z.get('detail_event_log_truncated')=='True')}
- Arquivos de avaliação comportamental: {sum(1 for z in zips if z.get('has_behavioral')=='True')}
- `EXCLUDED_NO_TELEMETRY`: {sum(1 for z in zips if z.get('behavioral_eligibility')=='EXCLUDED_NO_TELEMETRY')}
- `EXCLUDED_NOT_MALWARE`: {sum(1 for z in zips if z.get('behavioral_eligibility')=='EXCLUDED_NOT_MALWARE')}
- Avaliação comportamental ausente: {sum(1 for z in zips if z.get('has_behavioral')!='True')}
- L3 verificado: 0. Todos os 9675 relatórios têm `effects_verified_l3 = 0`.

## L1, L2 e L3

O freeze e o modelo científico separam:

- L1: observação de chamadas ou mecanismos.
- L2: intervenção registrada pela ferramenta.
- L3: efeito verificado por evidência independente. O default é `NOT_VERIFIED`.

Nesta campanha, L3 permanece não verificado. Contagem de mitigação não é eficácia.

## EXCLUDED_NO_TELEMETRY

O especificador comportamental marca `EXCLUDED_NO_TELEMETRY` quando o estado da rodada é `NOT_AVAILABLE`. Isso ocorre porque a coleta Sysmon não existe. A nota do próprio avaliador diz que a amostra ainda pode estar `OBSERVED` pela telemetria interna. Portanto `EXCLUDED_NO_TELEMETRY` significa ausência de telemetria comportamental independente, não ausência de comportamento da amostra.

## Truncamento

O teto documentado no relatório é 32 eventos detalhados. Quando `detail_event_log_truncated=true`, o relatório também registra `aggregate_counters_complete=true` nos casos com telemetria. Os contadores agregados são a fonte completa declarada. O log detalhado não é completo acima do teto. 1549 registros têm truncamento `NOT_AVAILABLE` porque a coleta falhou; nesses casos os contadores agregados estão marcados incompletos.

## Conclusões permitidas

- A campanha registrou observação interna e, em parte dos casos, intervenção L2.
- A telemetria interna falhou em 1549 pacotes.
- Não há confirmação de equivalência comportamental.

## Conclusões não sustentadas

- Encerramento normal não prova preservação de comportamento.
- Ausência de Sysmon não prova ausência de comportamento.
- Nenhuma taxa de eficácia L3, inclusive qualquer valor acima de 90%, é sustentada.
""",
        encoding="utf-8",
    )

    mc = summary["mcnemar"]
    sm = summary["stuart_maxwell"]
    (OUT / "statistical_analysis.md").write_text(
        f"""# Análise estatística

Unidade: amostra. Pares temporalmente comparáveis: {len(comparable)}.

## Overhead

Mediana da razão T_R2/T_R1: {fmt(ratio.get('median'), 4)}.
Intervalo bootstrap percentil 95% da mediana: {fmt(med_lo, 4)} a {fmt(med_hi, 4)}.
Média: {fmt(ratio.get('mean'), 4)}. Mínimo: {fmt(ratio.get('min'), 4)}. Máximo: {fmt(ratio.get('max'), 4)}.
Duas razões são menores que 1. Nenhum outlier foi removido.

Essas métricas descrevem somente os pares `NORMAL_EXIT`/`NORMAL_EXIT`. Não descrevem as 9675 coletas nem as 9952 linhas do manifesto.

## Pressupostos

### McNemar

Desfecho binário pareado: `NORMAL_EXIT` versus qualquer outro estado, nas {summary['mcnemar_pairs']} amostras em que a Fase 2 não foi pulada por `SAMPLE_NOT_EXECUTABLE`.

Pares discordantes: R1 normal e R2 não normal = {mc.get('b')}; R1 não normal e R2 normal = {mc.get('c')}.
Estatística com correção de continuidade: {fmt(mc.get('statistic'), 4)}. p = {mc.get('p')}.

O teste foi calculado porque o desenho é pareado e binário. A ordem foi sempre R1 e depois R2, sem randomização. O resultado mede assimetria marginal de encerramento normal. Não demonstra que a contramedida causou a mudança.

### Stuart-Maxwell

Estados ausentes nos pares lançados foram omitidos: {', '.join(sm.get('states_omitted_because_absent') or []) or 'nenhum'}.
Estados usados: {', '.join(sm.get('states_used') or [])}.
Estatística: {fmt(sm.get('statistic'), 4)}. gl = {sm.get('df')}. p = {sm.get('p') if sm.get('p') is not None else 'NA'}.
Nota do cálculo: {sm.get('note') or 'nenhuma'}.

`TELEMETRY_FAILURE` ocorre uma vez, só em R2. Essa célula esparsa limita a aproximação. Se a covariância for singular, o teste não é interpretado. O teste, quando calculável, avalia homogeneidade marginal dos estados. Não avalia causalidade.

### Wilcoxon pareado

Não aplicado. A assimetria das diferenças T_R2-T_R1 nos pares comparáveis é {fmt(summary.get('delta_skewness'), 4)}. O pressuposto de simetria da diferença não se sustenta. A comparação pareada fica descrita pela mediana da diferença e pelo intervalo bootstrap.

### Bootstrap pareado

Usado para intervalos de 95% da mediana e da média, com {BOOT} reamostragens e semente {SEED}. O bootstrap reamostra pares, preservando o pareamento.

### Tamanho de efeito

O tamanho de efeito temporal reportável é a mediana da razão e a mediana da diferença, com intervalo bootstrap. Não se converte p-valor em tamanho de efeito.

## Viés de seleção

Os pares comparáveis são {len(comparable)} de {n_zip} relatórios. Eles exigem encerramento normal nas duas rodadas. Amostras residentes, que terminam em idle, timeout ou crash, ficam fora da métrica temporal. A mediana  {fmt(ratio.get('median'), 4)} não pode ser lida como overhead do corpus inteiro.
""",
        encoding="utf-8",
    )

    (OUT / "scientific_overlap_audit.md").write_text(
        """# Sobreposição científica

## Estudos locais identificados

| Artefato | Dataset | N | Relação com a campanha Dike |
|---|---|---:|---|
| `docs/manuscripts/TOMWare_M_JISA_full_draft.md` e PDF | corpus freeze `corpus_isolated` | 3133 | outro corpus; o draft declara N=3133, 1161 malware e 1972 benignos |
| `docs/manuscripts/JISA_sections_1_3_prose.md` | mesmo freeze | 3133 | mesmo estrato anterior |
| `docs/manuscripts/article_tables_csv/` | freeze | 3133 | tabelas do freeze |
| `docs/manuscripts/TOMWare_JISA_dike9675.tex` | Dike, pacotes coletados | 9675 | rascunho local desta campanha; não há registro de submissão |
| Campanha legada 9000 runs | 100 PE, outro protocolo | 9000 execuções | `experiment/protocol/protocol.md` manda não misturar |
| SPEC CPU2006 | SPEC, não Dike | parcial | `TOMWare-SPEC2006/experiments/DUAL_STRATUM.md` |

A sobreposição de identificadores entre `corpus_isolated` e `dike_full` foi medida nesta máquina como zero labels em comum. São corpora distintos.

O DikeDataset, segundo o README do próprio dataset, já foi usado por outros estudos de classificação estática. Esses estudos externos não são resultados TOMWare. A lista está no README local do dataset.

## Submissões anteriores

Não há, nos artefatos locais, comprovante de submissão do manuscrito Dike ao JISA. O draft JISA existente no repositório trata do freeze N=3133. Se existir submissão externa não arquivada aqui, a comparação permanece pendente.

Classificação: **PARTIALLY_CONFIRMED** para sobreposição local. **NOT_AVAILABLE** para o histórico editorial externo.

## Resultados exclusivos desta campanha

Os 9675 pacotes em `vm_results/corpus_strata/dike_full` não pertencem ao freeze N=3133. Métricas do freeze, como 818 pares comparáveis e razão geométrica 3,49, não podem ser reutilizadas como resultados Dike.
""",
        encoding="utf-8",
    )

    unusual = [z for z in zips if z.get("unusual_extensions") not in (None, "", "NA")]
    (OUT / "artifact_integrity_report.md").write_text(
        f"""# Integridade dos artefatos

Inspeção estática apenas. Nenhum conteúdo foi executado. Os zips originais não foram alterados.

## Zips

- Zips lidos: {n_zip}
- `ZipFile.testzip` sem falha de CRC: {sum(1 for z in zips if z.get('zip_ok')=='True')}
- Híbrido presente: {sum(1 for z in zips if z.get('has_hybrid')=='True')}
- Labels duplicados: 0
- Zips fora do manifesto: 0
- Manifesto sem zip: {missing}

## Extensões incomuns

Dois pacotes contêm extensão incomum:

| Label | Extensão | Membro | Leitura estática |
|---|---|---|---|
| `3372c1edab46837f` | `.ecc` | `phase1_static.json.ecc` | o membro não começa como JSON; o híbrido e os eventos continuam legíveis |
| `7bdc23cc435305da` | `.ezz` | `phase1_static.json.ezz` | o membro não começa como JSON; o pacote também contém `HELP_TO_SAVE_FILES.txt` |

Esses membros são consistentes com alteração de arquivos dentro do guest durante a execução. O conteúdo cifrado ou a nota de resgate não foram reproduzidos neste pacote de auditoria. A presença desses arquivos mostra que o diretório de saída do guest não ficou imune à amostra. O relatório híbrido dessas duas amostras continua presente.

## Manifesto

O manifesto tem 9952 linhas, todas `EXECUTABLE`, motivo `dike_full_stratum_all_exe`. As colunas `sha256`, `arch`, `subsystem`, `packers`, `dll_count`, `fn_count` e `entropy` estão vazias. A correspondência com os arquivos foi refeita nesta auditoria pelo prefixo de 16 hex do SHA-256 calculado.

## Caminhos, segredos e conteúdo

- Os relatórios e o manifesto contêm caminhos locais do laboratório.
- Os transcripts do guest registram o nome do computador e a conta de laboratório.
- O script da campanha contém autenticação do guest. O valor não foi copiado para este pacote.
- Os zips de resultado não contêm o executável da amostra. Contêm JSON, transcript e CSV.
- Dois pacotes contêm artefatos produzidos pela amostra no guest, inclusive uma nota de resgate em um deles.
- Não publicar os zips originais sem revisão. Esta auditoria não publicou arquivos.

## Versão local e publicada

O remoto local é `TOMWare.git`. A URL `tomware-hibrid-Pin` citada no pedido não é esse remoto. A branch publicada `phd-v2-framework` aponta para `0b7baa47848141da5e054f92ae6e56dcb2d6128e`. A árvore de trabalho local tem alterações não commitadas. Os resultados Dike não estão no Git.
""",
        encoding="utf-8",
    )

    # final report uses the same verified counts
    comparable_benign = [r for r in comparable if r["category"] == "benign"]
    comparable_malware = [r for r in comparable if r["category"] == "malware"]
    (OUT / "JISA_scientific_audit_report.md").write_text(
        f"""# Auditoria científica JISA — campanha Pin DikeDataset

Data da auditoria: 2027-01-01.
Escopo: artefatos existentes. Nenhuma amostra foi executada. Os zips originais não foram modificados.

## 1. Executive Summary

A campanha Pin do DikeDataset não coletou 9952 resultados. O manifesto selecionou 9952 executáveis. O diretório de resultados contém 9675 pacotes íntegros. Faltam 277 relatórios.

Os números preliminares abaixo foram recalculados a partir dos zips:

| Quantidade preliminar | Valor recalculado | Classificação |
|---|---:|---|
| Relatórios | {n_zip} | CONFIRMED |
| Benignos coletados | {sum(1 for z in zips if z['category']=='benign')} | CONFIRMED |
| Malware coletado | {sum(1 for z in zips if z['category']=='malware')} | CONFIRMED |
| Ausentes | {missing} | CONFIRMED |
| Comparações temporalmente válidas | {len(comparable)} | CONFIRMED |
| Observações parciais | {validity.get('VALID_PARTIAL_OBSERVATION', 0)} | CONFIRMED |
| Não executáveis | {validity.get('INVALID_SAMPLE_NOT_EXECUTABLE', 0)} | CONFIRMED |
| Falhas de inicialização na comparação | {validity.get('INVALID_NOT_LAUNCHED', 0)} | CONFIRMED |
| Telemetria exigida ausente | {validity.get('INVALID_TELEMETRY_MISSING', 0)} | CONFIRMED |
| Timeout | 600 s em todos os relatórios | CONFIRMED |
| Idle | 45 s em todos os relatórios; o freeze diz 30 s | INCONSISTENT |
| Mediana da razão | {fmt(ratio.get('median'), 4)} | CONFIRMED para os {len(comparable)} pares |

A evidência sustenta um relato de observação, estados de execução e overhead apenas nos pares com encerramento normal nas duas rodadas. Não sustenta eficácia L3, equivalência comportamental, nem qualquer taxa de eficácia acima de 90%.

## 2. Dataset Characterization

Origem oficial documentada no README local: DikeDataset, arquivos PE e OLE, labels de malice e famílias. Os PE vêm do dataset Figshare citado no README; OLE maliciosos vêm do MalwareBazaar; OLE benignos foram reunidos por busca. Licença local: MIT, copyright 2021 Iosif George-Andrei.

Obtenção local registrada: `sample_downloads/README_QUARANTINE.txt`, 2026-12-11, descreve o repositório clonado. O `README.md` do dataset tem data de criação 2026-12-11. Versão ou commit do clone: **NOT_AVAILABLE**.

| Conjunto | N | Classificação |
|---|---:|---|
| Arquivos catalogados | {len(ds)} | CONFIRMED |
| Benignos catalogados | {sum(1 for r in ds if r['category_folder']=='benign')} | CONFIRMED |
| Malware catalogado | {sum(1 for r in ds if r['category_folder']=='malware')} | CONFIRMED |
| `.exe` | {sum(1 for r in ds if r['extension']=='.exe')} | CONFIRMED |
| `.ole` excluídos | {sum(1 for r in ds if r['extension']=='.ole')} | CONFIRMED |
| Selecionados no manifesto | {n_man} | CONFIRMED |
| SHA-256 únicos no catálogo | {len(ds)} | CONFIRMED |
| Duplicatas de SHA-256 | 0 | CONFIRMED |

Inclusão: todos os `.exe` das pastas benign e malware, marcados `EXECUTABLE` com motivo `dike_full_stratum_all_exe`. Exclusão: 1971 arquivos `.ole`.

Arquitetura estática dos `.exe`: malware x86 8967, malware x64 3, benigno x64 520, benigno x86 441, benigno sem PE válido 20, benigno IA-64 1. O manifesto não gravou arquitetura.

Inconsistência de classificação de pasta versus arquivo de labels: 0. Metadados de família: presentes como escores no CSV de labels, não como nome único de família. 925 arquivos PE têm o bit de DLL.

Das 277 ausências: 12 benignos não são MZ e o runner pula arquivo que não começa com MZ; 2 benignos PE e 1 malware PE são buracos sem log de falha recuperado; 262 malware estão depois do índice 9690, e o registro de encerramento diz que a campanha parou em 9690/9952.

## 3. Experimental Environment

Ver `experimental_environment.md`. Host da campanha: **NOT_AVAILABLE**. Guest: Windows NT 10.0.19045.0, 4 vCPU, 8192 MB, snapshot `tomware_v3_ready`, rede desabilitada no VMX. Pin hash confirmado. Versão completa do compilador e do Python guest: **NOT_AVAILABLE**.

## 4. Software and Binary Provenance

Ver `pintool_version_report.md`. Os dois hashes são as DLLs x86 e x64 do freeze, não duas versões sucessivas. 1348 relatórios x86 `SAMPLE_NOT_EXECUTABLE` carregam o hash x64 porque a seleção da DLL de 32 bits é pulada quando a Fase 2 não roda.

## 5. Experimental Protocol

Ver `experimental_protocol_audit.md`. Uma repetição, ordem fixa R1 depois R2, restauração por amostra e não entre rodadas. Idle gravado 45 s contra 30 s no freeze: **INCONSISTENT**.

## 6. Execution Outcome Definitions

Ver `execution_state_dictionary.csv` e `execution_state_audit.csv`.

R1: {dict(r1_exit)}.
R2: {dict(r2_exit)}.

`NORMAL_EXIT` não exige código zero. R1 normal com código diferente de zero: {sum(1 for z in zips if z['r1_exit']=='NORMAL_EXIT' and z['r1_returncode'] not in ('0',))}. R2: {sum(1 for z in zips if z['r2_exit']=='NORMAL_EXIT' and z['r2_returncode'] not in ('0',))}.

O campo de ciclo de vida `round1_started` é falso em 1590 casos `IDLE_STOP`. Esse flag não é prova de que a rodada não começou. A definição no orquestrador depende de return code e stdout.

Inconsistências detectadas pelas regras desta auditoria: {issues} linhas com pelo menos um flag. A maior parte é `NORMAL_EXIT` com código diferente de zero, que o classificador permite.

## 7. Experimental Validity

| Classe | N |
|---|---:|
| VALID | {validity.get('VALID', 0)} |
| VALID_PARTIAL_OBSERVATION | {validity.get('VALID_PARTIAL_OBSERVATION', 0)} |
| INVALID_SAMPLE_NOT_EXECUTABLE | {validity.get('INVALID_SAMPLE_NOT_EXECUTABLE', 0)} |
| INVALID_NOT_LAUNCHED | {validity.get('INVALID_NOT_LAUNCHED', 0)} |
| INVALID_TELEMETRY_MISSING | {validity.get('INVALID_TELEMETRY_MISSING', 0)} |

`VALID` coincide exatamente com `NORMAL_EXIT` nas duas rodadas: divergências = {valid_mismatch}. A regra de comparação reconstruída a partir dos estados coincide com o campo gravado, exceto {expected_mismatch} linhas marcadas para revisão.

A exclusão das observações incompletas da métrica temporal está no próprio protocolo: a razão só é interpretável quando as duas rodadas terminam normalmente. Isso evita tratar timeout ou idle como tempo de execução completo. O custo é viés de seleção: restam amostras que conseguem sair normalmente sob Pin.

## 8. Telemetry Availability

Ver `behavioral_evidence_report.md`. Sysmon não foi coletado. Evidência comportamental independente: indisponível em todos os relatórios.

## 9. Statistical Results

Pares comparáveis: {len(comparable)}, sendo {len(comparable_benign)} benignos e {len(comparable_malware)} malware.
Mediana da razão: {fmt(ratio.get('median'), 4)} (IC bootstrap 95% {fmt(med_lo, 4)} a {fmt(med_hi, 4)}).
Tabelas completas: `descriptive_statistics.csv`, `transition_matrix.csv`, `statistical_analysis.md`.

A mediana recalculada é {fmt(ratio.get('median'), 4)}. O valor preliminar 4,01 é o mesmo resultado arredondado a duas casas. A tabela guarda o valor sem esse arredondamento.

## 10. Sensitivity Analysis

A razão foi reestratificada por categoria, arquitetura, hash da Pintool, flags e código de saída zero. Os números estão em `descriptive_statistics.csv`. A maior parte dos pares comparáveis é x86 e usa o hash x86. Qualquer mediana agregada é dominada por esse estrato.

Restringir a códigos de saída zero muda o denominador. Essa restrição é uma análise de sensibilidade, não a definição de `NORMAL_EXIT` usada pela campanha.

## 11. Reproducibility Assessment

Reproduzível a partir dos zips: contagens, estados, validade, hashes, tempos e razões.
Não reproduzível só com estes artefatos: ambiente do host, versão do compilador, versão do Python guest, commit gravado dentro de cada relatório, e causa dos três buracos PE.
O manifesto não contém SHA-256. Esta auditoria recalculou os hashes a partir dos arquivos catalogados.

## 12. Threats to Validity

- Cobertura incompleta: 277 amostras sem relatório.
- Uma única repetição e ordem fixa R1-R2.
- Sem restauração entre R1 e R2.
- Idle 45 s diverge do freeze de 30 s.
- `experiment_id` repetido `TOMWare-Corpus-3161`.
- Pares temporais são uma minoria selecionada.
- Duas arquiteturas de Pintool, com hash x64 gravado também em casos x86 não executados.
- Sysmon ausente.
- Contadores inconsistentes em parte dos relatórios; totais de syscall direto não devem ser publicados sem essa ressalva.
- Dois pacotes tiveram arquivos de saída alterados no guest.

## 13. Scientific Limitations

A campanha mede o que o monitor registrou. Não mede preservação comportamental. Não mede eficácia L3. Overhead mediano não se aplica ao corpus inteiro. Resultados do freeze N=3133 não são resultados desta campanha.

## 14. Unresolved Issues

- Causa dos buracos `04720bfdcf208646`, `077a5c96cfd86444` e `29ac2e0d0a5ced71`.
- Motivo da parada em 9690/9952, além do registro de encerramento.
- Versão do dataset clonado.
- Hardware e sistema do host.
- Versões de compilador, Visual Studio e Python usadas na campanha.
- URL pública correta do repositório.
- Se o draft N=3133 já foi submetido.

## 15. Evidence Supporting Publication

Pode ser publicado, com as limitações acima:

- caracterização do DikeDataset e do subconjunto executável;
- cobertura 9675/9952;
- distribuição de estados e de validade;
- overhead somente nos {len(comparable)} pares comparáveis;
- ausência de verificação L3;
- proveniência dos hashes de Pin e das duas DLLs.

Não pode ser publicado como resultado:

- eficácia superior a 90%;
- equivalência comportamental;
- overhead do corpus completo;
- mistura com o freeze N=3133;
- qualquer valor preenchido para as 277 amostras sem relatório.
""",
        encoding="utf-8",
    )

    (OUT / "README.md").write_text(
        """# TOMWare JISA Scientific Audit

Este pacote contém a auditoria documental da campanha Pin sobre o DikeDataset.
Ele não contém amostras, executáveis, zips originais nem credenciais.

## Reprodução

Os scripts leem os artefatos originais e não os alteram.

```powershell
python C:\\Users\\laert\\TOMWare\\scripts\\jisa_extract_dike_audit.py
python C:\\Users\\laert\\TOMWare\\scripts\\jisa_build_scientific_audit.py
```

O primeiro script recalcula hashes do dataset e relê os 9675 zips.
O segundo gera os CSV e os relatórios deste diretório.

Valores ausentes estão como `NA`. Zero não substitui ausência.

## Arquivos principais

- `JISA_scientific_audit_report.md`
- `JISA_master_results.csv` — 9952 linhas, uma por amostra do manifesto
- `JISA_data_dictionary.csv`
- `dataset_audit.csv`
- demais relatórios e tabelas listados no manifesto de integridade
""",
        encoding="utf-8",
    )


if __name__ == "__main__":
    main()
