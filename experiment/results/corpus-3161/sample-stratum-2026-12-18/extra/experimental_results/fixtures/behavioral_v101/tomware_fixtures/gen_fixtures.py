#!/usr/bin/env python3
"""
Generates the synthetic regression fixtures of the behavioral evaluator.

Each fixture tests ONE specification rule. The expected.json is handwritten here
(not derived from oracle), so that oracle and production evaluator are
checked against an independent expectation.

Usage: python gen_fixtures.py [output=fixtures]
"""
import json
import sys
from datetime import datetime, timedelta
from pathlib import Path

OUT = Path(sys.argv[1] if len(sys.argv) > 1 else "fixtures")
T0 = datetime(2026, 12, 11, 20, 0, 0)
ROOT = 4000
ROOT_IMG = r"C:\TOMWare\sample_in\sample.exe"
EXPLORER = 1234

_rec = [100000]


def t(sec):
    return (T0 + timedelta(seconds=sec)).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def ev(eid, sec, **f):
    _rec[0] += 1
    return {"EventID": eid, "UtcTime": t(sec), "RecordID": _rec[0], **f}


def proc(sec, p, pp, image, cmd):
    return ev(1, sec, ProcessId=p, ParentProcessId=pp, Image=image, CommandLine=cmd)


def term(sec, p, image="?"):
    return ev(5, sec, ProcessId=p, Image=image)


def fcreate(sec, p, path):
    return ev(11, sec, ProcessId=p, Image=ROOT_IMG, TargetFilename=path)


def fdel(sec, p, path):
    return ev(26, sec, ProcessId=p, Image=ROOT_IMG, TargetFilename=path)


def regset(sec, p, key):
    return ev(13, sec, ProcessId=p, Image=ROOT_IMG, EventType="SetValue", TargetObject=key)


def dns(sec, p, name):
    return ev(22, sec, ProcessId=p, Image=ROOT_IMG, QueryName=name)


def net(sec, p, ip):
    return ev(3, sec, ProcessId=p, Image=ROOT_IMG, DestinationIp=ip, DestinationPort=443)


def crt(sec, src, tgt):
    return ev(8, sec, SourceProcessId=src, TargetProcessId=tgt, SourceImage=ROOT_IMG)


def pacc(sec, src, tgt, mask):
    return ev(10, sec, SourceProcessId=src, TargetProcessId=tgt, SourceImage=ROOT_IMG, GrantedAccess=mask)


RUN_KEY = r"HKU\S-1-5-21-1000\Software\Microsoft\Windows\CurrentVersion\Run\updater"
ROAMING = r"C:\Users\analyst\AppData\Roaming"
DOCS = r"C:\Users\analyst\Documents"

LEAVES_A_R1 = [{"leaf": "parent_process", "tier": "A", "target_calls": 3, "countermeasure_applied": False}]
LEAVES_A_R2 = [{"leaf": "parent_process", "tier": "A", "target_calls": 3, "countermeasure_applied": True}]
LEAVES_DU_R1 = [{"leaf": "execution_time", "tier": "MODERATE_DUAL_USE", "target_calls": 5, "countermeasure_applied": False}]


def rnd(events=(), *, sysmon=True, exit_code=0, termination="EXIT", t_end_ms=3000,
        stderr="", leaves=None, integrity=None, validity="VALID"):
    return {
        "_events": list(events) if sysmon else None,
        "root_pid": ROOT,
        "root_image": ROOT_IMG,
        "t_launch_utc": t(0),
        "observation_validity": validity,
        "exit_code": exit_code,
        "termination": termination,
        "t_end_ms": t_end_ms,
        "stderr_tail": stderr,
        "leaves": leaves,
        "sysmon_integrity": integrity or {"service_running_start": True, "service_running_end": True,
                                          "record_id_gap": False, "overflow": False},
    }


FIXTURES = []


def fx(fid, rule, r1, r2, expected, category="malware", l1=LEAVES_A_R1, l2=LEAVES_A_R2):
    if r1["leaves"] is None:
        r1["leaves"] = l1
    if r2["leaves"] is None:
        r2["leaves"] = l2
    FIXTURES.append((fid, rule, category, r1, r2, expected))


# ------------------------------------------------------------------ casos

fx("F01_reversed_basic", "R1 exits early with nothing; R2 persists (Run) and writes .exe -> REVERSED",
   rnd(), rnd([regset(2, ROOT, RUN_KEY), fcreate(2.5, ROOT, ROAMING + r"\updater.exe")], t_end_ms=45000),
   {"eligibility": "ELIGIBLE", "pairwise_class": "REVERSED", "signal_tier_gate": "PASS", "L3": "NOT_VERIFIED",
    "rounds": {"R1": {"state": "EARLY_EXIT", "medium_score": 0, "strong_classes": []},
               "R2": {"state": "ACTIVE", "medium_score": 0,
                      "strong_classes": ["P1_persistence", "P3_executable_drop"]}}})

fx("F02_broken_injection", "R1 injects into process outside the tree; R2 exits early -> BROKEN",
   rnd([crt(1, ROOT, EXPLORER), pacc(1, ROOT, EXPLORER, "0x1F0FFF")], t_end_ms=20000),
   rnd(t_end_ms=2500),
   {"pairwise_class": "BROKEN",
    "rounds": {"R1": {"state": "ACTIVE", "strong_classes": ["P2_injection_or_tampering"], "counts": {"inj": 2}},
               "R2": {"state": "EARLY_EXIT"}}})

fx("F03_concordant_active", "both write executable -> CONCORDANT_ACTIVE",
   rnd([fcreate(1, ROOT, ROAMING + r"\a.exe")], t_end_ms=15000),
   rnd([fcreate(1, ROOT, ROAMING + r"\a.exe")], t_end_ms=18000),
   {"pairwise_class": "CONCORDANT_ACTIVE",
    "rounds": {"R1": {"state": "ACTIVE"}, "R2": {"state": "ACTIVE"}}})

fx("F04_concordant_inactive", "both exit early without activity -> CONCORDANT_INACTIVE",
   rnd(t_end_ms=2000), rnd(t_end_ms=2500),
   {"pairwise_class": "CONCORDANT_INACTIVE",
    "rounds": {"R1": {"state": "EARLY_EXIT"}, "R2": {"state": "EARLY_EXIT"}}})

fx("F05_crash_resolved", "R1 crashes (0xC0000005) without payload; R2 active -> CRASH_RESOLVED (outside ERR numerator)",
   rnd(exit_code=0xC0000005, termination="CRASH", t_end_ms=1500),
   rnd([regset(2, ROOT, RUN_KEY)], t_end_ms=30000),
   {"pairwise_class": "CRASH_RESOLVED",
    "rounds": {"R1": {"state": "CRASH", "crash_attribution": "APP_CRASH"}, "R2": {"state": "ACTIVE"}}})

fx("F06_ungated_no_signal", "no leaf observed in R1 (target_calls=0) -> gate FAIL -> UNGATED_ACTIVATION",
   rnd(leaves=[{"leaf": "execution_time", "tier": "MODERATE_DUAL_USE", "target_calls": 0,
                "countermeasure_applied": False}]),
   rnd([regset(2, ROOT, RUN_KEY)], t_end_ms=30000,
       leaves=[{"leaf": "execution_time", "tier": "MODERATE_DUAL_USE", "target_calls": 0,
                "countermeasure_applied": False}]),
   {"pairwise_class": "UNGATED_ACTIVATION", "signal_tier_gate": "FAIL",
    "rounds": {"R1": {"state": "EARLY_EXIT"}, "R2": {"state": "ACTIVE"}}})

fx("F07_reversed_dual_use_cm", "R1 only dual-use; CM applied to R2 DOES NOT promote the gate -> DUAL_USE_ONLY -> REVERSED_DUAL_USE (sensitivity only)",
   rnd(leaves=LEAVES_DU_R1),
   rnd([regset(2, ROOT, RUN_KEY)], t_end_ms=30000,
       leaves=[{"leaf": "execution_time", "tier": "MODERATE_DUAL_USE", "target_calls": 4,
                "countermeasure_applied": True}]),
   {"pairwise_class": "REVERSED_DUAL_USE", "signal_tier_gate": "DUAL_USE_ONLY"})

fx("F08_werfault_conhost_not_children", "WerFault/conhost target's children do not count as children (M2); R1 CRASH -> CRASH_INVOLVED",
   rnd([proc(0.1, 5001, ROOT, r"C:\Windows\System32\conhost.exe", r"\??\C:\Windows\system32\conhost.exe 0xffffffff -ForceV1"),
        proc(1.7, 5000, ROOT, r"C:\Windows\System32\WerFault.exe", r"C:\Windows\System32\WerFault.exe -u -p 4000 -s 312")],
       exit_code=0xC0000409, termination="CRASH", t_end_ms=1800),
   rnd(t_end_ms=2200),
   {"pairwise_class": "CRASH_INVOLVED",
    "rounds": {"R1": {"state": "CRASH", "medium_score": 0, "counts": {"child": 0}},
               "R2": {"state": "EARLY_EXIT"}}})

_tw = [fcreate(1, ROOT, r"C:\TOMWare\out\trace_helper.exe"), fcreate(1.1, ROOT, r"C:\TOMWare\out\a.json"),
       fcreate(1.2, ROOT, r"C:\TOMWare\out\b.json"), fcreate(1.3, ROOT, r"C:\TOMWare\out\c.json")]
fx("F09_tomware_path_ignored", "writes in C:\\TOMWare\\** do not count (neither P3 nor M3)",
   rnd(_tw), rnd([dict(e) for e in _tw], t_end_ms=2600),
   {"pairwise_class": "CONCORDANT_INACTIVE",
    "rounds": {"R1": {"state": "EARLY_EXIT", "strong_classes": [], "medium_score": 0, "counts": {"file": 0}},
               "R2": {"state": "EARLY_EXIT", "strong_classes": [], "counts": {"file": 0}}}})

fx("F10_injection_within_tree_not_p2", "injection into own child (within the tree) is not P2",
   rnd(),
   rnd([proc(1, 4100, ROOT, ROOT_IMG, r"C:\TOMWare\sample_in\sample.exe --child"),
        crt(1.2, ROOT, 4100), pacc(1.2, ROOT, 4100, "0x1F0FFF"), term(3, 4100, ROOT_IMG)], t_end_ms=3500),
   {"pairwise_class": "OTHER",
    "rounds": {"R2": {"state": "INCONCLUSIVE", "strong_classes": [], "medium_score": 1,
                      "counts": {"inj": 0, "child": 1}}}})

fx("F11_record_id_gap", "RecordId gap -> COLLECTION_FAILED -> INVALID -> outside S_eligible",
   rnd(),
   rnd([fcreate(1, ROOT, ROAMING + r"\x.exe")], t_end_ms=20000,
       integrity={"service_running_start": True, "service_running_end": True, "record_id_gap": True, "overflow": False}),
   {"eligibility": "EXCLUDED_INVALID", "pairwise_class": "NOT_APPLICABLE",
    "rounds": {"R2": {"state": "INVALID", "behavior_collection": "COLLECTION_FAILED",
                      "strong_classes": "COLLECTION_FAILED"}}})

fx("F12_timeout_idle_stagnate", "TIMEOUT and IDLE_STOP without activity -> STAGNATE",
   rnd(termination="TIMEOUT", t_end_ms=600000), rnd(termination="IDLE_STOP", t_end_ms=34000),
   {"pairwise_class": "CONCORDANT_INACTIVE",
    "rounds": {"R1": {"state": "STAGNATE"}, "R2": {"state": "STAGNATE"}}})

fx("F13_noise_filtered", "DNS/network from noise profile and loopback are removed -> M1 does not fire",
   rnd(t_end_ms=2000),
   rnd([dns(0.5, ROOT, "wpad"), dns(0.6, ROOT, "settings-win.data.microsoft.com"),
        net(0.7, ROOT, "13.107.4.50"), net(0.8, ROOT, "127.0.0.1")], t_end_ms=2500),
   {"pairwise_class": "CONCORDANT_INACTIVE",
    "rounds": {"R2": {"state": "EARLY_EXIT", "medium_score": 0, "counts": {"net": 0}}}})

fx("F14_pin_crash_r1_excluded", "Pin crash in R1 -> PIN_CRASH -> EXCLUDED_PIN_CRASH",
   rnd(exit_code=0xC0000005, termination="CRASH", t_end_ms=900,
       stderr="E: Pin app terminated abnormally due to signal 11."),
   rnd([regset(2, ROOT, RUN_KEY)], t_end_ms=30000),
   {"eligibility": "EXCLUDED_PIN_CRASH", "pairwise_class": "NOT_APPLICABLE",
    "rounds": {"R1": {"state": "CRASH", "crash_attribution": "PIN_CRASH"}}})

fx("F15_no_telemetry_3_2_0", "corpus 3.2.0 without Sysmon -> NOT_AVAILABLE (not INCONCLUSIVE), gate still calculated",
   rnd(sysmon=False, t_end_ms=3009), rnd(sysmon=False, t_end_ms=9000),
   {"eligibility": "EXCLUDED_NO_TELEMETRY", "pairwise_class": "NOT_APPLICABLE", "signal_tier_gate": "PASS",
    "L3": "NOT_VERIFIED",
    "rounds": {"R1": {"state": "NOT_AVAILABLE", "behavior_collection": "NOT_AVAILABLE",
                      "medium_score": "NOT_AVAILABLE"},
               "R2": {"state": "NOT_AVAILABLE", "behavior_collection": "NOT_AVAILABLE"}}})

fx("F16_self_delete_not_payload", "cmd /c ping & del <self> after detect parsing is evasive output, not M2",
   rnd([proc(2, 4200, ROOT, r"C:\Windows\System32\cmd.exe",
             r'cmd.exe /c ping 127.0.0.1 -n 3 > nul & del /f /q "C:\TOMWare\sample_in\sample.exe"'),
        proc(2.1, 4201, 4200, r"C:\Windows\System32\PING.EXE", "ping 127.0.0.1 -n 3"),
        term(5, 4201), term(5.1, 4200)], t_end_ms=2300),
   rnd([regset(2, ROOT, RUN_KEY)], t_end_ms=30000),
   {"pairwise_class": "REVERSED",
    "rounds": {"R1": {"state": "EARLY_EXIT", "medium_score": 0, "self_delete": True, "counts": {"child": 0}},
               "R2": {"state": "ACTIVE"}}})

fx("F17_benign_not_applicable", "benign does not go into S_eligible (goes to benign metrics)",
   rnd(t_end_ms=1200, leaves=[]), rnd(t_end_ms=1400, leaves=[]),
   {"eligibility": "EXCLUDED_NOT_MALWARE", "pairwise_class": "NOT_APPLICABLE", "signal_tier_gate": "FAIL"},
   category="benign")

fx("F18_no_double_count", "3 recorded .exes count as P3 and NOT again as M3",
   rnd(),
   rnd([fcreate(1, ROOT, ROAMING + r"\a.exe"), fcreate(1.1, ROOT, ROAMING + r"\b.exe"),
        fcreate(1.2, ROOT, ROAMING + r"\c.exe")], t_end_ms=12000),
   {"pairwise_class": "REVERSED",
    "rounds": {"R2": {"state": "ACTIVE", "strong_classes": ["P3_executable_drop"], "medium_score": 0,
                      "counts": {"file": 3}}}})

fx("F19_lolbin_child_alone", "a LOLBin child (hidden powershell) is worth 2 -> ACTIVE just for MEDIUM",
   rnd(),
   rnd([proc(1, 4300, ROOT, r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
             "powershell.exe -nop -w hidden -enc SQBFAFgA"), term(4, 4300)], t_end_ms=4500),
   {"pairwise_class": "REVERSED",
    "rounds": {"R2": {"state": "ACTIVE", "strong_classes": [], "medium_score": 2}}})

fx("F20_decoy_touched", "file change-isca -> P4",
   rnd(),
   rnd([fcreate(3, ROOT, DOCS + r"\decoy_budget_2026.xlsx.locked"),
        fdel(3.1, ROOT, DOCS + r"\decoy_budget_2026.xlsx")], t_end_ms=8000),
   {"pairwise_class": "REVERSED",
    "rounds": {"R2": {"state": "ACTIVE", "strong_classes": ["P4_mass_file_impact"], "medium_score": 0}}})

fx("F21_mass_file_impact", "25 user files in 25 s -> P4 (not M3)",
   rnd(),
   rnd([fcreate(10 + i, ROOT, DOCS + rf"\report_{i:02d}.docx") for i in range(25)], t_end_ms=40000),
   {"pairwise_class": "REVERSED",
    "rounds": {"R2": {"state": "ACTIVE", "strong_classes": ["P4_mass_file_impact"], "medium_score": 0}}})

fx("F22_mass_spread_out", "25 files spaced 20 s apart (no 60 s window with ≥20) -> no P4; only M3",
   rnd(),
   rnd([fcreate(20 * i, ROOT, DOCS + rf"\report_{i:02d}.docx") for i in range(25)],
       termination="TIMEOUT", t_end_ms=600000),
   {"pairwise_class": "OTHER",
    "rounds": {"R2": {"state": "INCONCLUSIVE", "strong_classes": [], "medium_score": 1}}})

fx("F23_reported_case_lolbin", "reported case (child 1, file 1, reg 1, network 1 -> medium 3): only 3 if the child is LOLBin",
   rnd(),
   rnd([regset(1, ROOT, RUN_KEY), fcreate(1.1, ROOT, ROAMING + r"\svc.exe"), dns(1.2, ROOT, "c2.example.invalid"),
        proc(1.3, 4400, ROOT, r"C:\Windows\System32\cmd.exe", r"cmd.exe /c whoami"), term(1.5, 4400)],
       t_end_ms=9000),
   {"pairwise_class": "REVERSED",
    "rounds": {"R2": {"state": "ACTIVE", "strong_classes": ["P1_persistence", "P3_executable_drop"],
                      "medium_score": 3, "counts": {"child": 1, "file": 1, "reg": 1, "net": 1, "inj": 0}}}})

fx("F24_reported_case_non_lolbin", "same case with child no-LOLBin -> medium 2",
   rnd(),
   rnd([regset(1, ROOT, RUN_KEY), fcreate(1.1, ROOT, ROAMING + r"\svc.exe"), dns(1.2, ROOT, "c2.example.invalid"),
        proc(1.3, 4400, ROOT, ROAMING + r"\svc.exe", r"svc.exe"), term(1.5, 4400)],
       t_end_ms=9000),
   {"pairwise_class": "REVERSED",
    "rounds": {"R2": {"state": "ACTIVE", "medium_score": 2}}})

LEAVES_C87C = [{"leaf": "debug_flag", "tier": "MODERATE_DUAL_USE", "target_calls": 2, "countermeasure_applied": True},
               {"leaf": "execution_time", "tier": "MODERATE_DUAL_USE", "target_calls": 7, "countermeasure_applied": True}]
fx("F25_real_case_c87c_dual_use_no_sysmon",
   "replica of the real case c87c25e553cfef58: 3.2.0 without Sysmon, ExitCode=2 in both rounds, only dual-use -> DUAL_USE_ONLY, no priority",
   rnd(sysmon=False, exit_code=2, t_end_ms=1508.3, leaves=LEAVES_C87C),
   rnd(sysmon=False, exit_code=2, t_end_ms=4508.6, leaves=LEAVES_C87C),
   {"eligibility": "EXCLUDED_NO_TELEMETRY", "pairwise_class": "NOT_APPLICABLE",
    "signal_tier_gate": "DUAL_USE_ONLY", "L3": "NOT_VERIFIED",
    "rounds": {"R1": {"state": "NOT_AVAILABLE"}, "R2": {"state": "NOT_AVAILABLE"}}})


# ------------------------------------------------------------------ writing

def main():
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "noise_profile.json").write_text(json.dumps([
        {"EventID": 22, "target": "wpad"},
        {"EventID": 22, "target": "settings-win.data.microsoft.com"},
        {"EventID": 3, "target": "13.107.4.50"},
    ], indent=2), encoding="utf-8")
    (OUT / "decoys.json").write_text(json.dumps([
        DOCS + r"\decoy_budget_2026.xlsx",
        r"C:\Users\analyst\Desktop\decoy_passwords.txt",
    ], indent=2), encoding="utf-8")

    index = []
    for fid, rule, category, r1, r2, expected in FIXTURES:
        d = OUT / fid
        d.mkdir(parents=True, exist_ok=True)
        rounds = {}
        for name, r in (("R1", r1), ("R2", r2)):
            r = dict(r)
            events = r.pop("_events")
            if events is None:
                r["sysmon"] = None
                r.pop("sysmon_integrity")
            else:
                fname = f"{name}_sysmon.json"
                (d / fname).write_text(json.dumps(events, indent=2), encoding="utf-8")
                r["sysmon"] = fname
            rounds[name] = r
        meta = {
            "sample_id": fid,
            "rule_tested": rule,
            "category": category,
            "comparison_validity": "VALID",
            "telemetry_provenance": "SYNTHETIC_FIXTURE",
            "noise_profile": "../noise_profile.json",
            "decoys": "../decoys.json",
            "rounds": rounds,
        }
        (d / "meta.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
        exp = {"telemetry_provenance": "SYNTHETIC_FIXTURE", **expected}
        (d / "expected.json").write_text(json.dumps(exp, indent=2, ensure_ascii=False), encoding="utf-8")
        index.append({"id": fid, "rule": rule})
    (OUT / "INDEX.json").write_text(json.dumps(index, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"{len(FIXTURES)} fixtures in {OUT}")


if __name__ == "__main__":
    main()
