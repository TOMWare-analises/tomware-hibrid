#!/usr/bin/env python3
"""
Minimum reference oracle — behavioral_efficacy_metric 1.0.2, stage 1 (R1 x R2).

NOT the production evaluator. It serves to prove that each fixture and its
expected.json are consistent with the specification. If the production evaluator
diverges from the oracle in a fixture, one of the two (or the spec) is wrong.

Uso:
    python spec_oracle.py <fixture_dir>            # imprime JSON
    python spec_oracle.py <fixture_dir> <out.json>
"""
import json
import re
import sys
from datetime import datetime
from pathlib import Path

METRIC_VERSION = "behavioral_efficacy_metric@1.0.2-draft"

PARAMS = {
    "T_early_s": 10,
    "M_min": 2,
    "K_fw": 3,
    "K_reg": 3,
    "K_mass": 20,
    "mass_window_s": 60,
}

EXCLUDED_IMAGES = {"werfault.exe", "werfaultsecure.exe", "conhost.exe"}
LOLBINS = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
           "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe"}
TOMWARE_PREFIX = "c:\\tomware\\"
TEMP_FRAGMENT = "\\appdata\\local\\temp\\"
EXEC_EXT = (".exe", ".dll", ".sys", ".scr", ".ps1", ".vbs", ".js", ".bat", ".cmd", ".hta")
USER_DIRS = ("\\documents\\", "\\desktop\\", "\\pictures\\")

P1_REG = [r"\\software\\microsoft\\windows\\currentversion\\(run|runonce)(\\|$)",
          r"\\policies\\explorer\\run(\\|$)",
          r"\\system\\currentcontrolset\\services\\",
          r"\\winlogon\\(shell|userinit)$",
          r"\\image file execution options\\.+\\debugger$",
          r"appinit_dlls$"]
P1_FILE = [r"\\start menu\\programs\\startup\\", r"^c:\\windows\\system32\\tasks\\"]
P1_CMD = [r"schtasks(\.exe)?\s+/create", r"\bsc(\.exe)?\s+create\b", r"reg(\.exe)?\s+add\s+.*\\run"]
P5_CMD = [r"vssadmin(\.exe)?\s+delete\s+shadows", r"wmic(\.exe)?\s+shadowcopy\s+delete",
          r"bcdedit(\.exe)?\s+/set\s+.*recoveryenabled\s+no", r"wevtutil(\.exe)?\s+cl\b",
          r"set-mppreference\s+.*-disable", r"netsh(\.exe)?\s+advfirewall\s+set\s+.*state\s+off"]
SELF_DELETE_VERB = [r"\bdel\b", r"\berase\b", r"remove-item"]
REG_M4_EXCLUDE = [r"\\local settings\\", r"\\mrulist", r"\\recentdocs\\", r"\\bagmru", r"\\shell\\bags\\"]
LOCAL_IP = re.compile(r"^(127\.|169\.254\.|::1$|fe80:)")
RUNTIME_ABORT = ["fatal error:", "panic:", "unhandled exception"]
PIN_ABORT = ["pin app terminated abnormally", "pin: error"]


def low(s):
    return (s or "").lower()


def base(p):
    return low(p).replace("/", "\\").rsplit("\\", 1)[-1]


def ts(s):
    return datetime.strptime(s, "%Y-%m-%d %H:%M:%S.%f")


def any_re(pats, s):
    return any(re.search(p, s) for p in pats)


def pid(v):
    return int(v) if v is not None else None


def event_target(e):
    eid = e["EventID"]
    if eid == 22:
        return low(e.get("QueryName"))
    if eid == 3:
        return low(e.get("DestinationIp"))
    if eid in (11, 23, 26):
        return low(e.get("TargetFilename"))
    if eid in (12, 13, 14):
        return low(e.get("TargetObject"))
    if eid in (17, 18):
        return low(e.get("PipeName"))
    if eid == 1:
        return low(e.get("Image"))
    return None


# ---------------------------------------------------------------- crash

def crash_signals(rmeta, events, root_pid):
    stderr = low(rmeta.get("stderr_tail"))
    code = rmeta.get("exit_code")
    sig = []
    if isinstance(code, int) and 0xC0000000 <= (code & 0xFFFFFFFF) <= 0xCFFFFFFF:
        sig.append("NTSTATUS_ERROR")
    if rmeta.get("termination") == "CRASH":
        sig.append("TERMINATION_CRASH")
    for e in events or []:
        if e["EventID"] == 1 and base(e.get("Image")) in ("werfault.exe", "werfaultsecure.exe"):
            m = re.search(r"-p\s+(\d+)", low(e.get("CommandLine")))
            if m and int(m.group(1)) == root_pid:
                sig.append("WERFAULT")
    if any(s in stderr for s in PIN_ABORT):
        sig.append("PIN_ABORT")
    if any(s in stderr for s in RUNTIME_ABORT):
        sig.append("RUNTIME_ABORT")
    return sig


def crash_attribution(rname, rmeta, sig, r1_crashed):
    if not sig:
        return "NOT_APPLICABLE"
    stderr = low(rmeta.get("stderr_tail"))
    if "PIN_ABORT" in sig:
        return "PIN_CRASH"
    if rname == "R2" and "tomware" in stderr and not r1_crashed:
        return "TOMWARE_CRASH"
    return "APP_CRASH"


# ---------------------------------------------------------------- indicators

def analyze(rmeta, events, noise, decoys):
    root = int(rmeta["root_pid"])
    root_base = base(rmeta["root_image"])
    events = sorted(events, key=lambda e: ts(e["UtcTime"]))

    # noise filter (EID, normalized target)
    noise_keys = {(n["EventID"], low(n["target"])) for n in noise}
    events = [e for e in events if (e["EventID"], event_target(e)) not in noise_keys]

    # tree + pruning (self-delete and descendants; WerFault/conhost)
    tree, pruned, children, self_delete = {root}, set(), [], False
    for e in events:
        if e["EventID"] != 1:
            continue
        ppid, cpid = pid(e.get("ParentProcessId")), pid(e.get("ProcessId"))
        img = base(e.get("Image"))
        if ppid in pruned:
            pruned.add(cpid)
            continue
        if ppid not in tree:
            continue
        if img in EXCLUDED_IMAGES:
            pruned.add(cpid)
            continue
        cmd = low(e.get("CommandLine"))
        if img in LOLBINS and any_re(SELF_DELETE_VERB, cmd) and root_base in cmd:
            self_delete = True
            pruned.add(cpid)
            continue
        tree.add(cpid)
        children.append(e)

    def in_tree(e):
        if e["EventID"] in (8, 10):
            return pid(e.get("SourceProcessId")) in tree
        return pid(e.get("ProcessId")) in tree

    ev = [e for e in events if in_tree(e)]
    # EID1 of children: the event belongs to the child process; include valid children
    ev_ids = {id(e) for e in ev}
    for c in children:
        if id(c) not in ev_ids:
            ev.append(c)
    ev.sort(key=lambda e: ts(e["UtcTime"]))

    strong, consumed = set(), set()
    evidence, per_class = [], {}
    t_launch = ts(rmeta["t_launch_utc"]) if rmeta.get("t_launch_utc") else None

    def add_ev(cls, e):
        if per_class.get(cls, 0) >= 3:
            return
        per_class[cls] = per_class.get(cls, 0) + 1
        t_ms = round((ts(e["UtcTime"]) - t_launch).total_seconds() * 1000, 1) if t_launch else "NOT_AVAILABLE"
        detail = e.get("CommandLine") or event_target(e) or ""
        if e["EventID"] in (8, 10):
            detail = f"src={e.get('SourceProcessId')} -> tgt={e.get('TargetProcessId')} {e.get('GrantedAccess', '')}".strip()
        evidence.append({"t_ms": t_ms, "class": cls, "eid": e["EventID"],
                         "detail": e.get("TargetObject") or e.get("TargetFilename") or detail})

    def mark(cls, e):
        strong.add(cls)
        consumed.add(id(e))
        add_ev(cls, e)

    for e in ev:
        eid = e["EventID"]
        if eid in (12, 13, 14) and any_re(P1_REG, low(e.get("TargetObject"))):
            mark("P1_persistence", e)
        if eid == 11:
            f = low(e.get("TargetFilename"))
            if f.startswith(TOMWARE_PREFIX):
                continue
            if any_re(P1_FILE, f):
                mark("P1_persistence", e)
            if f.endswith(EXEC_EXT):
                mark("P3_executable_drop", e)
        if eid == 1 and e in children:
            cmd = low(e.get("CommandLine"))
            if any_re(P1_CMD, cmd):
                mark("P1_persistence", e)
            if any_re(P5_CMD, cmd):
                mark("P5_defense_impairment", e)
        if eid == 8 and pid(e.get("TargetProcessId")) not in tree:
            mark("P2_injection_or_tampering", e)
        if eid == 10 and pid(e.get("TargetProcessId")) not in tree:
            mask = int(str(e.get("GrantedAccess", "0")), 16)
            if mask & 0x20 and (mask & 0x2 or mask & 0x8):
                mark("P2_injection_or_tampering", e)
        if eid == 25:
            mark("P2_injection_or_tampering", e)

    #P4: Bait or mass impact on user directories
    file_ev = [e for e in ev if e["EventID"] in (11, 23, 26)
               and not low(e.get("TargetFilename")).startswith(TOMWARE_PREFIX)]
    dlow = [low(d) for d in decoys]
    for e in file_ev:
        f = low(e.get("TargetFilename"))
        if any(f.startswith(d) for d in dlow):
            mark("P4_mass_file_impact", e)
    user_ev = [e for e in file_ev if "\\users\\" in low(e.get("TargetFilename"))
               and any(u in low(e.get("TargetFilename")) for u in USER_DIRS)]
    win = PARAMS["mass_window_s"]
    for i, e in enumerate(user_ev):
        t0 = ts(e["UtcTime"])
        window = [x for x in user_ev[i:] if (ts(x["UtcTime"]) - t0).total_seconds() <= win]
        if len({low(x.get("TargetFilename")) for x in window}) >= PARAMS["K_mass"]:
            for x in window:
                mark("P4_mass_file_impact", x)

    # MEDIUM (events already consumed by STRONG do not count again)
    def free(e):
        return id(e) not in consumed

    medium = 0
    net_ev = [e for e in ev if free(e) and (e["EventID"] == 22 or
              (e["EventID"] == 3 and not LOCAL_IP.match(low(e.get("DestinationIp")))))]
    if net_ev:
        medium += 1
        for e in net_ev:
            add_ev("M1_network", e)
    free_children = [c for c in children if free(c)]
    if any(base(c.get("Image")) in LOLBINS for c in free_children):
        medium += 2
    elif free_children:
        medium += 1
    for c in free_children:
        add_ev("M2_child (LOLBin)" if base(c.get("Image")) in LOLBINS else "M2_child", c)
    fw = {low(e.get("TargetFilename")) for e in ev if free(e) and e["EventID"] == 11
          and not low(e.get("TargetFilename")).startswith(TOMWARE_PREFIX)
          and TEMP_FRAGMENT not in low(e.get("TargetFilename"))}
    if len(fw) >= PARAMS["K_fw"]:
        medium += 1
    rw = {low(e.get("TargetObject")) for e in ev if free(e) and e["EventID"] == 13
          and not any_re(REG_M4_EXCLUDE, low(e.get("TargetObject")))}
    if len(rw) >= PARAMS["K_reg"]:
        medium += 1
    if any(free(e) and e["EventID"] in (17, 18) for e in ev):
        medium += 1

    counts = {
        "child": len(children),
        "file": len({low(e.get("TargetFilename")) for e in ev if e["EventID"] == 11
                     and not low(e.get("TargetFilename")).startswith(TOMWARE_PREFIX)}),
        "reg": len({low(e.get("TargetObject")) for e in ev if e["EventID"] == 13}),
        "net": len([e for e in ev if e["EventID"] == 22 or
                    (e["EventID"] == 3 and not LOCAL_IP.match(low(e.get("DestinationIp"))))]),
        "inj": len([e for e in ev if id(e) in consumed and e["EventID"] in (8, 10, 25)]),
        "pipe": len([e for e in ev if e["EventID"] in (17, 18)]),
    }

    terminated = {pid(e.get("ProcessId")) for e in events if e["EventID"] == 5}
    live_child = any(pid(c.get("ProcessId")) not in terminated for c in children)

    return {
        "strong": sorted(strong),
        "medium": medium,
        "counts": counts,
        "self_delete": self_delete,
        "live_child": live_child,
        "evidence": sorted(evidence, key=lambda x: x["t_ms"] if isinstance(x["t_ms"], float) else 0),
    }


# ---------------------------------------------------------------- rounds

def eval_round(rname, rmeta, events, noise, decoys, r1_crashed):
    validity = rmeta.get("observation_validity", "VALID")
    if rmeta.get("sysmon") is None:
        bc = "NOT_AVAILABLE"
    else:
        integ = rmeta.get("sysmon_integrity", {})
        ok = (integ.get("service_running_start", True) and integ.get("service_running_end", True)
              and not integ.get("record_id_gap", False) and not integ.get("overflow", False))
        bc = "OK" if ok else "COLLECTION_FAILED"

    sig = crash_signals(rmeta, events if bc == "OK" else [], int(rmeta["root_pid"]))
    out = {
        "observation_validity": validity,
        "behavior_collection": bc,
        "termination": rmeta.get("termination"),
        "t_end_ms": rmeta.get("t_end_ms", "NOT_AVAILABLE"),
        "exit_code": rmeta.get("exit_code", "NOT_AVAILABLE"),
        "crash_attribution": crash_attribution(rname, rmeta, sig, r1_crashed),
    }

    if validity != "VALID" or bc == "COLLECTION_FAILED":
        sentinel = "COLLECTION_FAILED" if bc == "COLLECTION_FAILED" else "NOT_APPLICABLE"
        out.update(state="INVALID", strong_classes=sentinel, medium_score=sentinel,
                   counts=sentinel, self_delete=sentinel)
        return out, bool(sig)
    if bc == "NOT_AVAILABLE":
        out.update(state="NOT_AVAILABLE", strong_classes="NOT_AVAILABLE",
                   medium_score="NOT_AVAILABLE", counts="NOT_AVAILABLE", self_delete="NOT_AVAILABLE")
        return out, bool(sig)

    a = analyze(rmeta, events, noise, decoys)
    active = bool(a["strong"]) or a["medium"] >= PARAMS["M_min"]
    term = rmeta.get("termination")
    t_end = rmeta.get("t_end_ms")
    if active:
        state = "ACTIVE"
    elif sig:
        state = "CRASH"
    elif (a["medium"] == 0 and term == "EXIT" and isinstance(t_end, (int, float))
          and t_end < PARAMS["T_early_s"] * 1000 and not a["live_child"]):
        state = "EARLY_EXIT"
    elif a["medium"] == 0 and term in ("IDLE_STOP", "TIMEOUT"):
        state = "STAGNATE"
    else:
        state = "INCONCLUSIVE"

    out.update(state=state, strong_classes=a["strong"], medium_score=a["medium"],
               counts=a["counts"], self_delete=a["self_delete"], evidence=a["evidence"])
    return out, bool(sig)


# ---------------------------------------------------------------- pairing

def signal_gate(meta):
    """1.0.2: only Tier A in R1 gives PASS. CM in leaf dual-use DOES NOT promote the signal."""
    r1 = meta["rounds"]["R1"].get("leaves")
    if r1 is None:
        return "NOT_APPLICABLE"
    obs = [l for l in r1 if l.get("target_calls", 0) > 0]
    if any(l.get("tier") == "A" for l in obs):
        return "PASS"
    if obs:
        return "DUAL_USE_ONLY"
    return "FAIL"


INACTIVE = {"EARLY_EXIT", "STAGNATE"}


def pair(meta, R1, R2, gate):
    if meta.get("category") != "malware":
        return "EXCLUDED_NOT_MALWARE", "NOT_APPLICABLE"
    if meta.get("comparison_validity", "VALID") != "VALID":
        return "EXCLUDED_COMPARISON_INVALID", "NOT_APPLICABLE"
    s1, s2 = R1["state"], R2["state"]
    if "INVALID" in (s1, s2):
        return "EXCLUDED_INVALID", "NOT_APPLICABLE"
    if "NOT_AVAILABLE" in (s1, s2):
        return "EXCLUDED_NO_TELEMETRY", "NOT_APPLICABLE"
    if R1["crash_attribution"] == "PIN_CRASH":
        return "EXCLUDED_PIN_CRASH", "NOT_APPLICABLE"

    if "INCONCLUSIVE" in (s1, s2):
        return "ELIGIBLE", "OTHER"
    if s1 == "ACTIVE":
        return "ELIGIBLE", "CONCORDANT_ACTIVE" if s2 == "ACTIVE" else "BROKEN"
    if s1 == "CRASH" and s2 == "ACTIVE":
        return "ELIGIBLE", "CRASH_RESOLVED"
    if s1 in INACTIVE and s2 == "ACTIVE":
        novel = (set(R2["strong_classes"]) - set(R1["strong_classes"])) or \
                (R2["medium_score"] - R1["medium_score"] >= PARAMS["M_min"])
        if novel and gate == "PASS":
            return "ELIGIBLE", "REVERSED"
        if novel and gate == "DUAL_USE_ONLY":
            return "ELIGIBLE", "REVERSED_DUAL_USE"
        return "ELIGIBLE", "UNGATED_ACTIVATION"
    if s1 in INACTIVE and s2 in INACTIVE:
        return "ELIGIBLE", "CONCORDANT_INACTIVE"
    return "ELIGIBLE", "CRASH_INVOLVED"


def evaluate(fixture_dir):
    d = Path(fixture_dir)
    meta = json.loads((d / "meta.json").read_text(encoding="utf-8"))
    noise = json.loads((d / meta.get("noise_profile", "../noise_profile.json")).read_text(encoding="utf-8"))
    decoys = json.loads((d / meta.get("decoys", "../decoys.json")).read_text(encoding="utf-8"))

    def load(r):
        f = meta["rounds"][r].get("sysmon")
        return json.loads((d / f).read_text(encoding="utf-8")) if f else None

    e1, e2 = load("R1"), load("R2")
    R1, r1_crashed = eval_round("R1", meta["rounds"]["R1"], e1, noise, decoys, False)
    R2, _ = eval_round("R2", meta["rounds"]["R2"], e2, noise, decoys, r1_crashed)
    gate = signal_gate(meta)
    elig, cls = pair(meta, R1, R2, gate)
    return {
        "sample_id": meta["sample_id"],
        "telemetry_provenance": meta.get("telemetry_provenance", "OBSERVED"),
        "eligibility": elig,
        "rounds": {"R1": R1, "R2": R2},
        "pairwise_class": cls,
        "signal_tier_gate": gate,
        "L3": "NOT_VERIFIED",
        "metric_version": METRIC_VERSION,
    }


if __name__ == "__main__":
    res = evaluate(sys.argv[1])
    txt = json.dumps(res, indent=2, ensure_ascii=False)
    if len(sys.argv) > 2:
        Path(sys.argv[2]).write_text(txt, encoding="utf-8")
    else:
        print(txt)
