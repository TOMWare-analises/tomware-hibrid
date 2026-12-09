#!/usr/bin/env python3
"""
TOMWare.M — Hybrid 2-Phase Orchestrator (Static Triage -> Dynamic Interception)

Interactive research-grade terminal checklist:
  - Live step-by-step status with green [✓] OK, red [✗] ERROR, and yellow [!] EVASION
  - Prints every static & dynamic evasive technique detected, its taxonomy module,
    MITRE ATT&CK TA0005 mapping, and the exact TOMWare.M countermeasure activated
  - Preserves full Schema v2 hybrid_report.json output and CLI compatibility
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from tomware_static_triage import analyze_pe_bytes, read_sample_bytes


# ---------------------------------------------------------------------------
# Terminal Styling (ANSI VT100 — works on Windows PowerShell/Terminal & Unix)
# ---------------------------------------------------------------------------

class UI:
    def __init__(self, use_color: bool = True) -> None:
        self.use_color = use_color and self._enable_ansi()

    @staticmethod
    def _enable_ansi() -> bool:
        if os.name == "nt":
            try:
                import ctypes
                k32 = ctypes.windll.kernel32
                handle = k32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
                mode = ctypes.c_uint32()
                if k32.GetConsoleMode(handle, ctypes.byref(mode)):
                    k32.SetConsoleMode(handle, mode.value | 0x0004)  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
                    return True
            except Exception:
                return False
        return True

    def _c(self, code: str, text: str) -> str:
        if not self.use_color:
            return text
        return f"\033[{code}m{text}\033[0m"

    def bold(self, text: str) -> str:
        return self._c("1", text)

    def green(self, text: str) -> str:
        return self._c("92", text)

    def red(self, text: str) -> str:
        return self._c("91", text)

    def yellow(self, text: str) -> str:
        return self._c("93", text)

    def cyan(self, text: str) -> str:
        return self._c("96", text)

    def dim(self, text: str) -> str:
        return self._c("90", text)

    def _safe_print(self, text: str) -> None:
        try:
            print(text, flush=True)
        except UnicodeEncodeError:
            enc = getattr(sys.stdout, "encoding", None) or "ascii"
            safe = text.replace("✓", "OK").replace("✗", "X").replace("↳", "->").replace("—", "-")
            print(safe.encode(enc, errors="replace").decode(enc, errors="replace"), flush=True)

    def ok(self, msg: str) -> None:
        self._safe_print(f"  {self.green('[✓]')} {msg}")

    def err(self, msg: str, detail: str = "") -> None:
        self._safe_print(f"  {self.red('[✗]')} {self.red(msg)}")
        if detail:
            for line in detail.strip().splitlines()[:6]:
                self._safe_print(f"      {self.red('↳')} {line}")

    def warn(self, msg: str) -> None:
        self._safe_print(f"  {self.yellow('[!]')} {msg}")

    def step(self, idx: int, total: int, title: str) -> None:
        self._safe_print(f"\n{self.cyan(f'[{idx}/{total}]')} {self.bold(title)}")

    def banner(self, title: str) -> None:
        bar = "=" * 78
        self._safe_print(f"\n{self.cyan(bar)}\n  {self.bold(title)}\n{self.cyan(bar)}")


# ---------------------------------------------------------------------------
# 19-Leaf Taxonomy -> Module, Countermeasure & MITRE ATT&CK TA0005 Catalog
# ---------------------------------------------------------------------------

TAXONOMY_CATALOG: Dict[str, Tuple[str, str, str, str]] = {
    # leaf_key: (Human Name, Module, Countermeasure + Flag, MITRE ID)
    "cache_signature":        ("Code-Cache RWX Signature Scan",    "Transp-Structural", "InstMemcmpMask / NtQueryVirtualMemory (-ms)", "T1497.001"),
    "code_patterns":          ("DBI Code/Memory Pattern Scan",     "Transp-Structural", "InstMemcmpMask memcmp/str wrappers (-ms)",    "T1497.001"),
    "command_line_arguments": ("Command-Line Launcher Inspection", "Transp-Structural", "SanitizePinEnvVars PEB CmdLine (-ms)",        "T1497.001"),
    "dbi_fingerprints":       ("DBI DLL/Process Fingerprinting",   "Transp-Structural", "ProcessEnumMask + InstMemcmpMask (-ms)",      "T1497.001"),
    "debug_flag":             ("PEB/Heap/Syscall Anti-Debug",      "Transp-Structural", "AntiDebugMask PEB & Syscalls (-ms)",          "T1622"),
    "environment_variables":  ("PIN_* Environment Inspection",     "Transp-Structural", "SanitizePinEnvVars PEB Compaction (-ms)",     "T1497.001"),
    "event_handles":          ("DBI IPC / Event / Mutex Probing",  "Transp-Structural", "ProcessEnumMask IPC Filtering (-ms)",         "T1497.001"),
    "parent_process":         ("Parent Process (pin.exe) Check",   "Transp-Structural", "ProcessEnumMask Parent PID Spoof (-ms)",      "T1497.001"),
    "process_handles":        ("Process & Handle Enumeration",     "Transp-Structural", "ProcessEnumMask Toolhelp/NtQuery (-ms)",      "T1057"),
    "system_library_hooks":   ("System DLL Hook Integrity Check",  "Transp-Structural", "Zero-Patch JIT Interception (-ms)",           "T1562.001"),
    "thread_local_storage":   ("TLS Callback / Slot Inspection",   "Transp-Structural", "AntiDebugMask TlsAlloc/TlsGetValue (-ms)",    "T1622"),
    "unsupported_behaviors":  ("Anti-DBI Exception Traps (2D/F1)", "Transp-Temporal",   "AntiDebugMask Trap & Exception Handler (-mt)","T1497.001"),
    "maximum_handles":        ("Process Handle-Count Anomaly",     "Transp-Temporal",   "ProcessEnumMask Handle Delta Norm. (-mt)",    "T1497.001"),
    "memory_page_guard":      ("PAGE_GUARD Exception Tracking",    "Transp-Temporal",   "InstMemcmpMask PageGuard Tracker (-mt)",      "T1497.001"),
    "ram_usage":              ("Working-Set RAM Overhead Check",   "Transp-Temporal",   "SkewMask RAM Delta Compensation (-mt)",       "T1497.001"),
    "compiling_time":         ("JIT Compilation Latency (RDTSC)",  "Overhead",          "SkewMask RDTSC/JIT Cycle Clamp (-mo)",        "T1497.003"),
    "cpu_time":               ("Process/Thread CPU-Time Skew",     "Overhead",          "SkewMask CPU/CycleTime Scaling (-mo)",        "T1497.003"),
    "execution_time":         ("Execution/Sleep Timing Skew",      "Overhead",          "SkewMask 64-bit Monotonic Clock (-mo)",       "T1497.003"),
    "loading_time":           ("DLL LoadLibrary Latency Check",    "Overhead",          "SkewMask Image-Load Absorption (-mo)",        "T1497.003"),
}


def _get_win_peak_mem_mb(handle: Any) -> float:
    """Return PeakWorkingSetSize in MB for a Windows process handle (0.0 if unavailable)."""
    if os.name != "nt" or not handle:
        return 0.0
    try:
        import ctypes

        class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("cb", ctypes.c_uint32),
                ("PageFaultCount", ctypes.c_uint32),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        counters = PROCESS_MEMORY_COUNTERS()
        counters.cb = ctypes.sizeof(counters)
        psapi = ctypes.WinDLL("psapi.dll")
        if psapi.GetProcessMemoryInfo(ctypes.c_void_p(int(handle)), ctypes.byref(counters), counters.cb):
            return round(counters.PeakWorkingSetSize / (1024.0 * 1024.0), 2)
    except Exception:
        pass
    return 0.0


def _decode_pipe(raw: bytes | None) -> str:
    if not raw:
        return ""
    for enc in ("utf-8", "cp1252", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def _list_win_child_pids(root_pid: int) -> List[int]:
    """Return all live descendant PIDs of root_pid on Windows via Toolhelp32 (stdlib ctypes)."""
    if os.name != "nt" or root_pid <= 0:
        return []
    try:
        import ctypes

        TH32CS_SNAPPROCESS = 0x00000002
        INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

        class PROCESSENTRY32W(ctypes.Structure):
            _fields_ = [
                ("dwSize", ctypes.c_uint32),
                ("cntUsage", ctypes.c_uint32),
                ("th32ProcessID", ctypes.c_uint32),
                ("th32DefaultHeapID", ctypes.c_size_t),
                ("th32ModuleID", ctypes.c_uint32),
                ("cntThreads", ctypes.c_uint32),
                ("th32ParentProcessID", ctypes.c_uint32),
                ("pcPriClassBase", ctypes.c_long),
                ("dwFlags", ctypes.c_uint32),
                ("szExeFile", ctypes.c_wchar * 260),
            ]

        k32 = ctypes.windll.kernel32
        snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
        if snap == INVALID_HANDLE_VALUE:
            return []
        parent_map: Dict[int, List[int]] = {}
        try:
            entry = PROCESSENTRY32W()
            entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
            ok = k32.Process32FirstW(snap, ctypes.byref(entry))
            while ok:
                parent_map.setdefault(int(entry.th32ParentProcessID), []).append(
                    int(entry.th32ProcessID)
                )
                ok = k32.Process32NextW(snap, ctypes.byref(entry))
        finally:
            k32.CloseHandle(snap)

        descendants: List[int] = []
        queue = list(parent_map.get(root_pid, []))
        seen = {root_pid}
        while queue:
            pid = queue.pop(0)
            if pid in seen:
                continue
            seen.add(pid)
            descendants.append(pid)
            queue.extend(parent_map.get(pid, []))
        return descendants
    except Exception:
        return []


def _kill_process_tree(proc: subprocess.Popen) -> None:
    """Terminate proc and all descendants so timed-out runs leave no orphan children."""
    if os.name == "nt" and getattr(proc, "pid", None):
        try:
            subprocess.run(
                ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
            )
        except Exception:
            pass
    try:
        proc.kill()
    except Exception:
        pass


def _snapshot_dir_files(work_dir: Optional[Path]) -> Dict[str, Tuple[int, int]]:
    """Capture {rel_path: (size, mtime_ns)} for files in work_dir (non-recursive cap 2000)."""
    if not work_dir or not work_dir.is_dir():
        return {}
    snap: Dict[str, Tuple[int, int]] = {}
    try:
        for idx, p in enumerate(work_dir.rglob("*")):
            if idx >= 2000:
                break
            if p.is_file():
                st = p.stat()
                snap[str(p.relative_to(work_dir))] = (st.st_size, st.st_mtime_ns)
    except Exception:
        pass
    return snap


def _diff_new_files_sha256(
    before: Dict[str, Tuple[int, int]], work_dir: Optional[Path]
) -> List[Dict[str, Any]]:
    """Return newly created files in work_dir with SHA-256 (up to 16 MB per file)."""
    if not work_dir or not work_dir.is_dir():
        return []
    after = _snapshot_dir_files(work_dir)
    created: List[Dict[str, Any]] = []
    for rel, (size, _) in after.items():
        if rel in before:
            continue
        digest = ""
        if size <= 16 * 1024 * 1024:
            try:
                digest = hashlib.sha256((work_dir / rel).read_bytes()).hexdigest()
            except Exception:
                digest = ""
        created.append({"path": rel, "size": size, "sha256": digest})
    return created


def run_cmd(
    cmd: List[str],
    timeout_sec: int = 30,
    track_workdir: Optional[Path] = None,
) -> Dict[str, Any]:
    t0 = time.perf_counter()
    before_files = _snapshot_dir_files(track_workdir) if track_workdir else {}
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            stdout_b, stderr_b = proc.communicate(timeout=timeout_sec)
            peak_mb = _get_win_peak_mem_mb(getattr(proc, "_handle", None))
            new_files = _diff_new_files_sha256(before_files, track_workdir) if track_workdir else []
            return {
                "returncode": proc.returncode,
                "stdout": _decode_pipe(stdout_b),
                "stderr": _decode_pipe(stderr_b),
                "timed_out": False,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 1),
                "peak_mem_mb": peak_mb,
                "live_children_at_timeout": [],
                "new_files": new_files,
                "error": "",
            }
        except subprocess.TimeoutExpired:
            peak_mb = _get_win_peak_mem_mb(getattr(proc, "_handle", None))
            children = _list_win_child_pids(proc.pid)
            _kill_process_tree(proc)
            stdout_b, stderr_b = proc.communicate()
            new_files = _diff_new_files_sha256(before_files, track_workdir) if track_workdir else []
            return {
                "returncode": -1,
                "stdout": _decode_pipe(stdout_b),
                "stderr": _decode_pipe(stderr_b),
                "timed_out": True,
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 1),
                "peak_mem_mb": peak_mb,
                "live_children_at_timeout": children,
                "new_files": new_files,
                "error": f"Timeout apos {timeout_sec}s",
            }
    except FileNotFoundError as exc:
        return {
            "returncode": -2,
            "stdout": "",
            "stderr": str(exc),
            "timed_out": False,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 1),
            "peak_mem_mb": 0.0,
            "live_children_at_timeout": [],
            "new_files": [],
            "error": f"Executavel nao encontrado: {exc}",
        }
    except Exception as exc:
        return {
            "returncode": -3,
            "stdout": "",
            "stderr": str(exc),
            "timed_out": False,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 1),
            "peak_mem_mb": 0.0,
            "live_children_at_timeout": [],
            "new_files": [],
            "error": f"Falha ao executar processo: {exc}",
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


# Peekaboo (JISA 2025) + EvDetector (IEEE Access 2022) signal stratification:
# separate high-discriminative DBI/VM/evasion checks from dual-use APIs that
# frequently appear in benign executables (e.g., IsDebuggerPresent/GetTickCount/GetEnv).
TIER_B_DUAL_USE_LEAVES = frozenset({
    "debug_flag",
    "environment_variables",
    "execution_time",
    "cpu_time",
})


def classify_trajectory(run_res: Dict[str, Any]) -> str:
    """Classify execution trajectory so RAM/wall drops are never misread as efficiency."""
    if run_res.get("timed_out"):
        return "stalled_timeout"
    rc = int(run_res.get("returncode", -1))
    if rc in (0, 1):
        return "completed_clean"
    if rc < 0 or rc >= 0x80000000:
        return "crashed_exception"
    return "nonzero_exit"


def evaluate_recovery_chain(
    r1: Dict[str, Any],
    r2: Dict[str, Any],
    oracle_r1: Optional[Dict[str, Any]],
    oracle_r2: Optional[Dict[str, Any]],
    verdict: Dict[str, Any],
) -> Dict[str, Any]:
    """Evaluate 4-link causal recovery chain (hook_seen -> result_changed -> extra_behavior -> chain_status)."""
    hook_seen = int(verdict.get("total_target_evasion_calls", 0)) > 0
    r1_ok = bool((oracle_r1 or {}).get("parse_ok", False))
    r2_ok = bool((oracle_r2 or {}).get("parse_ok", False))
    r1_gates = len((oracle_r1 or {}).get("failed_gates", [])) if r1_ok else None
    r2_gates = len((oracle_r2 or {}).get("failed_gates", [])) if r2_ok else None
    r1_payload = bool((oracle_r1 or {}).get("payload_executed", False)) if r1_ok else False
    r2_payload = bool((oracle_r2 or {}).get("payload_executed", False)) if r2_ok else False

    gates_reduced = (
        r1_gates is not None and r2_gates is not None and r2_gates < r1_gates
    )
    payload_recovered = (not r1_payload) and r2_payload
    rc_changed = r1.get("returncode") != r2.get("returncode")
    r2_clean = (not r2.get("timed_out")) and classify_trajectory(r2) == "completed_clean"

    r1_files = {f.get("path") for f in r1.get("new_files", [])}
    r2_files = {f.get("path") for f in r2.get("new_files", [])}
    extra_files = sorted(r2_files - r1_files)
    artifact_recovered = bool(r2_clean and extra_files)
    oracle_recovered = bool(r2_clean and (payload_recovered or gates_reduced))

    result_changed = bool(gates_reduced or payload_recovered or rc_changed or bool(extra_files))
    extra_behavior = bool(artifact_recovered or oracle_recovered)

    if hook_seen and result_changed and artifact_recovered:
        chain_status = "complete_artifact"
    elif hook_seen and result_changed and oracle_recovered:
        chain_status = "complete_oracle"
    elif hook_seen or result_changed:
        chain_status = "partial"
    else:
        chain_status = "none"

    return {
        "hook_seen": hook_seen,
        "result_changed": result_changed,
        "extra_behavior_vs_pin": extra_behavior,
        "extra_files_vs_pin": extra_files,
        "chain_status": chain_status,
        "chain_complete": chain_status in ("complete_artifact", "complete_oracle"),
        "r1_trajectory": classify_trajectory(r1),
        "r2_trajectory": classify_trajectory(r2),
    }


def classify_evasion_signal_tiers(module_summary: Dict[str, Any]) -> Dict[str, Any]:
    tier_a: List[str] = []
    tier_b: List[str] = []
    direct_syscalls_total = 0
    for _mod, ms in (module_summary or {}).items():
        for leaf_key, stats in (ms.get("active_leaves") or {}).items():
            tgt = int(stats.get("target_calls", 0))
            dsys = int(stats.get("direct_syscalls", 0))
            direct_syscalls_total += dsys
            if tgt <= 0 and dsys <= 0:
                continue
            # Any direct syscall elevates to Tier-A high signal.
            if dsys > 0 or leaf_key not in TIER_B_DUAL_USE_LEAVES:
                if leaf_key not in tier_a:
                    tier_a.append(leaf_key)
            else:
                if leaf_key not in tier_b:
                    tier_b.append(leaf_key)
    tier_a.sort()
    tier_b.sort()
    if tier_a:
        confidence = "high"
    elif tier_b:
        confidence = "moderate_dual_use"
    else:
        confidence = "none"
    return {
        "confidence": confidence,
        "tier_a_high_signal": tier_a,
        "tier_b_dual_use": tier_b,
        "direct_syscalls_total": direct_syscalls_total,
        "basis": "Peekaboo (JISA 2025) & EvDetector (IEEE Access 2022) benign-overlap stratification",
    }


# Oracle stdout gate tags -> (channel, countermeasure, module_flags)
GATE_CHANNEL_MAP: Dict[str, Tuple[str, str, str]] = {
    "CPUID_HypervisorBit": ("CPUID", "AntiDebugMask CPUID leaf-1", "-ms"),
    "CPUID_HypervisorVendor": ("CPUID", "AntiDebugMask CPUID 0x40000000..F", "-ms"),
    "Reg_VMwareTools": ("Registry", "ProcessEnumMask RegOpenKeyEx", "-ms"),
    "Reg_VBoxGuestAdditions": ("Registry", "ProcessEnumMask RegOpenKeyEx", "-ms"),
    "File_VBoxGuest.sys": ("Driver/File", "ProcessEnumMask GetFileAttributes", "-ms"),
    "File_vmmouse.sys": ("Driver/File", "ProcessEnumMask GetFileAttributes", "-ms"),
    "SMBIOS_FirmwareVmMarker": ("SMBIOS", "ProcessEnumMask GetSystemFirmwareTable scrub", "-ms"),
    "MAC_VmOui": ("MAC", "ProcessEnumMask GetAdaptersInfo/Addresses OUI scrub", "-ms"),
    "RAM_Below_4GB": ("SandboxHW", "SkewMask GlobalMemoryStatusEx floor", "-mt"),
    "CPUs_Below_2": ("SandboxHW", "SkewMask GetSystemInfo floor", "-mt"),
    "IsDebuggerPresent": ("AntiDebug", "AntiDebugMask", "-ms / -dd"),
    "CheckRemoteDebuggerPresent": ("AntiDebug", "AntiDebugMask", "-ms / -dd"),
    "DebugPort": ("AntiDebug", "AntiDebugMask NtQueryInformationProcess", "-ms / -dd"),
    "ProcessDebugPort": ("AntiDebug", "AntiDebugMask NtQueryInformationProcess", "-ms / -dd"),
    "ProcessDebugFlags": ("AntiDebug", "AntiDebugMask NtQueryInformationProcess", "-ms / -dd"),
    "ProcessDebugObjectHandle": ("AntiDebug", "AntiDebugMask NtQueryInformationProcess", "-ms / -dd"),
    "DebugRegisters_DR0_DR3": ("AntiDebug", "AntiDebugMask NtGetContextThread DR*", "-ms / -dd"),
    "EnvVars_PIN": ("Environment", "SanitizePinEnvVars", "-ms / -de"),
    "EnvVar_PIN": ("Environment", "SanitizePinEnvVars", "-ms / -de"),
    "EnvVar_ZZZ_Residue": ("Environment", "SanitizePinEnvVars", "-ms / -de"),
    "CommandLine_Pin": ("Environment", "SanitizePinEnvVars cmdline", "-ms / -de"),
    "ProcessEnum_pin.exe": ("ProcessEnum", "ProcessEnumMask", "-ms / -dp"),
    "ParentProcess_pin": ("ProcessEnum", "ProcessEnumMask PPID spoof", "-ms / -dp"),
    "DbiFingerprint_Module": ("ProcessEnum", "ProcessEnumMask module hide", "-ms / -dp"),
    "MaxHandles": ("Temporal", "ProcessEnumMask handle-count", "-mt / -dp"),
    "PageGuard_NotDelivered": ("Temporal", "InstMemcmpMask PAGE_GUARD observe", "-mt / -dm"),
    "SEH_AccessViolation_NotDelivered": ("Temporal", "AntiDebugMask unsupported traps", "-mt / -dd"),
    "RamUsage_WS_MB": ("Temporal", "SkewMask RAM compensate", "-mt / -do"),
    "Park2024_Alg1_ExecTime_ms": ("Overhead", "SkewMask execution time", "-mo / -do"),
    "Park2024_Alg2_LoadTime_cycles": ("Overhead", "SkewMask LoadLibrary", "-mo / -do"),
    "Park2024_Alg3_CompileTime": ("Overhead", "SkewMask RDTSC/JIT", "-mo / -do"),
    "Park2024_Alg22_TLS_Count": ("Structural", "AntiDebugMask TLS scrub", "-ms / -dd"),
    "Park2024_Alg15_DEP_Bypassed": ("Temporal", "unsupported / DEP probe", "-mt"),
    "Park2024_Alg24_RamUsage_MB": ("Temporal", "SkewMask RAM compensate", "-mt / -do"),
    "CompilingTime_ColdCycles": ("Overhead", "SkewMask RDTSC/JIT", "-mo / -do"),
    "Vmp_CompilingTime_ColdCycles": ("Overhead", "SkewMask RDTSC/JIT", "-mo / -do"),
    "LoadingTime_ms": ("Overhead", "SkewMask LoadLibrary", "-mo / -do"),
    "CacheSignature_RWX": ("Memory", "InstMemcmpMask NtQueryVirtualMemory", "-ms / -dm"),
    "CodePattern_memcmp": ("Memory", "InstMemcmpMask signatures", "-ms / -dm"),
    "Vmp_CodePattern_memcmp": ("Memory", "InstMemcmpMask signatures", "-ms / -dm"),
    "Timing_SleepEx_RDTSC": ("Overhead", "SkewMask Sleep/RDTSC", "-mo / -do"),
}


def _gate_base_name(gate: str) -> str:
    """Strip value suffix after '=' so CPUID_HypervisorVendor=VMware maps to catalog."""
    return gate.split("=", 1)[0].strip()


def parse_oracle_stdout(stdout: str) -> Dict[str, Any]:
    """Parse EvasiveMalwareSim EmitResult lines into structured gate triage.

    Without PROFILE= and PAYLOAD_EXECUTED=, the result is marked parse_ok=False
    so empty/crash stdout cannot look like a successful all-cleared run.
    """
    profile = ""
    failed_count: int | None = None
    gates: List[str] = []
    payload_executed: bool | None = None
    for raw in (stdout or "").splitlines():
        line = raw.strip()
        if line.startswith("PROFILE="):
            profile = line.split("=", 1)[1].strip()
        elif line.startswith("FAILED_GATES="):
            try:
                failed_count = int(line.split("=", 1)[1].strip())
            except ValueError:
                failed_count = None
        elif line.startswith("DETECTED_BY="):
            gates.append(line.split("=", 1)[1].strip())
        elif line.startswith("PAYLOAD_EXECUTED="):
            payload_executed = line.split("=", 1)[1].strip().lower() == "true"
    parse_ok = bool(profile) and payload_executed is not None
    if failed_count is None:
        failed_count = len(gates) if parse_ok else -1
    if payload_executed is None:
        payload_executed = False
    return {
        "profile": profile,
        "failed_gate_count": failed_count,
        "failed_gates": gates,
        "payload_executed": payload_executed,
        "parse_ok": parse_ok,
    }


def annotate_gates(gates: List[str]) -> List[Dict[str, str]]:
    annotated: List[Dict[str, str]] = []
    for g in gates:
        base = _gate_base_name(g)
        channel, cm, flags = GATE_CHANNEL_MAP.get(
            base, ("Unknown", "unmapped — inspect oracle tag", "n/a")
        )
        annotated.append({
            "gate": g,
            "channel": channel,
            "countermeasure": cm,
            "module_flags": flags,
        })
    return annotated


def compare_oracle_gates(r1: Dict[str, Any], r2: Dict[str, Any]) -> Dict[str, Any]:
    g1 = list(r1.get("failed_gates") or [])
    g2 = list(r2.get("failed_gates") or [])
    set1 = set(g1)
    set2 = set(g2)
    cleared = sorted(set1 - set2)
    remaining = sorted(set2)
    introduced = sorted(set2 - set1)
    parse_ok = bool(r1.get("parse_ok")) and bool(r2.get("parse_ok"))
    all_cleared = (
        parse_ok
        and len(remaining) == 0
        and bool(r2.get("payload_executed"))
    )
    return {
        "round1_pin_only": r1,
        "round2_tomware": r2,
        "cleared_by_tomware": annotate_gates(cleared),
        "remaining_after_tomware": annotate_gates(remaining),
        "introduced_under_tomware": annotate_gates(introduced),
        "all_cleared": all_cleared,
        "parse_ok": parse_ok,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="TOMWare.M Hybrid 2-Phase Orchestrator")
    ap.add_argument("--sample", required=True, help="Path to target Windows PE executable (x64 or x86)")
    ap.add_argument("--sample-args", default="", help="Space-separated arguments passed to the target executable")
    ap.add_argument("--pin", required=True, help="Path to pin.exe")
    ap.add_argument("--tomware-dll", required=True, help="Path to 64-bit TOMWare.dll")
    ap.add_argument("--tomware-dll32", default="", help="Optional path to 32-bit TOMWare32.dll (auto-detected if omitted)")
    ap.add_argument("--out-dir", default="hybrid_results", help="Output directory for JSON reports")
    ap.add_argument(
        "--modules",
        default="",
        help="Module override: Transp-Structural,Transp-Temporal,Overhead or -ms,-mt,-mo,-da (unknown tokens abort)",
    )
    ap.add_argument(
        "--smc-strict",
        choices=["off", "auto", "on"],
        default="auto",
        help="Pin -smc_strict mode (Park Alg. 7): auto enables on packed/RWX PEs detected in Phase 1",
    )
    ap.add_argument("--timeout", type=int, default=30, help="Per-run timeout in seconds")
    ap.add_argument(
        "--track-workdir",
        default="",
        help="Optional directory to snapshot before/after runs for newly created files + SHA-256",
    )
    ap.add_argument("--no-color", action="store_true", help="Disable ANSI terminal colors")
    args = ap.parse_args()

    ui = UI(use_color=not args.no_color)
    ui.banner(f"TOMWare.M — Monitor Híbrido de Análise | Amostra: {os.path.basename(args.sample)}")

    # ------------------------------------------------------------------
    # STEP 1: Pre-flight validation checklist
    # ------------------------------------------------------------------
    ui.step(1, 6, "Validação de Pré-Requisitos do Experimento")
    missing = False
    for label, path_str in [
        ("Binário Alvo (--sample)", args.sample),
        ("Intel Pin (--pin)", args.pin),
        ("Pintool TOMWare (--tomware-dll)", args.tomware_dll),
    ]:
        if Path(path_str).exists():
            ui.ok(f"{label}: {path_str}")
        else:
            ui.err(f"{label} não encontrado: {path_str}")
            missing = True
    if missing:
        ui.err("Execução abortada: corrija os caminhos acima antes de rodar.")
        return 2

    sample_args = args.sample_args.split() if args.sample_args.strip() else []
    mod_to_flag = {
        "Transp-Structural": "-ms", "ms": "-ms", "-ms": "-ms",
        "Transp-Temporal": "-mt", "mt": "-mt", "-mt": "-mt",
        "Overhead": "-mo", "mo": "-mo", "-mo": "-mo",
        "Defend-all": "-da", "da": "-da", "-da": "-da", "all": "-da",
    }
    forced_flags: List[str] = []
    unknown_modules: List[str] = []
    if args.modules.strip():
        for tok in args.modules.split(","):
            tok = tok.strip()
            if not tok:
                continue
            if tok not in mod_to_flag:
                unknown_modules.append(tok)
                continue
            flag = mod_to_flag[tok]
            if flag == "-da":
                forced_flags = ["-ms", "-mt", "-mo"]
                break
            if flag not in forced_flags:
                forced_flags.append(flag)
    if unknown_modules:
        ui.err(
            "Tokens desconhecidos em --modules (abortando)",
            "invalidos=" + ", ".join(unknown_modules)
            + " | use Transp-Structural,Transp-Temporal,Overhead ou -ms/-mt/-mo/-da",
        )
        return 5

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    tag = Path(args.sample).stem
    if sample_args:
        tag += "_" + "_".join(a.lstrip("-") for a in sample_args if not a.startswith("--"))

    # ------------------------------------------------------------------
    # STEP 2: Phase 1 — Static Triage & Evasion Indicators
    # ------------------------------------------------------------------
    ui.step(2, 6, "Fase 1 — Triagem Estática e Identificação de Técnicas Evasivas")
    print(f"================ [PHASE 1: STATIC TRIAGE] {args.sample} ================", flush=True)
    try:
        data = read_sample_bytes(args.sample)
        triage = analyze_pe_bytes(data, os.path.basename(args.sample))
    except Exception as exc:
        ui.err("Falha na Triagem Estática do PE", str(exc))
        return 3

    triage_path = out_dir / f"{tag}_phase1_static.json"
    triage_path.write_text(json.dumps(triage, indent=2), encoding="utf-8")
    packers = triage.get("packers_detected", [])
    packer_str = ", ".join(packers) if packers else "Nenhum detectado"
    imp_sum = triage.get("imports_summary", {})
    tls_dir = triage.get("tls_directory", {})
    ui.ok(
        f"PE analisado em memória | Arch={triage['arch']} | "
        f"Entropia={triage['entropy']} (max_sec={triage.get('max_section_entropy', 0.0)}) | "
        f"IAT={imp_sum.get('dll_count', 0)} DLLs/{imp_sum.get('function_count', 0)} APIs | "
        f"TLS_cb={tls_dir.get('callback_count', 0)} | "
        f"Empacotador={packer_str} | Empacotado={triage['is_packed_or_obfuscated']}"
    )
    if triage.get("heavens_gate_hint"):
        ui.warn(
            "[HEAVEN'S GATE HINT] Padrão x86->x64 (CS=0x33) detectado em seção executável — "
            "Pin 3.28 encerra em FAR RET (Park Alg. 21 / Janus SURE 2026)."
        )

    high_ent_secs = [
        f"{s['name']}({s['entropy']:.2f})"
        for s in triage.get("sections", [])
        if s.get("entropy", 0.0) >= 7.0
    ]
    if packers or high_ent_secs or triage.get("is_packed_or_obfuscated"):
        ui.warn(
            f"[EMPACOTADOR/OFUSCAÇÃO] Packers={packer_str} | "
            f"Seções alta entropia={high_ent_secs if high_ent_secs else 'Nenhuma'} -> "
            "evasões podem estar ocultas até o unpacking dinâmico."
        )

    static_found_any = False
    for mod in ("Transp-Structural", "Transp-Temporal", "Overhead"):
        m = triage["modules"][mod]
        for tech_key, hits in m.get("indicators", {}).items():
            static_found_any = True
            norm_key = tech_key.split("/")[0].strip().lower().replace(" ", "_").replace("-", "_")
            human, mod_label, cm_desc, mitre = TAXONOMY_CATALOG.get(
                tech_key,
                TAXONOMY_CATALOG.get(
                    norm_key,
                    (tech_key, mod, f"Contramedida do módulo {mod} ({m['flag']})", "TA0005"),
                ),
            )
            sample_hits = ", ".join(hits[:8]) + ("..." if len(hits) > 8 else "")
            ui.warn(
                f"[ESTÁTICA] Técnica Evasiva: {ui.bold(human)} ({mitre})\n"
                f"      ↳ APIs/Funções/Parâmetros : {sample_hits}\n"
                f"      ↳ Contramedida            : {ui.green(cm_desc)} [{ui.cyan(mod_label)} {m['flag']}]"
            )
    if not static_found_any:
        ui.ok("Nenhum indicador estático explícito de técnica evasiva encontrado na tabela de imports/strings.")

    # ------------------------------------------------------------------
    # STEP 3: Adaptive Module Planner
    # ------------------------------------------------------------------
    ui.step(3, 6, "Planejador Adaptativo — Seleção de Módulos e Contramedidas")
    flags = forced_flags if forced_flags else triage["recommended_flags"]
    if not flags:
        flags = ["-ms", "-mt", "-mo"]
    plan_source = "override manual (--modules)" if forced_flags else "planejamento automático (Fase 1)"
    ui.ok(f"Modo de seleção: {plan_source} | Flags Fase 2: {ui.bold(' '.join(flags))}")
    for mod in ("Transp-Structural", "Transp-Temporal", "Overhead"):
        m = triage["modules"][mod]
        active = m["flag"] in flags
        badge = ui.green("ATIVADO ") if active else ui.dim("INATIVO ")
        print(f"      • {mod:18s} ({m['flag']}) : [{badge}] | técnicas evasivas={list(m['indicators'].keys())}", flush=True)

    # Select 32-bit vs 64-bit Pintool automatically based on Phase 1 PE arch
    active_dll = args.tomware_dll
    if triage.get("arch") == "x86":
        candidates = []
        if args.tomware_dll32:
            candidates.append(Path(args.tomware_dll32))
        dll64 = Path(args.tomware_dll)
        candidates.extend([
            dll64.parent / "TOMWare32.dll",
            dll64.parent.parent.parent / "x86" / "Release" / "TOMWare32.dll",
            dll64.parent.parent.parent / "Win32" / "Release" / "TOMWare.dll",
        ])
        found32 = next((str(c) for c in candidates if c.exists()), "")
        if found32:
            active_dll = found32
            ui.ok(f"Binário 32-bit (x86) detectado -> Pintool 32-bit selecionado automaticamente: {active_dll}")
        else:
            ui.err(
                "Binário 32-bit (x86) detectado, mas TOMWare32.dll não foi encontrada.",
                "Informe --tomware-dll32 <caminho> ou compile Release|Win32."
            )
            return 4

    # ------------------------------------------------------------------
    # STEP 4: Phase 2 — Round 1 (Pin ONLY Baseline)
    # ------------------------------------------------------------------
    ui.step(4, 6, f"Fase 2 (Rodada 1/2) — Baseline Intel Pin ({triage.get('arch', 'x64')}) SEM Contramedidas")
    print("================ [PHASE 2: DYNAMIC A/B INTERCEPTION] ================", flush=True)
    round1_cmd = [args.pin, "-t", active_dll, "-q", "--", args.sample, *sample_args]
    track_dir = Path(args.track_workdir).resolve() if args.track_workdir.strip() else None
    r1 = run_cmd(round1_cmd, timeout_sec=args.timeout, track_workdir=track_dir)
    if r1["timed_out"]:
        ui.warn(f"Rodada 1 atingiu timeout ({args.timeout}s) | tempo={r1['elapsed_ms']}ms | mem_pico={r1['peak_mem_mb']}MB")
    elif r1["returncode"] == 0:
        ui.ok(f"Rodada 1 concluída | ExitCode=0 | tempo={r1['elapsed_ms']}ms | mem_pico={r1['peak_mem_mb']}MB")
    elif r1["returncode"] in (1,):
        # EvasiveMalwareSim uses exit 1 when gates fail — expected under Pin baseline.
        ui.warn(
            f"Rodada 1 ExitCode=1 (oracle gates falharam sob Pin — esperado) | "
            f"tempo={r1['elapsed_ms']}ms | mem_pico={r1['peak_mem_mb']}MB"
        )
    else:
        ui.err(
            f"Rodada 1 encerrada com ExitCode={r1['returncode']} | tempo={r1['elapsed_ms']}ms | mem_pico={r1['peak_mem_mb']}MB",
            r1["error"] or r1["stderr"],
        )
    for line in r1["stdout"].strip().splitlines():
        print(f"    | {line}", flush=True)

    # ------------------------------------------------------------------
    # STEP 5: Phase 2 — Round 2 (Pin + TOMWare.M with Selected Modules)
    # ------------------------------------------------------------------
    smc_strict_enabled = (
        args.smc_strict == "on"
        or (args.smc_strict == "auto" and bool(triage.get("is_packed_or_obfuscated")))
    )
    pin_prefix = ["-smc_strict"] if smc_strict_enabled else []
    smc_note = " | -smc_strict" if smc_strict_enabled else ""
    ui.step(5, 6, f"Fase 2 (Rodada 2/2) — Intel Pin + TOMWare.M ({triage.get('arch', 'x64')} | {' '.join(flags)} -mc{smc_note})")
    events_path = out_dir / f"{tag}_phase2_events.json"
    round2_cmd = [
        args.pin, *pin_prefix, "-t", active_dll, *flags, "-mc", "-mcf", str(events_path), "-q",
        "--", args.sample, *sample_args,
    ]
    r2 = run_cmd(round2_cmd, timeout_sec=args.timeout, track_workdir=track_dir)
    if r2["timed_out"]:
        ui.warn(f"Rodada 2 atingiu timeout ({args.timeout}s) | tempo={r2['elapsed_ms']}ms | mem_pico={r2['peak_mem_mb']}MB")
    elif r2["returncode"] == 0:
        ui.ok(f"Rodada 2 concluída | ExitCode=0 | tempo={r2['elapsed_ms']}ms | mem_pico={r2['peak_mem_mb']}MB")
    else:
        ui.err(f"Rodada 2 encerrada com ExitCode={r2['returncode']} | tempo={r2['elapsed_ms']}ms | mem_pico={r2['peak_mem_mb']}MB", r2["error"] or r2["stderr"])
    for line in r2["stdout"].strip().splitlines():
        print(f"    | {line}", flush=True)

    # Oracle gate triage (FAILED_GATES / DETECTED_BY) — Pin vs TOMWare by channel
    oracle_r1 = parse_oracle_stdout(r1.get("stdout", ""))
    oracle_r2 = parse_oracle_stdout(r2.get("stdout", ""))
    gate_triage = compare_oracle_gates(oracle_r1, oracle_r2)
    if not gate_triage.get("parse_ok"):
        ui.err(
            "GATE TRIAGE invalido — stdout sem PROFILE=/PAYLOAD_EXECUTED= (nao assumir all_cleared)",
            f"r1_parse={oracle_r1.get('parse_ok')} r2_parse={oracle_r2.get('parse_ok')}",
        )
    elif oracle_r1["failed_gates"] or oracle_r2["failed_gates"] or oracle_r1["profile"] or oracle_r2["profile"]:
        ui._safe_print(f"\n  {ui.cyan('[GATE TRIAGE: Pin Nativo vs TOMWare.M]')}")
        prof = oracle_r2.get("profile") or oracle_r1.get("profile") or "?"
        ui._safe_print(
            f"    • Profile          : {prof}\n"
            f"    • Pin FAILED_GATES : {oracle_r1['failed_gate_count']} | payload={oracle_r1['payload_executed']}\n"
            f"    • TOMWare FAILED   : {oracle_r2['failed_gate_count']} | payload={oracle_r2['payload_executed']}"
        )
        if gate_triage["cleared_by_tomware"]:
            ui.ok(f"Gates limpos pela politica ({len(gate_triage['cleared_by_tomware'])}):")
            for item in gate_triage["cleared_by_tomware"]:
                ui._safe_print(
                    f"      {ui.green('✓')} {item['gate']}  "
                    f"[{item['channel']}] → {item['countermeasure']} ({item['module_flags']})"
                )
        if gate_triage["remaining_after_tomware"]:
            ui.warn(f"Gates ainda falhando sob TOMWare ({len(gate_triage['remaining_after_tomware'])}):")
            for item in gate_triage["remaining_after_tomware"]:
                ui._safe_print(
                    f"      {ui.yellow('!')} {item['gate']}  "
                    f"[{item['channel']}] → esperado: {item['countermeasure']} ({item['module_flags']})"
                )
        elif gate_triage["all_cleared"]:
            ui.ok("Todos os gates limpos — PAYLOAD_EXECUTED=true sob TOMWare.M")
        if gate_triage["introduced_under_tomware"]:
            ui.warn("Gates novos sob TOMWare (nao presentes no Pin nativo):")
            for item in gate_triage["introduced_under_tomware"]:
                ui._safe_print(f"      {ui.yellow('!')} {item['gate']}  [{item['channel']}]")

    # Overhead comparison (Pin Baseline vs TOMWare.M)
    t_delta = round(r2["elapsed_ms"] - r1["elapsed_ms"], 1)
    t_ratio = round(r2["elapsed_ms"] / r1["elapsed_ms"], 2) if r1["elapsed_ms"] > 0 else 0.0
    m_delta = round(r2["peak_mem_mb"] - r1["peak_mem_mb"], 2)
    ui._safe_print(
        f"\n  {ui.cyan('[OVERHEAD REAL: Pin Nativo vs TOMWare.M]')}\n"
        f"    • Tempo   : Pin={r1['elapsed_ms']}ms | TOMWare.M={r2['elapsed_ms']}ms | Delta={t_delta:+.1f}ms ({t_ratio}x)\n"
        f"    • Memória : Pin={r1['peak_mem_mb']}MB | TOMWare.M={r2['peak_mem_mb']}MB | Delta={m_delta:+.2f}MB\n"
        f"    • Nota    : wall-clock do lab (nao e o relogio virtual -mo visto pela amostra)"
    )

    # ------------------------------------------------------------------
    # STEP 6: Runtime Evasion Breakdown, Correlation & Final Verdict
    # ------------------------------------------------------------------
    ui.step(6, 6, "Telemetria Dinâmica, Contramedidas Acionadas e Veredito Final")
    events: Dict[str, Any] = {}
    module_summary: Dict[str, Any] = {}
    if events_path.exists():
        try:
            events = json.loads(events_path.read_text(encoding="utf-8"))
            module_summary = summarize_telemetry_by_module(events)
            ui.ok(f"Telemetria Schema v2 carregada: {events_path}")
        except Exception as exc:
            ui.err("Erro ao ler JSON de telemetria da Fase 2", str(exc))
    else:
        ui.err(f"Arquivo de telemetria não foi gerado: {events_path}")

    print("\n================ [HYBRID SUMMARY BY MODULE] ================", flush=True)
    runtime_evasions = 0
    for mod in ("Transp-Structural", "Transp-Temporal", "Overhead"):
        ms = module_summary.get(mod, {})
        print(
            f"  - {mod:18s}: intercepted={ms.get('total_intercepted', 0):5d} | "
            f"mitigated={ms.get('total_mitigated', 0):5d} | "
            f"target_calls={ms.get('total_target_calls', 0):3d} | "
            f"tecnicas_evasivas={list(ms.get('active_leaves', {}).keys())}",
            flush=True,
        )
        for leaf_key, stats in ms.get("active_leaves", {}).items():
            tgt = int(stats.get("target_calls", 0))
            sys_n = int(stats.get("system_calls", 0))
            mit = int(stats.get("mitigated", 0))
            dsys = int(stats.get("direct_syscalls", 0))
            if tgt > 0 or dsys > 0:
                runtime_evasions += 1
                human, mod_label, cm_desc, mitre = TAXONOMY_CATALOG.get(
                    leaf_key, (leaf_key, mod, mod, "TA0005")
                )
                ui.warn(
                    f"[DINÂMICA] Técnica Confirmada no Alvo: {ui.bold(human)} ({leaf_key} | {mitre})\n"
                    f"      ↳ Contramedida : {ui.green(cm_desc)} [{mod_label}]\n"
                    f"      ↳ Métricas     : alvo={tgt} | ruído_SO={sys_n} | mitigadas={mit} | direct_syscalls={dsys}"
                )

    signal_tiers = classify_evasion_signal_tiers(module_summary)
    verdict = events.get("evasion_verdict", {})
    if verdict.get("evasion_detected"):
        ui.warn(
            f"VEREDITO FINAL: {ui.bold('EVASÃO DETECTADA E CONTIDA')} | "
            f"confiança={signal_tiers['confidence']} "
            f"(TierA={len(signal_tiers['tier_a_high_signal'])} TierB={len(signal_tiers['tier_b_dual_use'])}) | "
            f"técnicas_alvo={verdict.get('distinct_target_techniques', 0)} | "
            f"chamadas_alvo={verdict.get('total_target_evasion_calls', 0)} | "
            f"ruído_SO_filtrado={verdict.get('total_system_noise_calls', 0)}"
        )
    elif events:
        ui.ok(
            f"VEREDITO FINAL: {ui.green('NENHUMA EVASÃO DO ALVO (COMPORTAMENTO BENIGNO / 0% FP)')} | "
            f"ruído_SO_filtrado={verdict.get('total_system_noise_calls', 0)}"
        )

    r1_traj = classify_trajectory(r1)
    r2_traj = classify_trajectory(r2)
    skew_active = any(f in ("-mo", "-da", "-do") for f in flags)
    recovery_chain = evaluate_recovery_chain(r1, r2, oracle_r1, oracle_r2, verdict)

    lifecycle = {
        "round1_started": r1["returncode"] != -1 or bool(r1.get("stdout")),
        "round2_started": r2["returncode"] != -1 or bool(r2.get("stdout")) or events_path.exists(),
        "round1_trajectory": r1_traj,
        "round2_trajectory": r2_traj,
        "round2_completed_clean": (not r2["timed_out"]) and r2["returncode"] in (0, 1),
        "wall_slowdown_ratio": t_ratio,
        "smc_strict_enabled": smc_strict_enabled,
        "timeout_budget_s": args.timeout,
        "timeout_warning": (
            r2["timed_out"]
            or r2["elapsed_ms"] >= args.timeout * 800.0
            or (t_ratio >= 3.0 and r2["elapsed_ms"] >= 5000.0)
        ),
        "trajectory_note": (
            "stalled_timeout_under_skew_mask_verify_wait_behavior"
            if (r2["timed_out"] and skew_active)
            else None
        ),
        "ram_drop_warning": (
            "lower_peak_ram_reflects_stalled_or_altered_trajectory_not_efficiency"
            if (m_delta < 0 and r2_traj in ("stalled_timeout", "crashed_exception"))
            else None
        ),
    }

    skew = events.get("skew_mask", {}) if isinstance(events, dict) else {}
    if skew:
        ui._safe_print(
            f"\n  {ui.cyan('[CALIBRACAO JIT / -mo (telemetria da DLL)]')}\n"
            f"    • jit_ns_per_ins          = {skew.get('jit_ns_per_ins', 'n/a')}\n"
            f"    • qpc_freq_hz             = {skew.get('qpc_freq_hz', 'n/a')}\n"
            f"    • traces_compiled         = {skew.get('traces_compiled', 'n/a')}\n"
            f"    • jit_calibration_samples = {skew.get('jit_calibration_samples', 'n/a')}\n"
            f"    • jit_compile_ticks_total = {skew.get('jit_compile_ticks_total', 'n/a')}\n"
            f"    • rdtsc_virtualized       = {skew.get('rdtsc_virtualized', 'n/a')}"
        )

    report = {
        "schema_version": "2.2",
        "sample": args.sample,
        "sample_args": args.sample_args,
        "phase1_static_triage": triage,
        "phase2_selected_flags": flags,
        "phase2_pin_prefix": pin_prefix,
        "phase2_round1_pin_only": {
            "returncode": r1["returncode"],
            "timed_out": r1["timed_out"],
            "elapsed_ms": r1["elapsed_ms"],
            "peak_mem_mb": r1.get("peak_mem_mb", 0.0),
            "live_children_at_timeout": r1.get("live_children_at_timeout", []),
            "new_files": r1.get("new_files", []),
            "oracle": oracle_r1,
        },
        "phase2_round2_tomware": {
            "returncode": r2["returncode"],
            "timed_out": r2["timed_out"],
            "elapsed_ms": r2["elapsed_ms"],
            "peak_mem_mb": r2.get("peak_mem_mb", 0.0),
            "live_children_at_timeout": r2.get("live_children_at_timeout", []),
            "new_files": r2.get("new_files", []),
            "oracle": oracle_r2,
        },
        "oracle_gate_triage": gate_triage,
        "recovery_chain": recovery_chain,
        "run_lifecycle": lifecycle,
        "overhead_wall_clock": {
            "pin_ms": r1["elapsed_ms"],
            "tomware_ms": r2["elapsed_ms"],
            "delta_ms": t_delta,
            "ratio": t_ratio,
            "pin_peak_mem_mb": r1.get("peak_mem_mb", 0.0),
            "tomware_peak_mem_mb": r2.get("peak_mem_mb", 0.0),
            "mem_delta_mb": m_delta,
            "note": "wall-clock do laboratorio; relogio virtual da amostra esta em -mo / skew_mask",
        },
        "skew_mask_calibration": skew,
        "phase2_module_actions": module_summary,
        "signal_confidence": signal_tiers,
        "evasion_verdict": verdict,
    }
    report_path = out_dir / f"{tag}_hybrid_report.json"
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    ui.ok(f"Relatório híbrido salvo em: {report_path}")
    print("  Evasion Verdict:", json.dumps(report["evasion_verdict"]), flush=True)

    # Non-zero exit on infra / invalid triage — oracle gate fail (exit 1) on R1 is OK.
    if r1["timed_out"] or r2["timed_out"]:
        ui.err("Harness: timeout em Round 1 ou Round 2")
        return 10
    if r1["returncode"] not in (0, 1) or r2["returncode"] not in (0, 1):
        ui.err(
            "Harness: ExitCode inesperado (infra/Pin)",
            f"r1={r1['returncode']} r2={r2['returncode']}",
        )
        return 11
    if not gate_triage.get("parse_ok"):
        ui.err("Harness: oracle stdout nao parseavel (PROFILE/PAYLOAD ausentes)")
        return 12
    if not events_path.exists():
        ui.err("Harness: telemetria -mcf ausente apos Round 2")
        return 13
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
