#!/usr/bin/env python3
"""
TOMWare.M — Phase 1: Static Triage & Taxonomy Module Selector

Safely inspects a Windows PE binary (or password-protected ZIP in memory without
writing malware to disk) and maps static indicators — real PE Import Table (IAT),
TLS callbacks (Park & Park 2024 Alg. 22), per-section entropy/RWX, Heaven's Gate
hints (Janus SURE 2026), and string markers — to the 3 TOMWare taxonomy modules:
  - Module 1: Transp-Structural (-ms)
  - Module 2: Transp-Temporal   (-mt)
  - Module 3: Overhead          (-mo)

Outputs a JSON triage plan specifying which modules should be activated in
Phase 2 (Dynamic Interception). Pure Python stdlib (no external deps).
"""

from __future__ import annotations

import argparse
import json
import math
import os
import struct
import subprocess
from typing import Any, Dict, List, Optional, Tuple


MODULE_SIGNATURES: Dict[str, Dict[str, List[bytes]]] = {
    "Transp-Structural": {
        "Debug Flag": [
            b"IsDebuggerPresent",
            b"CheckRemoteDebuggerPresent",
            b"NtQueryInformationProcess",
            b"OutputDebugString",
            b"NtSetInformationThread",
            b"NtCreateThreadEx",
            b"NtQueryObject",
            b"NtClose",
            b"GetThreadContext",
            b"NtGetContextThread",
            b"NtSetContextThread",
        ],
        "Environment Variables": [
            b"GetEnvironmentStrings",
            b"GetEnvironmentVariable",
            b"PIN_CRT_TZDATA",
            b"PIN_APP_LD_LIBRARY_PATH",
        ],
        "Command-Line Arguments": [b"GetCommandLine"],
        "Process Handles / Parent Process": [
            b"CreateToolhelp32Snapshot",
            b"Process32First",
            b"Module32First",
            b"NtQuerySystemInformation",
            b"EnumProcesses",
            b"OpenProcess",
            b"GetModuleFileName",
        ],
        "Cache Signature / Code Patterns / DBI Fingerprints": [
            b"VirtualQuery",
            b"NtQueryVirtualMemory",
            b"pin.exe",
            b"pinvm.dll",
            b"pinipc",
            b"DynamoRIO",
            b"frida",
            b"valgrind",
            b"GetSystemFirmwareTable",
            b"EnumSystemFirmwareTables",
            b"GetAdaptersInfo",
            b"GetAdaptersAddresses",
            b"RegOpenKeyEx",
            b"NtOpenKey",
            b"NtCreateFile",
            b"FindWindow",
            b"VMware",
            b"VBoxGuest",
            b"vmmouse",
            b"CPUID",
            b"KUSER_SHARED_DATA",
        ],
        "Thread Local Storage": [b"TlsAlloc", b"TlsGetValue"],
    },
    "Transp-Temporal": {
        "Unsupported Behaviors": [
            b"SetUnhandledExceptionFilter",
            b"AddVectoredExceptionHandler",
        ],
        "Maximum Handles": [b"GetProcessHandleCount"],
        "Memory Page Guard": [b"VirtualProtect", b"NtProtectVirtualMemory"],
        "RAM Usage": [b"GetProcessMemoryInfo", b"K32GetProcessMemoryInfo", b"GlobalMemoryStatusEx"],
    },
    "Overhead": {
        "Compiling Time / Execution Time": [
            b"QueryPerformanceCounter",
            b"NtQueryPerformanceCounter",
            b"NtQuerySystemTime",
            b"GetTickCount",
            b"GetTickCount64",
            b"GetSystemTimeAsFileTime",
            b"SleepEx",
            b"NtDelayExecution",
            b"timeGetTime",
        ],
        "CPU Time": [b"GetProcessTimes", b"GetThreadTimes", b"QueryThreadCycleTime"],
        "Loading Time": [b"LoadLibraryA", b"LoadLibraryW", b"LoadLibraryEx"],
    },
}

MODULE_FLAGS = {
    "Transp-Structural": "-ms",
    "Transp-Temporal": "-mt",
    "Overhead": "-mo",
}

MITRE_TA0005_MAP = {
    "Transp-Structural": [
        "T1622 (Debugger Evasion)",
        "T1497.001 (System Checks)",
        "T1057 (Process Discovery)",
        "T1106 (Native API / Direct Syscalls)",
    ],
    "Transp-Temporal": [
        "T1497.001 (System Checks — Handles / RAM)",
        "T1622 (Debugger Evasion — PAGE_GUARD / SEH)",
    ],
    "Overhead": [
        "T1497.003 (Time Based Evasion — RDTSC / QPC / Sleep / LoadLibrary)",
    ],
}

PACKER_SECTION_HINTS = (".vmp", ".upx", "upx0", "upx1", ".themida", ".aspack", ".enigma")

IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_WRITE = 0x80000000


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


def read_sample_bytes(path: str, zip_password: str | None = None) -> bytes:
    if path.lower().endswith(".zip"):
        pwd = zip_password or "infected"
        proc = subprocess.run(
            ["bsdtar", "--passphrase", pwd, "-xOf", path],
            capture_output=True,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout:
            raise RuntimeError(f"Failed to stream ZIP {path}: {proc.stderr.decode('latin1', 'replace')}")
        return proc.stdout
    with open(path, "rb") as f:
        return f.read()


def _rva_to_offset(rva: int, sections: List[Dict[str, Any]]) -> Optional[int]:
    if rva <= 0:
        return None
    for s in sections:
        va = s["virtual_address"]
        span = max(s["virtual_size"], s["raw_size"])
        if va <= rva < va + span:
            off = s["raw_ptr"] + (rva - va)
            if off < s["raw_ptr"] + s["raw_size"]:
                return off
    return None


def _read_cstr(data: bytes, off: int, max_len: int = 256) -> str:
    if off < 0 or off >= len(data):
        return ""
    end = data.find(b"\x00", off, min(len(data), off + max_len))
    if end == -1:
        end = min(len(data), off + max_len)
    return data[off:end].decode("latin1", "replace")


def _parse_imports(
    data: bytes,
    imp_rva: int,
    is_pe32_plus: bool,
    sections: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    off = _rva_to_offset(imp_rva, sections)
    if off is None:
        return []
    out: List[Dict[str, Any]] = []
    entry_size = 8 if is_pe32_plus else 4
    ord_mask = (1 << 63) if is_pe32_plus else (1 << 31)
    fmt = "<Q" if is_pe32_plus else "<I"

    for idx in range(256):
        desc_off = off + idx * 20
        if desc_off + 20 > len(data):
            break
        ilt_rva, _ts, _fwd, name_rva, iat_rva = struct.unpack_from("<IIIII", data, desc_off)
        if ilt_rva == 0 and name_rva == 0 and iat_rva == 0:
            break
        name_off = _rva_to_offset(name_rva, sections)
        dll_name = _read_cstr(data, name_off) if name_off is not None else ""
        thunk_rva = ilt_rva or iat_rva
        thunk_off = _rva_to_offset(thunk_rva, sections)
        funcs: List[str] = []
        if thunk_off is not None:
            for j in range(1024):
                t_off = thunk_off + j * entry_size
                if t_off + entry_size > len(data):
                    break
                val = struct.unpack_from(fmt, data, t_off)[0]
                if val == 0:
                    break
                if val & ord_mask:
                    funcs.append(f"Ordinal#{val & 0xFFFF}")
                else:
                    fn_off = _rva_to_offset(int(val & 0x7FFFFFFF), sections)
                    if fn_off is not None and fn_off + 2 < len(data):
                        fn = _read_cstr(data, fn_off + 2)
                        if fn:
                            funcs.append(fn)
        if dll_name or funcs:
            out.append({"dll": dll_name, "functions": funcs})
    return out


def _parse_tls_directory(
    data: bytes,
    tls_rva: int,
    image_base: int,
    is_pe32_plus: bool,
    sections: List[Dict[str, Any]],
) -> Dict[str, Any]:
    if tls_rva == 0:
        return {"present": False, "callback_count": 0}
    off = _rva_to_offset(tls_rva, sections)
    if off is None:
        return {"present": True, "callback_count": 0}
    cb_ptr_off = off + (24 if is_pe32_plus else 12)
    ptr_size = 8 if is_pe32_plus else 4
    fmt = "<Q" if is_pe32_plus else "<I"
    if cb_ptr_off + ptr_size > len(data):
        return {"present": True, "callback_count": 0}
    cb_va = struct.unpack_from(fmt, data, cb_ptr_off)[0]
    if cb_va <= image_base:
        return {"present": True, "callback_count": 0}
    cb_off = _rva_to_offset(int(cb_va - image_base), sections)
    if cb_off is None:
        return {"present": True, "callback_count": 0}
    count = 0
    for j in range(64):
        pos = cb_off + j * ptr_size
        if pos + ptr_size > len(data):
            break
        val = struct.unpack_from(fmt, data, pos)[0]
        if val == 0:
            break
        count += 1
    return {"present": True, "callback_count": count}


def _detect_heavens_gate_hint(data: bytes, arch: str, sections: List[Dict[str, Any]]) -> bool:
    """Static pre-check for x86 -> x64 WoW64 Heaven's Gate (CS=0x33 far jmp / retf).

    Ref: Park & Park (2024) Alg. 21; Janus (SURE 2026). Pin terminates on FAR RET,
    so surfacing this hint in Phase 1 prevents misdiagnosing a WoW64 transition as an
    unrelated Pin crash.
    """
    if arch != "x86":
        return False
    for s in sections:
        if not s.get("executable") or s.get("raw_size", 0) == 0:
            continue
        blob = data[s["raw_ptr"] : s["raw_ptr"] + s["raw_size"]]
        # Pattern 1: ea <imm32> 33 00  (jmp far 0x0033:target)
        idx = 0
        while True:
            idx = blob.find(b"\x33\x00", idx)
            if idx == -1:
                break
            if idx >= 5 and blob[idx - 5] == 0xEA:
                return True
            idx += 2
        # Pattern 2: 6a 33 ... cb  (push 0x33; ...; retf within 16 bytes)
        idx = 0
        while True:
            idx = blob.find(b"\x6a\x33", idx)
            if idx == -1:
                break
            if b"\xcb" in blob[idx + 2 : idx + 18]:
                return True
            idx += 2
    return False


def analyze_pe_bytes(data: bytes, sample_name: str) -> Dict[str, Any]:
    ent = round(shannon_entropy(data), 2)
    result: Dict[str, Any] = {
        "sample": sample_name,
        "size_bytes": len(data),
        "entropy": ent,
        "max_section_entropy": 0.0,
        "is_pe": False,
        "arch": "unknown",
        "is_packed_or_obfuscated": False,
        "zero_static_hits_fallback": False,
        "heavens_gate_hint": False,
        "tls_directory": {"present": False, "callback_count": 0},
        "rwx_sections": [],
        "imports_summary": {"dll_count": 0, "function_count": 0},
        "sections": [],
        "packers_detected": [],
        "modules": {
            "Transp-Structural": {
                "recommended": False, "flag": "-ms",
                "mitre_ta0005": MITRE_TA0005_MAP["Transp-Structural"], "indicators": {},
            },
            "Transp-Temporal": {
                "recommended": False, "flag": "-mt",
                "mitre_ta0005": MITRE_TA0005_MAP["Transp-Temporal"], "indicators": {},
            },
            "Overhead": {
                "recommended": False, "flag": "-mo",
                "mitre_ta0005": MITRE_TA0005_MAP["Overhead"], "indicators": {},
            },
        },
        "recommended_flags": [],
    }

    if len(data) < 0x40 or data[:2] != b"MZ":
        return result

    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        return result

    result["is_pe"] = True
    machine, num_sec = struct.unpack_from("<HH", data, pe_off + 4)
    result["arch"] = {0x14C: "x86", 0x8664: "x64"}.get(machine, hex(machine))
    opt_off = pe_off + 24
    opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    sec_off = opt_off + opt_size

    is_pe32_plus = False
    image_base = 0
    imp_rva = 0
    tls_rva = 0
    if opt_size >= 2 and opt_off + 2 <= len(data):
        opt_magic = struct.unpack_from("<H", data, opt_off)[0]
        is_pe32_plus = opt_magic == 0x20B
        dd_rel = 112 if is_pe32_plus else 96
        if is_pe32_plus and opt_off + 32 <= len(data):
            image_base = struct.unpack_from("<Q", data, opt_off + 24)[0]
        elif (not is_pe32_plus) and opt_off + 32 <= len(data):
            image_base = struct.unpack_from("<I", data, opt_off + 28)[0]
        # Import Table = directory index 1; TLS Table = directory index 9
        if opt_size >= dd_rel + 16 and opt_off + dd_rel + 16 <= len(data):
            imp_rva = struct.unpack_from("<I", data, opt_off + dd_rel + 8)[0]
        if opt_size >= dd_rel + 80 and opt_off + dd_rel + 80 <= len(data):
            tls_rva = struct.unpack_from("<I", data, opt_off + dd_rel + 72)[0]

    packer_section_hit = False
    packers_detected: List[str] = []
    packer_section_map = [
        ("upx", "UPX"),
        ("vmp", "VMProtect"),
        ("themida", "Themida/WinLicense"),
        ("winlic", "Themida/WinLicense"),
        ("aspack", "ASPack"),
        ("adata", "ASPack"),
        ("mpress", "MPRESS"),
        ("pec", "PECompact"),
        ("enigma", "Enigma Protector"),
        ("obsidium", "Obsidium"),
        ("nsp", "NsPack"),
        ("petite", "Petite"),
        ("fsg", "FSG"),
    ]
    internal_sections: List[Dict[str, Any]] = []
    max_sec_ent = 0.0
    rwx_sections: List[str] = []

    for i in range(num_sec):
        off = sec_off + i * 40
        if off + 40 > len(data):
            break
        s = data[off : off + 40]
        sname = s[:8].rstrip(b"\x00").decode("latin1", "replace")
        vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", s, 8)
        chars = struct.unpack_from("<I", s, 36)[0]
        is_exec = bool(chars & IMAGE_SCN_MEM_EXECUTE)
        is_write = bool(chars & IMAGE_SCN_MEM_WRITE)
        is_rwx = is_exec and is_write
        sent = round(shannon_entropy(data[rptr : rptr + rsize]), 2) if rsize > 0 else 0.0
        if sent > max_sec_ent:
            max_sec_ent = sent
        if is_rwx:
            rwx_sections.append(sname)
        sec_rec = {
            "name": sname,
            "entropy": sent,
            "raw_size": rsize,
            "rwx": is_rwx,
        }
        result["sections"].append(sec_rec)
        internal_sections.append({
            "name": sname,
            "virtual_size": vsize,
            "virtual_address": vaddr,
            "raw_size": rsize,
            "raw_ptr": rptr,
            "executable": is_exec,
        })
        low_name = sname.lower()
        if any(h in low_name for h in PACKER_SECTION_HINTS):
            packer_section_hit = True
        for hint, pname in packer_section_map:
            if hint in low_name and pname not in packers_detected:
                packers_detected.append(pname)

    result["max_section_entropy"] = max_sec_ent
    result["rwx_sections"] = rwx_sections

    imports = _parse_imports(data, imp_rva, is_pe32_plus, internal_sections)
    imported_names_lower = {
        fn.lower() for entry in imports for fn in entry.get("functions", [])
    }
    result["imports_summary"] = {
        "dll_count": len(imports),
        "function_count": sum(len(e.get("functions", [])) for e in imports),
    }

    tls_info = _parse_tls_directory(data, tls_rva, image_base, is_pe32_plus, internal_sections)
    result["tls_directory"] = tls_info
    result["heavens_gate_hint"] = _detect_heavens_gate_hint(data, result["arch"], internal_sections)

    data_lower = data.lower()
    for sig, pname in (
        (b"upx!", "UPX"),
        (b"vmprotect", "VMProtect"),
        (b"themida", "Themida/WinLicense"),
        (b"aspack", "ASPack"),
        (b"pecompact", "PECompact"),
        (b"mpress", "MPRESS"),
        (b"enigma protector", "Enigma Protector"),
        (b"confuserex", "ConfuserEx"),
        (b"pyinstaller", "PyInstaller"),
    ):
        if sig in data_lower and pname not in packers_detected:
            packers_detected.append(pname)
    result["packers_detected"] = packers_detected

    total_hits = 0
    for mod_name, leaf_map in MODULE_SIGNATURES.items():
        for leaf_name, patterns in leaf_map.items():
            hits: List[str] = []
            for p in patterns:
                p_str = p.decode()
                p_low = p_str.lower()
                if p_low in imported_names_lower or p in data or p.lower() in data_lower:
                    hits.append(p_str)
            if hits:
                result["modules"][mod_name]["indicators"][leaf_name] = hits
                result["modules"][mod_name]["recommended"] = True
                total_hits += len(hits)

    # TLS callbacks present in PE header -> recommend Transp-Structural (Park Alg. 22)
    if tls_info.get("callback_count", 0) > 0:
        tls_ind = result["modules"]["Transp-Structural"]["indicators"].setdefault(
            "Thread Local Storage", []
        )
        tag = f"PE_TLS_Callbacks({tls_info['callback_count']})"
        if tag not in tls_ind:
            tls_ind.append(tag)
        result["modules"]["Transp-Structural"]["recommended"] = True
        total_hits += 1

    # Genuine packer/obfuscation evidence (not conflated with zero static hits on small benign PEs)
    genuine_packed = (
        ent >= 7.2
        or max_sec_ent >= 7.2
        or packer_section_hit
        or bool(packers_detected)
        or bool(rwx_sections)
    )
    if genuine_packed:
        result["is_packed_or_obfuscated"] = True
        for mod_name in ("Transp-Structural", "Transp-Temporal", "Overhead"):
            result["modules"][mod_name]["recommended"] = True
    elif total_hits == 0:
        result["zero_static_hits_fallback"] = True
        for mod_name in ("Transp-Structural", "Transp-Temporal", "Overhead"):
            result["modules"][mod_name]["recommended"] = True

    result["recommended_flags"] = [
        MODULE_FLAGS[m]
        for m in ("Transp-Structural", "Transp-Temporal", "Overhead")
        if result["modules"][m]["recommended"]
    ]
    return result


def main() -> int:
    ap = argparse.ArgumentParser(description="TOMWare.M Phase 1 — Static Triage")
    ap.add_argument("sample", help="Path to PE executable or password-protected .zip")
    ap.add_argument("--password", default="infected", help="ZIP password (default: infected)")
    ap.add_argument("--out", default="", help="Optional path to write JSON triage plan")
    args = ap.parse_args()

    data = read_sample_bytes(args.sample, args.password)
    plan = analyze_pe_bytes(data, os.path.basename(args.sample))

    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(plan, f, indent=2)

    print(json.dumps(plan, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
