#!/usr/bin/env python3
"""
TOMWare.M — Phase 1: Static Triage & Taxonomy Module Selector

Safely inspects a Windows PE binary (or password-protected ZIP in memory without
writing malware to disk) and maps static indicators to the 3 TOMWare taxonomy
modules:
  - Module 1: Transp-Structural (-ms)
  - Module 2: Transp-Temporal   (-mt)
  - Module 3: Overhead          (-mo)

Outputs a JSON triage plan specifying which modules should be activated in
Phase 2 (Dynamic Interception).
"""

from __future__ import annotations

import argparse
import json
import math
import os
import struct
import subprocess
import sys
from typing import Any, Dict, List


MODULE_SIGNATURES: Dict[str, Dict[str, List[bytes]]] = {
    "Transp-Structural": {
        "Debug Flag": [
            b"IsDebuggerPresent",
            b"CheckRemoteDebuggerPresent",
            b"NtQueryInformationProcess",
            b"OutputDebugString",
            b"NtSetInformationThread",
            b"GetThreadContext",
            b"NtGetContextThread",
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
            b"RegOpenKeyEx",
            b"NtOpenKey",
            b"NtCreateFile",
            b"FindWindow",
            b"VMware",
            b"VBoxGuest",
            b"vmmouse",
            b"CPUID",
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


def analyze_pe_bytes(data: bytes, sample_name: str) -> Dict[str, Any]:
    ent = round(shannon_entropy(data), 2)
    result: Dict[str, Any] = {
        "sample": sample_name,
        "size_bytes": len(data),
        "entropy": ent,
        "is_pe": False,
        "arch": "unknown",
        "is_packed_or_obfuscated": False,
        "sections": [],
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
    opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    sec_off = pe_off + 24 + opt_size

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
    for i in range(num_sec):
        off = sec_off + i * 40
        if off + 40 > len(data):
            break
        s = data[off : off + 40]
        sname = s[:8].rstrip(b"\x00").decode("latin1", "replace")
        _, _, rsize, rptr = struct.unpack_from("<IIII", s, 8)
        sent = round(shannon_entropy(data[rptr : rptr + rsize]), 2) if rsize > 0 else 0.0
        result["sections"].append({"name": sname, "entropy": sent, "raw_size": rsize})
        low_name = sname.lower()
        if any(h in low_name for h in PACKER_SECTION_HINTS):
            packer_section_hit = True
        for hint, pname in packer_section_map:
            if hint in low_name and pname not in packers_detected:
                packers_detected.append(pname)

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
            hits = [p.decode() for p in patterns if p in data or p.lower() in data_lower]
            if hits:
                result["modules"][mod_name]["indicators"][leaf_name] = hits
                result["modules"][mod_name]["recommended"] = True
                total_hits += len(hits)

    # High entropy or known packer sections with few/no static imports -> preventive full protection
    if ent >= 7.2 or packer_section_hit or total_hits == 0:
        result["is_packed_or_obfuscated"] = True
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
