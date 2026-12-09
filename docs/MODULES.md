# Modules and knobs

## v2 orthogonal modules (preferred entry)

| Knob | Name | Leaves | Primary sources |
|------|------|--------|-----------------|
| `-ms` | Transp-Structural | 11 structural | `AntiDebugMask`, `SanitizePinEnvVars`, `ProcessEnumMask`, `InstMemcmpMask` |
| `-mt` | Transp-Temporal | 4 temporal | traps / handle-count / Shadow Page Table (NX/DEP + PAGE_GUARD) / RAM floors |
| `-mo` | Overhead | 4 overhead | `SkewMask` (RDTSC/JIT, CPU time, exec/sleep, LoadLibrary) |
| `-da` | Defend-all | 19 | enables `-ms`+`-mt`+`-mo` semantics |

Orchestrator module names: `Transp-Structural`, `Transp-Temporal`, `Overhead` → flags `-ms`, `-mt`, `-mo`.

## Anti-VM (distributed — no 4th module)

Under **`-ms`** (Transp-Structural):

| Channel | Mechanism | Location |
|---------|-----------|----------|
| CPUID | Clear HV bit (leaf 1); zero HV vendor leaves `0x40000000..F` | `AntiDebugMask.cpp` |
| RDMSR | Zero hypervisor MSR range `0x40000000..0x400000FF` (if reached) | `AntiDebugMask.cpp` |
| Registry / guest drivers / windows | Hide VM tools keys, drivers, tray windows | `ProcessEnumMask.cpp` + `DbiArtifactRegistry` |
| SMBIOS / firmware | Scrub VM markers in `GetSystemFirmwareTable('RSMB')` | `ProcessEnumMask.cpp` |
| MAC OUI | Scrub guest NIC OUIs via `GetAdaptersInfo` + `GetAdaptersAddresses` | `ProcessEnumMask.cpp` + `DbiArtifactRegistry` |
| Anti-Debug syscalls | `NtQueryInformationProcess`, `NtSetInformationThread(0x11)`, `NtCreateThreadEx(0x04)`, `NtQueryObject(DebugObject)`, `NtClose(invalid)`, `NtGetContextThread`, `NtSetContextThread(DR)` | `AntiDebugMask.cpp` + `SyscallDispatcher` |
| Direct KUSER reads | Target-origin reads to `0x7FFE02D4` (`KdDebuggerEnabled`) masked; timing offsets (`+0x008/+0x014/+0x320`) observed (Phase A, SkewMask-safe) | `AntiDebugMask.cpp` |
| Syscall provenance | Direct (`ip` outside `ntdll`) + indirect (`SysWhispers3`/`Tartarus` mismatched `ntdll` stub SSN) attribution | `CallerAttribution.cpp` + `SyscallDispatcher` |

Sandbox hardware floors (low RAM / CPU count) live under **`-mt`** / `SkewMask`, not a separate anti-VM module.

**Deferred:** WMI / COM (`IWbem*`); Timing-HV as hard oracle gate (confounded with Pin JIT — measure via `-mo` wall-clock instead).

## Legacy v1 knobs (ablation)

| Knob | Countermeasure |
|------|----------------|
| `-dd` | AntiDebugMask |
| `-de` | SanitizePinEnvVars |
| `-dp` | ProcessEnumMask |
| `-dm` | InstMemcmpMask (+ `-sf` signatures) |
| `-do` | SkewMask |

## Aux knobs

| Knob | Meaning |
|------|---------|
| `-sf PATH` | Extra memcmp signatures (default `config/signatures.txt`) |
| `-q` | Quiet logs |
| `-mc` / `-mcf FILE` | Taxonomy telemetry JSON (schema v2) |
| `-gdb` | Simulate PEB debug indicators (pair with `-dd`) |
| `-go` | Artificial overhead (demos only) |
| `-me N` | Exception cap (`0` = unlimited) |

## Taxonomy catalog

19 leaves ↔ module ↔ MITRE strings: `TAXONOMY_CATALOG` in `framework/tomware_orchestrator.py`. Oracle gate → channel map: `GATE_CHANNEL_MAP` in the same file.
