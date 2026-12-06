# Architecture

Three layers. The pintool is a **policy layer** on the Pin motor — not a second DBI engine.

```text
  Sample PE (x64 / x86)
           │
           ▼
  ┌─────────────────────┐
  │  Intel Pin 3.28     │  ← motor (JIT, IMG/RTN/INS, syscalls)
  │  pin.exe + Pin CRT  │
  └─────────┬───────────┘
            │ loads
            ▼
  ┌─────────────────────┐
  │  TOMWare.dll /      │  ← policy: hide / pass / record
  │  TOMWare32.dll      │     knobs -ms / -mt / -mo / -da
  └─────────┬───────────┘
            │ driven by
            ▼
  ┌─────────────────────┐
  │  tomware_orchestrator│ ← static triage → A/B Pin vs Pin+policy
  │  (+ static_triage)  │
  └─────────────────────┘
```

## Motor (Pin)

Unpacks under `pin/`. Instruments the target; TOMWare registers image/instruction/syscall callbacks. Pin version for this tree: **3.28.98749** MSVC Windows.

## Policy DLL (TOMWare.M)

Sources under `TOMWare/`. `Instrumentation.cpp` parses knobs and wires countermeasures:

| v2 knob | Module | Role |
|---------|--------|------|
| `-ms` | Transp-Structural | 11 structural leaves + Anti-VM surfaces (CPUID, reg, SMBIOS, MAC OUI) |
| `-mt` | Transp-Temporal | 4 temporal leaves (traps, handles, PAGE_GUARD, RAM floors) |
| `-mo` | Overhead | 4 timing/JIT/CPU/load leaves (`SkewMask`) |
| `-da` | all three | Structural + Temporal + Overhead |

Legacy v1 knobs (`-dd`/`-de`/`-dp`/`-dm`/`-do`) remain for paired ablation; do not mix v1/v2 in the same table without a legend.

**No 4th anti-VM module.** Anti-VM checks are folded into `-ms` (and sandbox HW floors into `-mt` where applicable). WMI stays deferred.

Shared core (always observing when the DLL loads): `DbiArtifactRegistry`, `CallerAttribution`, `SyscallDispatcher`, optional `ModuleCounters` (`-mc` / `-mcf`).

## Orchestrator

`framework/tomware_orchestrator.py`:

1. Phase 1 — static PE triage → recommended `-ms`/`-mt`/`-mo`  
2. Phase 2 Round 1 — Pin + DLL, modules off  
3. Phase 2 Round 2 — Pin + selected modules + `-mc`  
4. Gate triage, wall-clock overhead, `*_hybrid_report.json`

Auto-selects `TOMWare32.dll` when Phase 1 reports `arch=x86`.

## Protocol sketch (A/B)

| Round | What | Record |
|-------|------|--------|
| 1 | Pin native (policy off) | exit, time, mem, oracle gates |
| 2 | Pin + policy | same + telemetry JSON |

Death cause: evasion vs AV/AMSI vs timeout — annotate; do not fold AMSI into the 19-leaf anti-DBI score ([SECURITY.md](SECURITY.md)).
