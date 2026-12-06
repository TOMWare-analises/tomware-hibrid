# Related work (summary)

Short positioning. No experimental bake-off numbers invented here.

## pinVMShield

Pin-oriented anti-VM / transparency ideas used as **parity reference** for structural spoofing inside TOMWare:

- CPUID hypervisor bit / vendor leaves → `AntiDebugMask` under `-ms`  
- Registry / guest drivers / firmware-table scrub → `ProcessEnumMask` under `-ms`  
- Sandbox HW floors → `SkewMask` under `-mt`

TOMWare folds these into the existing three modules (**no 4th anti-VM module**).

## Park & Park (2024)

Timing / loading / compiling / TLS / RAM-style algorithms exercised by:

- `experiment/apps/src/EvasiveMalwareSim` profile `park2024_suite`  
- Temporal / overhead leaves in the 19-leaf taxonomy  
- FPU IP rewrite (Alg. 8) under `-mt` in `AntiDebugMask.cpp`

Use as oracle stimulus and related-work framing — not as a claim that every Park algorithm is independently mitigated.

## Arancino — BLOQUEIO (no bake-off)

Documented block: [`experiment/results/oracles/arancino/BLOQUEIO.md`](../experiment/results/oracles/arancino/BLOQUEIO.md).

| Factor | Why bake-off is invalid here |
|--------|------------------------------|
| Pin generation | Arancino targets **Pin 2.14** / VS2010; this tree uses **Pin 3.28** |
| ISA | Arancino is **32-bit**; Access campaign corpus is **100% x64** |
| Protocol | Different arms / collector; Arancino is an unpacker stack, not `-ms`/`-mt`/`-mo` |
| Environment | Different OS / corpus confounders |

**Do not** claim TOMWare superiority vs Arancino (or COBAI / Peekaboo). Manuscript stance: architectural table only; *no direct experimental comparison*.
