# Related work (summary)

Short positioning across 2017–2026 DBI/evasion literature. No experimental bake-off numbers invented here.

## Direct DBI transparency references

| Study | Venue / Year | Key mechanism / finding | TOMWare.M positioning |
|---|---|---|---|
| Polino et al. (**Arancino**) | DIMVA 2017 | Pin 2.14 (x86) anti-DBI + `KUSER_SHARED_DATA` | Architectural reference only (see bake-off block below). |
| Kirsch et al. | 2018 | Pin isolation limits & syscall register side effects | Syscall `RCX` return-IP restoration implemented in `SyscallDispatcher.cpp`. |
| D'Elia et al. (**SoK / BluePill / PinVMShield**) | AsiaCCS 2019 / TIFS 2020 | Shadow page table (NX/PAGE_GUARD), FPU IP, exception traps, structural anti-VM | Parity reference for `-ms` structural spoofing and `-mt` FPU/traps; active shadow page table remains future work under `-mt`. |
| Filho, Rodríguez & Feitosa | ACM DTRAP 2022 | Survey of 26 anti-DBI techniques, only 12 with countermeasures | Taxonomy grounding (`CCAD/EAD/JCD/ROD`) and motivation for empirical overhead vs. coverage evaluation. |
| Kim, Cho & Yi (**EvDetector**) | IEEE Access 2022 | ~760k Windows samples on Pin: 42–50% of anti-analysis API calls do not alter control flow | Motivates `CallerAttribution` + 2-tier signal confidence (`tier_a_high_signal` vs `tier_b_dual_use`) in `tomware_orchestrator.py`. |
| **Park & Park** | MDPI Electronics 2024 | 24 Windows DBI detection algorithms (Pin 3.27 vs DynamoRIO 10 vs Frida) | Exercised via `EvasiveMalwareSim` (`park2024_suite`), FPU IP rewrite (`-mt`), syscall `RCX` (`SyscallDispatcher`), and selective `--smc-strict` (Alg. 7). |
| **Pinicorn** | MDPI Electronics 2024 | 32-bit PE unpacking under Pin (Themida/VMProtect OEP/IAT trampolines) | Complements Phase-1 static packer triage before dynamic rounds. |
| Yong Wong et al. | USENIX SOUPS 2024 | Interviews with 24 expert analysts: demand explainable per-gate diagnostics & low friction | Directly motivates `GATE TRIAGE` channel mapping and explicit lifecycle/timeout reporting. |
| Gaber et al. (**Peekaboo**) | JISA 2025 | 20,500 samples on Pin 3.25 (32-bit, ~4.6× slowdown); start/completion rates; `NtQueryObject`, `GetAdaptersAddresses`, Pafish | TOMWare adds dual-arch x64/x86, modular orthogonality (`-ms/-mt/-mo`), `NtQueryObject` + `GetAdaptersAddresses` under `-ms`, and lifecycle reporting. |
| **LibIHT** | ACM SURE 2025 | Hardware tracing (Intel LBR/BTS): <15× slowdown, 0 DBI detections, no data/register modification | Complementary paradigm: hardware tracing avoids software DBI artifacts, whereas TOMWare's software policy layer actively modifies API/CPU/syscall outputs to defeat active evasion. |
| *Defeating Transparency of DBI* | Black Hat 2025 | Side-by-side handle/memory/code-cache/timing probes show absolute stealth in software DBI is unattainable | Validates TOMWare's honest threat model: selective policy activation rather than claiming universal undetectability. |
| **Evasion Games** | ACM TOPS 2025/2026 | 191 techniques (+55 new), 25 commercial packers, 7 sandboxes, 4 debuggers; `NtSetInformationThread(0x11)`, `NtCreateThreadEx(0x04)`, timing (63.3%) | TOMWare neutralizes `NtSetInformationThread(0x11)` and `NtCreateThreadEx(0x04)` under `-ms`; timing/stalling remains the hardest open frontier. |
| **Janus** (*Behind Heaven's Gate*) | SURE 2026 | Pin + Unicorn cross-arch tracing for x86→x64 `retf 0x33` in VMProtect/Themida | Pin 3.28 terminates on `FAR RET`; TOMWare detects Heaven's Gate statically in Phase 1 (`heavens_gate_hint`) and documents mixed-mode WoW64 as a motor boundary. |

## pinVMShield & Anti-VM folding

Pin-oriented anti-VM / transparency ideas are folded into the existing three modules (**no 4th anti-VM module**):

- CPUID hypervisor bit / vendor leaves + RDMSR + `NtQueryObject` + `NtCreateThreadEx(0x04)` → `AntiDebugMask` under `-ms`
- Registry / guest drivers / firmware-table (`RSMB`) / MAC OUI (`GetAdaptersInfo` + `GetAdaptersAddresses`) → `ProcessEnumMask` under `-ms`
- Sandbox HW floors → `SkewMask` under `-mt`

## External VM benchmarks (recommended on isolated guest)

In addition to internal oracles (`TestTaxonomySuite`, `EvasiveMalwareSim`), external benign anti-analysis benchmarks such as **Pafish** and **Al-Khaser** (used in Peekaboo 2025 and Evasion Games) can be run on the isolated Windows VM under Pin baseline vs `-da` to corroborate external validity without malware risk.

## Arancino — BLOQUEIO (no bake-off)

Documented block: [`experiment/results/oracles/arancino/BLOQUEIO.md`](../experiment/results/oracles/arancino/BLOQUEIO.md).

| Factor | Why bake-off is invalid here |
|--------|------------------------------|
| Pin generation | Arancino targets **Pin 2.14** / VS2010; this tree uses **Pin 3.28** |
| ISA | Arancino is **32-bit**; Access campaign corpus is **100% x64** |
| Protocol | Different arms / collector; Arancino is an unpacker stack, not `-ms`/`-mt`/`-mo` |
| Environment | Different OS / corpus confounders |

**Do not** claim TOMWare superiority vs Arancino (or COBAI / Peekaboo). Manuscript stance: architectural table only; *no direct experimental comparison*.
