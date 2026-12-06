# Claims (SeloR)

Map of principal claims → command → expected result. Numbers below are **CI / protocol gates**, not invented manuscript cells. Full workflow: `.github/workflows/build-and-validate-v2.yml`.

**Limitations (do not mark resolved):** `SleepEx(..., alertable)` under `-do` can hang until collector timeout; **do not change** `SkewMask.cpp`. Arancino is **not** a bake-off ([RELATED_WORK.md](RELATED_WORK.md)). WMI COM anti-VM queries are **deferred**. Legacy campaign DLL prefix `4BBC6270` — see [Legacy](#legacy-campaigns).

---

## 1. Taxonomy transparency 19/19 under `-da`

| | |
|--|--|
| **Claim** | With all modules (`-da`), `TestTaxonomySuite` reports 19/19 transparent (x64 and x86). |
| **Command (x64)** | `.\pin\pin.exe -t .\x64\Release\TOMWare.dll -da -mc -mcf taxonomy_module_events.json -q -- .\experiment\apps\oracles\TestTaxonomySuite.exe --json taxonomy_tomware_da.json` |
| **Command (x86)** | Same with `.\x86\Release\TOMWare32.dll` and `TestTaxonomySuite32.exe`. |
| **Expected** | JSON: `total_checks=19`, `transparent_count=19`, `detected_count=0`. Pin baseline (`-q` only) must detect ≥1 leaf. |

---

## 2. Module orthogonality (`-ms` / `-mt` / `-mo`)

| | |
|--|--|
| **Claim** | Each v2 flag activates only its leaf set; Anti-VM CPUID clears under `-ms` alone (not `-mt`). |
| **Command** | `.\pin\pin.exe -t .\x64\Release\TOMWare.dll -ms -q -- .\experiment\apps\oracles\EvasiveMalwareSim.exe --profile antivm` (also run `-mt` / `-mo` / `-da` matrix on `TestTaxonomySuite` as in CI step 8). |
| **Expected** | Under `-ms` alone: no remaining `CPUID_*` in `DETECTED_BY=`. Partial modules do **not** claim 19/19. |

---

## 3. Benign false positives 0% (`CallerAttribution`)

| | |
|--|--|
| **Claim** | Real benign PEs under `-da -mc` attribute **zero** target-evasion calls (system noise may be non-zero). |
| **Command** | `.\pin\pin.exe -t .\x64\Release\TOMWare.dll -da -mc -mcf benign_<tag>_events.json -q -- .\samples\benign\<hash>.exe` (CI checks first 5 under `samples/benign/`). |
| **Expected** | `evasion_verdict.total_target_evasion_calls=0` in each `benign_*_events.json`. |

---

## 4. Dual-arch automatic selection

| | |
|--|--|
| **Claim** | Same orchestrator path works for x64 and x86; PE arch selects `TOMWare.dll` vs `TOMWare32.dll`. |
| **Command** | See [GETTING_STARTED.md](GETTING_STARTED.md) dual-arch example with `EvasiveMalwareSim32.exe` + `--tomware-dll32`. |
| **Expected** | Phase 1 prints `Arch=x86` (or x64); correct DLL path; taxonomy hard gates pass on both arches (claim 1). |

---

## 5. Overhead wall-clock (Pin native vs policy)

| | |
|--|--|
| **Claim** | Orchestrator reports lab wall-clock and peak working set for Round 1 (Pin, modules off) vs Round 2 (Pin + policy). |
| **Command** | Any `tomware_orchestrator.py` run; read terminal `[OVERHEAD REAL]` and `overhead_wall_clock` in `*_hybrid_report.json`. |
| **Expected** | Both rounds finish (or timeout consistently); deltas printed. **Do not** invent ms/MB here — record what your run prints. Note: wall-clock ≠ virtual clock seen by the sample under `-mo`. |

---

## 6. Anti-VM under `-ms` (CPUID / MAC; no 4th module)

| | |
|--|--|
| **Claim** | Anti-VM is **distributed** under Transp-Structural (`-ms`), not a fourth module. CPUID clears under `-ms` alone; registry / SMBIOS clear under `-da` (and structural policy). MAC OUI scrub is the same `-ms` surface. **WMI deferred.** |
| **Command** | `python .\framework\tomware_orchestrator.py --sample .\experiment\apps\oracles\EvasiveMalwareSim.exe --sample-args="--profile antivm" --pin .\pin\pin.exe --tomware-dll .\x64\Release\TOMWare.dll --modules="Transp-Structural" --out-dir .\hybrid_results` |
| **Also** | Full clear: Pin with `-da` on `--profile antivm` (CI: Pin ≥1 failed gate; TOMWare remaining = 0). |
| **Expected** | `CPUID_*` cleared under `-ms`. Under `-da`, antivm `FAILED_GATES=0` / `PAYLOAD_EXECUTED=true` on a hypervisor guest. |

---

## Legacy campaigns

Published JCVHT / Access tables live under `experiment/results/` and were measured with campaign DLL SHA-256 prefix **`4BBC6270`**. That binary is not in git. Do **not** mix 31-PE / 10 s cells with the 100-PE / 9 000-run campaign. Do **not** change `SkewMask.cpp`. Protocol pointers: [`experiment/README.md`](../experiment/README.md), [`experiment/results/oracles/build_id.json`](../experiment/results/oracles/build_id.json).
