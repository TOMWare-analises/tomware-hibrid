# Combined experiment — SPEC + real samples

**As it was before + SPEC.** Same isolated Windows 10 VM (`tomware_v3_ready`).
Freeze N=3133 is **not** rewritten. Host Pin on 26H2 **does not** work (NTDLL rebase).

## Stratum A — SPEC (overhead / article tables)

| Item | Value |
|------|--------|
| Dataset | SPEC CPU2006 |
| SP1 benchmarks | `401.bzip2`, `429.mcf`, `458.sjeng` |
| Size | `train` |
| Ladder | NAT → EMPTY → TMW0 → DD/DP/DE/DM/DO → ALL |
| VM protocol | **1 condition = 1 revert** → collect CSV → stop |
| Results | `results/runs_raw/SP1-train/`, `cell_medians/`, `contrasts/` |
| Runner | `scripts/run_sp1_train_visible.ps1` (GUI + PowerShell) |
| Paths | `config/paths.env` (`EMPTY_PIN_TOOL`, `TOMWARE_DLL`) |

### SP1-train progress (2026-12-16)

| Benchmark | Status |
|-------|--------|
| `401.bzip2` | **complete** (9 conditions) |
| `429.mcf` | 8/9 — `TMW_ALL` is missing |
| `458.sjeng` | **pending** (all) |

```powershell
powershell -File C:\Users\laert\TOMWare-SPEC2006\scripts\run_sp1_train_visible.ps1
# default: 429.mcf (only TMW_ALL if the CSVs exist) + 458.sjeng
```

## Stratum B — Real samples (scientific protocol 3.2.0)

| Item | Value |
|------|--------|
| Lesson from Dike pilots r1/r2 | **Resident WINDOWS_GUI** PEs → IDLE/TIMEOUT/CRASH → **0/10** comparable overhead |
| Validated path | `selfexit` + short-lived `local_infected` → NORMAL/NORMAL, gate OK |
| Pilot manifest | `exp_ready_manifest.csv` — **3/3 PASS** (NORMAL/NORMAL, overhead True, Hybrid Monitor) |
| Audit | `results/audits/exp_ready_audit.csv` |
| Full manifest | `dike_full_manifest.csv` (**9952** = 982 benign + 8970 malware) |
| Runner | `scripts/run_dike_pilot_isolated.ps1` |
| Full results | `TOMWare\vm_results\corpus_strata\dike_full\` (**not** freeze 3133) |
| Note | Many resident GUI programs → IDLE/TIMEOUT expected; validity gates restrict claims |

```powershell
powershell -File C:\Users\laert\TOMWare-SPEC2006\scripts\run_dike_pilot_isolated.ps1 `
  -Manifest C:\Users\laert\TOMWare-SPEC2006\experiments\dike_pilot\exp_ready_manifest.csv `
  -OutRoot C:\Users\laert\TOMWare\vm_results\corpus_strata\exp_ready `
  -MaxSamples 3
```

## Operational order (1 VM)

1. Finish the missing SPEC cells (`429` TMW_ALL + `458`)
2. `exp_ready` block (samples that exit)
3. Never run two campaigns on the same VM at the same time
4. Audit: `scripts/audit_dike_pilot.ps1 -InRoot ...\exp_ready`

## Out of scope now

- Rewrite freeze N=3133
- Pin EMPTY/TMW* on host 26H2
- Mix the SPEC geometric mean with malware cells
