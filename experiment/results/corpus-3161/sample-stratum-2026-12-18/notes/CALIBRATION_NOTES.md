# SPEC calibration → TOMWare experiments (new datasets)

**Updated:** 2026-12-16 21:50 America/Manaus (experiment preparation)

## Completed in this session

| Item | Status | Evidence |
|------|--------|-----------|
| ISO at `TOMWare-SPEC2006\spec\cpu2006SPEC.iso` | OK | ~2.70 GB |
| Suite at `C:\cpu2006` + junction `spec\cpu2006` | OK | 31 benchmarks |
| MSVC (already installed; winget “install” failed because BuildTools was already present) | OK | VS 2022 BuildTools 17.14.46, `cl` 19.44.35230 x64 |
| `shrc.bat` editable | **No** (ACL) | Wrapper `scripts\env_spec.bat` sets `SHRC_COMPILER_PATH_SET=yes` + vcvars64 |
| Config `tomware-windows-x64.cfg` | OK | Copy of Example-windows-amd64-visualstudio |
| Smoke **NAT** `401.bzip2` size=`test` | **PASS** | `runspec` exit 0; 6 runs (base+peak×3); ~76 s wall including build |
| Reported SPEC times (base) | 3.14 / **2.99** / 2.71 s | `C:\cpu2006\result\CINT2006.001.test.txt` |
| **SP1-mini experiment** (SPEC dataset) | **NAT PASS** | `401.bzip2` / `429.mcf` / `458.sjeng` ×3; medians 2.77 / 1.55 / 2.09 s |
| Pin / TMW0 smoke test on this host | **FAIL** | Pin 3.28: `SYSCALL_INSPECTOR: NTDLL module is rebased` + assert `ipc_server_windows.cpp StartServer` |
| EmptyPinTool.dll | **OK** | `TOMWare\x64\Release\EmptyPinTool.dll` (SHA256 `1C2ED88F…`); referenced in `config/paths.env` |
| Pin / EMPTY / TMW* in the VM | **OK** | snapshot `tomware_v3_ready`; SP1 `401.bzip2` train, full ladder |
| Scientific path (overhead gate) | **OK** | `selfexit` + 2× `local_infected` → NORMAL/NORMAL; manifest `exp_ready_manifest.csv` |
| Dike pilot r1/r2 (resident GUI) | **0/10 comparable** | do not use as a campaign; prefer short-lived / CUI |
| Benign-NET / theZoo | Quarantine | Do not run on the host; use the VM after the egress filter |

CSV: `results\runs_raw\smoke_nat_bzip2.csv`, `smoke_ladder_bzip2_dryer.csv`  
NAT log: `logs\smoke_nat_bzip2.log`  
Hashes: `pin.exe` SHA256 `920A730A…0BB819` · `TOMWare.dll` (x64 Release) `F06BCC27…939C1E5`

## What to calibrate before new datasets

### A. Host Pin (blocking for EMPTY/TMW*)

1. Reproduce `pin -version` / `pin -- cmd` outside the agent — same assert?
2. Typical causes: rebase of `ntdll`, antivirus/EDR, recent Windows build vs Pin 3.28.98749.
3. Decisions: a “Pin-friendly” Windows VM, a newer Pin kit (if the protocol allows), or a dedicated host without aggressive ASLR.
4. Until Pin runs: **do not mix** NAT-SPEC numbers with invented Pin overhead.

### B. Timing methodology (acceptable for continuing with NAT)

- Ladder: NAT → EMPTY → TMW0 → CMs (see `protocol/LADDER.md`).
- SPEC Windows binaries are produced **without** `.exe` (`bzip2_base.none`); wrappers must copy them to `.exe` or invoke them via `cmd`/`specinvoke`.
- Correct bzip2 arguments: `bzip2 <file> <size>` (read from `control`), **not** `-c`.
- `runspec --noreportable -i test` is enough for a smoke test; `ref` + frozen repetitions are used only in the SP1 campaign.
- Freeze: cfg configuration, MSVC flags, Pin/DLL hashes, hostname/OS build.

### C. EmptyPinTool + TOMWare path — done

- `EMPTY_PIN_TOOL` and `TOMWARE_DLL` in `config/paths.env` (and `.example`).
- Guest runners already copy both to `C:\TOMWare\x64\Release\`.
- Rebuild only in `vnext/enrichment` — **do not** touch freeze N=3133.

### D. For new datasets (malware)

- Reuse **only the methodology** (wall time + ladder conditions), not the SPEC binary.
- Small NAT/EMPTY/TMW0 pilot on the new corpus **after** the Pin host is stable.
- Schema: `stratum, bench/sample, condition, rep, wall_ms, exit, pin_hash, dll_hash`.
- Do not mix the SPEC geometric mean with malware rates in the same cell.

### E. Suggested SPEC subset for SP1 (after Pin is OK)

Start small: `401.bzip2`, `429.mcf`, `458.sjeng`, `470.lbm` (light integer + floating point) size=`test` → then `ref` with 3 repetitions.  
Avoid `462.libquantum` with this MSVC configuration (C99).

## Useful commands

```bat
call C:\Users\laert\TOMWare-SPEC2006\scripts\env_spec.bat
cd /d C:\cpu2006
runspec -c tomware-windows-x64 -i test --noreportable 401.bzip2
```

```powershell
powershell -File C:\Users\laert\TOMWare-SPEC2006\scripts\smoke_nat_bzip2.ps1
```

## Out of scope (do not do this now)

- Change freeze N=3133 / frozen malware results
- Official reportable SPEC / article geometric mean without stable Pin
- Bake-off against other tools
