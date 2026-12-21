# Getting started (~15 minutes)

Happy path on **Windows 10/11 x64**: unpack **Intel Pin 3.28**, obtain `TOMWare.dll`, run the hybrid orchestrator on `EvasiveMalwareSim` (A/B). Pin and the pintool are Windows binaries.

## 1. Prerequisites

| Need | Notes |
|------|--------|
| Windows 10/11 x64 | Required. Isolated lab VM for samples; see [SECURITY.md](SECURITY.md) |
| Intel Pin **3.28.98749** MSVC | Unpack into `pin/` so `pin\pin.exe` exists — [pin/README.md](../pin/README.md) |
| Python **3** for Windows | `py -3` or `python`, for `framework/tomware_orchestrator.py` |
| Pintool DLLs | Build locally **or** download CI artifact `tomware-v2-win64-artifacts` |

Optional build: Visual Studio with toolset **v142**, Windows SDK ≥ 10.0.19041, open root `TOMWare.sln` → Release | x64 (and Win32 for `TOMWare32.dll`).

## 2. Place the DLLs

```text
x64\Release\TOMWare.dll      ← 64-bit pintool
x86\Release\TOMWare32.dll    ← 32-bit pintool (from Win32 Release / CI)
```

CI workflow: `.github/workflows/build-and-validate-v2.yml` (uploads both DLLs).

`EvasiveMalwareSim.exe` is **not** in git. From the **x64 Native Tools Command Prompt**, at the repo root:

```bat
cl /O2 /MD /Oi- /EHsc /W3 /nologo experiment\apps\src\EvasiveMalwareSim\EvasiveMalwareSim.cpp /Fe:experiment\apps\oracles\EvasiveMalwareSim.exe /link psapi.lib winmm.lib advapi32.lib iphlpapi.lib
```

Full order (clone, Pin, build, first run, output files): root [README.md](../README.md#how-to-run-the-framework-step-by-step).

## 3. First A/B run (orchestrator)

From the repo root:

```powershell
py -3 .\framework\tomware_orchestrator.py `
  --sample .\experiment\apps\oracles\EvasiveMalwareSim.exe `
  --sample-args="--profile packer" `
  --pin .\pin\pin.exe `
  --tomware-dll .\x64\Release\TOMWare.dll `
  --out-dir .\hybrid_results
```

What you should see:

1. Static triage of the PE  
2. **Round 1** — Pin + DLL with modules **off** (`-q` only)  
3. **Round 2** — Pin + selected modules (`-ms`/`-mt`/`-mo` or all) + `-mc` telemetry  
4. Gate triage + wall-clock overhead line + `*_hybrid_report.json`

A green `[✓]` on Round 2 with `PAYLOAD_EXECUTED=true` / cleared gates is the first success signal.

## 4. Useful follow-ups

```powershell
# Structural only (Anti-VM CPUID / reg / SMBIOS surface)
py -3 .\framework\tomware_orchestrator.py `
  --sample .\experiment\apps\oracles\EvasiveMalwareSim.exe `
  --sample-args="--profile antivm" `
  --pin .\pin\pin.exe `
  --tomware-dll .\x64\Release\TOMWare.dll `
  --modules="Transp-Structural" `
  --out-dir .\hybrid_results

# Dual-arch: pass both DLLs; orchestrator picks TOMWare32.dll for x86 samples
py -3 .\framework\tomware_orchestrator.py `
  --sample .\experiment\apps\oracles\EvasiveMalwareSim32.exe `
  --sample-args="--profile packer" `
  --pin .\pin\pin.exe `
  --tomware-dll .\x64\Release\TOMWare.dll `
  --tomware-dll32 .\x86\Release\TOMWare32.dll `
  --out-dir .\hybrid_results32
```

## Next

- Claims ↔ commands: [CLAIMS.md](CLAIMS.md)  
- Knobs / modules: [MODULES.md](MODULES.md)  
- Architecture: [ARCHITECTURE.md](ARCHITECTURE.md)  
