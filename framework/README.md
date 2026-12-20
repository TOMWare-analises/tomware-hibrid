# Hybrid orchestrator

Python entry for the **two-phase** pipeline: static PE triage → dynamic A/B (Pin native vs Pin + TOMWare policy).

| File | Role |
|------|------|
| `tomware_orchestrator.py` | CLI, terminal checklist, A/B runs, gate triage, wall-clock overhead, `*_hybrid_report.json` |
| `tomware_static_triage.py` | In-memory PE parse: arch, entropy, packer hints, recommended `-ms`/`-mt`/`-mo` |

Requires **Windows 10/11**, Python 3 (`py -3`), `pin\pin.exe`, and `TOMWare.dll`. `TOMWare32.dll` is only for a Windows x86 sample. Pin and the pintool are Windows binaries.

## CLI

```text
py -3 tomware_orchestrator.py
  --sample PATH.exe          # required
  --sample-args "..."        # e.g. --profile packer
  --pin PATH\pin.exe         # required
  --tomware-dll PATH\TOMWare.dll
  --tomware-dll32 PATH\TOMWare32.dll   # optional; auto-detected for x86
  --modules Transp-Structural,Transp-Temporal,Overhead
  --out-dir DIR
  --timeout SEC              # default 30
  --no-color
```

`--modules` maps to `-ms` / `-mt` / `-mo`. Empty → triage recommendations (fallback: all three).

## Typical first command

`EvasiveMalwareSim.exe` is not in git. Build it first (root README, passo 6). From repo root:

```powershell
py -3 .\framework\tomware_orchestrator.py `
  --sample .\experiment\apps\oracles\EvasiveMalwareSim.exe `
  --sample-args="--profile packer" `
  --pin .\pin\pin.exe `
  --tomware-dll .\x64\Release\TOMWare.dll `
  --out-dir .\hybrid_results
```

More: [`docs/GETTING_STARTED.md`](../docs/GETTING_STARTED.md), claims [`docs/CLAIMS.md`](../docs/CLAIMS.md).
