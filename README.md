# TOMWare.M — Mitigating Anti-Instrumentation Techniques in DBI Environments

**TOMWare.M** (*Transparency and Overhead Measurement for Malware*) is a modular Intel **Pin** pintool plus hybrid orchestrator for Windows **x64/x86**. It applies a **policy layer** (hide / pass / record) for anti-DBI transparency across **19** taxonomy leaves and partial anti-VM surfaces, with wall-clock overhead reporting.

Repository: [https://github.com/TOMWare-analises/TOMWare](https://github.com/TOMWare-analises/TOMWare)

Start here: **[docs/GETTING_STARTED.md](docs/GETTING_STARTED.md)** (~15 min to first A/B `[✓]`).

---

## 1. Structure of this README / repository

| Path | Role |
|------|------|
| `TOMWare/` | Pintool C++ sources (`TOMWare.vcxproj`) — [TOMWare/README.md](TOMWare/README.md) |
| `framework/` | Hybrid orchestrator + static triage — [framework/README.md](framework/README.md) |
| `pin/` | Unpack Intel Pin 3.28 here — [pin/README.md](pin/README.md) |
| `docs/` | SBSeg docs (getting started, claims, architecture, modules, security, related work) |
| `experiment/` | Oracles, protocol, **published** tables under `experiment/results/` |
| `samples/` | Benign / infected corpus (infected: VM only) |
| `EmptyPinTool/` / `FidelityProbe/` | Baseline ladder / fidelity counters |

Nested `TOMWare/TOMWare` is the VS project, not a second clone.

---

## 2. Seals considered (SBSeg CTA)

| Seal | Scope in this artifact |
|------|-------------------------|
| **D** | Stable repo + this README section order |
| **F** | Dependencies, install, [minimal test](#8-minimal-test) |
| **S** | Modular sources + [TOMWare/README.md](TOMWare/README.md), [docs/MODULES.md](docs/MODULES.md) |
| **R** | Claims ↔ commands in [docs/CLAIMS.md](docs/CLAIMS.md) |

---

## 3. Basic information

| Layer | Spec |
|-------|------|
| Host | VT-x/AMD-V; ≥16 GB RAM recommended |
| Guest VM | Windows 10/11 **x64**; ≥4 vCPU; 6–8 GB RAM; snapshot per sample |
| Runtime | Pin **3.28.98749** MSVC; `TOMWare.dll` / `TOMWare32.dll` |
| Entry knobs | `-ms` / `-mt` / `-mo` / `-da` (v2); legacy `-dd/-de/-dp/-dm/-do` for ablation |

Architecture (Pin motor vs policy DLL vs orchestrator): [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## 4. Dependencies

| Dependency | Version / note |
|------------|----------------|
| Intel Pin | **3.28.98749** MSVC Windows → `pin\pin.exe` |
| Visual Studio | 2019/2022, toolset **v142**, Windows SDK ≥ 10.0.19041 (to build) |
| Python | **3.x** (`framework/tomware_orchestrator.py`) |
| Hypervisor | VMware / VirtualBox (malware isolation) |

Optional installer mirror: [Google Drive — Installers](https://drive.google.com/drive/folders/18bq-fFzjVcBa1-KuJIoL5KAmS_AHkAtB?usp=sharing). Prefer official Pin/VS downloads when possible.

CI builds DLLs: `.github/workflows/build-and-validate-v2.yml` (artifact `tomware-v2-win64-artifacts`).

---

## 5. Security

Isolated VM; **no network** for infected samples; AMSI/AV are **out of** anti-DBI scope. Details: [docs/SECURITY.md](docs/SECURITY.md).

---

## 6. Installation

```powershell
git clone https://github.com/TOMWare-analises/TOMWare.git
cd TOMWare
# Unpack Pin 3.28 into pin\  (see pin\README.md)
```

**Build (optional):** open `TOMWare.sln` → Release | x64 (and Win32 → copy to `x86\Release\TOMWare32.dll`), **or** use CI artifacts.

```powershell
& "${env:ProgramFiles}\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe" `
  TOMWare.sln /p:Configuration=Release /p:Platform=x64
```

Step-by-step first run: [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md).

---

## 7. Minimal test

No malware. Requires `pin\`, `x64\Release\TOMWare.dll`, and `experiment\apps\oracles\EvasiveMalwareSim.exe` (build from `experiment\apps\src\EvasiveMalwareSim\` if missing).

```powershell
python .\framework\tomware_orchestrator.py `
  --sample .\experiment\apps\oracles\EvasiveMalwareSim.exe `
  --sample-args="--profile packer" `
  --pin .\pin\pin.exe `
  --tomware-dll .\x64\Release\TOMWare.dll `
  --out-dir .\hybrid_results
```

Success: Round 1 and Round 2 complete; gate triage / `[✓]` lines; `*_hybrid_report.json` written.

Smoke without orchestrator:

```powershell
.\pin\pin.exe -t .\x64\Release\TOMWare.dll -da -q -- .\experiment\apps\oracles\TestTaxonomySuite.exe
```

---

## 8. Experiments

Principal claims (19/19 `-da`, orthogonality, 0% FP, dual-arch, overhead wall-clock, anti-VM under `-ms`): **[docs/CLAIMS.md](docs/CLAIMS.md)**.

Related work (pinVMShield, Park & Park, Arancino BLOQUEIO): [docs/RELATED_WORK.md](docs/RELATED_WORK.md).

### Legacy campaigns

Historical JCVHT / Access measured tables remain under [`experiment/results/`](experiment/results/). Campaign DLL SHA-256 prefix **`4BBC6270`** (not in git). **Do not change** `SkewMask.cpp`. Do not mix 31-PE / 10 s cells with the 100-PE / 9 000-run campaign. See [`experiment/README.md`](experiment/README.md).

---

## 9. License

Academic / research distribution — see [`LICENSE`](LICENSE). Intel Pin has its own license under `pin/licensing/` after unpack.
