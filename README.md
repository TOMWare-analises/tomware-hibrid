# TOMWare.M — Mitigating Anti-Instrumentation Techniques in DBI Environments

**TOMWare.M** (*Transparency and Overhead Measurement for Malware*) is a modular Intel **Pin** pintool plus hybrid orchestrator for Windows **x64/x86**. It applies a **policy layer** (hide / pass / record) for anti-DBI transparency across **19** taxonomy leaves and partial anti-VM surfaces, with wall-clock overhead reporting.

Repository: [https://github.com/TOMWare-analises/tomware-hibrid](https://github.com/TOMWare-analises/tomware-hibrid)

This README is the guide to the hybrid framework. The source is based on the `phd-v2-framework` branch of [TOMWare-analises/TOMWare](https://github.com/TOMWare-analises/TOMWare).

Research and execution are **Windows only**. The MSVC build of Pin, Visual Studio, the DLLs, and the `.exe` files do not run on Linux or macOS. Use Windows 10/11 x64, preferably the laboratory VM.

**Start with the Windows step-by-step guide:** [How to run the framework](#how-to-run-the-framework-step-by-step).

---

## 1. Structure of this README / repository

| Path | Role |
|------|------|
| `TOMWare/` | Pintool C++ sources (`TOMWare.vcxproj`) — [TOMWare/README.md](TOMWare/README.md) |
| `framework/` | Hybrid orchestrator + static triage — [framework/README.md](framework/README.md) |
| `pin/` | Unpack Intel Pin 3.28 here — [pin/README.md](pin/README.md) |
| `docs/` | Artifact docs (getting started, claims, architecture, modules, security, related work) |
| `experiment/` | Oracles, protocol, **published** tables under `experiment/results/` |
| `samples/` | Benign / infected corpus (infected: VM only) |
| `archive/` | Organized ZIP packages of samples and results — [archive/README.md](archive/README.md) |
| `EmptyPinTool/` / `FidelityProbe/` | Baseline ladder / fidelity counters |

Nested `TOMWare/TOMWare` is the VS project, not a second clone.

---

## 2. Documentation checks

| Check | Scope in this repository |
|------|-------------------------|
| **Available** | Stable repo + this README section order |
| **Runnable** | Dependencies, install, [minimal test](#7-minimal-test) |
| **Documented sources** | Modular sources + [TOMWare/README.md](TOMWare/README.md), [docs/MODULES.md](docs/MODULES.md) |
| **Claims** | Claims and commands in [docs/CLAIMS.md](docs/CLAIMS.md) |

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

The first test in this guide uses only the benign oracle `EvasiveMalwareSim.exe`. Run samples from `samples/infected/` only in the isolated VM, with no network.

---

## 6. Installation

The complete installation, in the order required by the framework, is in [How to run the framework](#how-to-run-the-framework-step-by-step). Summary:

```powershell
git clone https://github.com/TOMWare-analises/tomware-hibrid.git
cd tomware-hibrid
# 1. Unpack Pin 3.28 into pin\  (the Pin headers are required to build)
# 2. Build TOMWare.dll in Release | x64
# 3. Build EvasiveMalwareSim.exe — this .exe is not in git
```

---

## 7. Minimal test

The minimal test is step 8 of the [step-by-step guide](#how-to-run-the-framework-step-by-step): run the orchestrator on `EvasiveMalwareSim.exe`, with no malware.

```powershell
py -3 .\framework\tomware_orchestrator.py `
  --sample .\experiment\apps\oracles\EvasiveMalwareSim.exe `
  --sample-args="--profile packer" `
  --pin .\pin\pin.exe `
  --tomware-dll .\x64\Release\TOMWare.dll `
  --out-dir .\hybrid_results
```

Before running this command, `EvasiveMalwareSim.exe` must have been built. The file is not in the repository.

---

## How to run the framework, step by step

The framework runs two phases on a Windows PE file: static triage, followed by two dynamic rounds (Pin without a countermeasure, then Pin with the TOMWare policy). The entry point is `framework/tomware_orchestrator.py`.

Perform every step on **Windows 10/11 x64**. Open **PowerShell** at the repository root. Build in Visual Studio or in the **x64 Native Tools Command Prompt for VS 2022**. Pin, the DLLs, and the oracles `EvasiveMalwareSim` / `TestTaxonomySuite` are **not** in git.

`pin.exe` and `TOMWare.dll` are Windows binaries. Run the research in Windows PowerShell.

### Step 1 — Clone the repository

```powershell
git clone https://github.com/TOMWare-analises/tomware-hibrid.git
cd tomware-hibrid
```

Confirm that the orchestrator is in the tree:

```powershell
Test-Path .\framework\tomware_orchestrator.py
Test-Path .\framework\tomware_static_triage.py
```

Both commands must return `True`.

### Step 2 — Unpack Intel Pin 3.28

Download the **Pin 3.28.98749 MSVC** kit for Windows and unpack its contents directly into `pin\`, so that `pin\pin.exe` exists. Details: [pin/README.md](pin/README.md).

```powershell
Test-Path .\pin\pin.exe
```

Do this **before** building. The `TOMWare.vcxproj` project includes the headers from `pin\`.

### Step 3 — Check Python 3 on Windows

In PowerShell:

```powershell
py -3 --version
```

If `py` does not exist, use `python --version`. The command in the following steps is `py -3`. The orchestrator uses only the standard library. Install Python 3 for Windows if neither command responds. The experimental analysis and validation scripts use the dependencies listed in `requirements.txt`.

### Step 4 — Build `TOMWare.dll` (x64)

Open `TOMWare.sln` in Visual Studio, keep toolset **v142** if the IDE offers an upgrade, choose **Release | x64**, and build.

From the command line, with the MSBuild from the Visual Studio installation:

```powershell
& "${env:ProgramFiles}\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe" `
  TOMWare.sln /p:Configuration=Release /p:Platform=x64
```

If Visual Studio is not the Community edition, change the path to `MSBuild.exe`. The project writes the DLL to:

```text
x64\Release\TOMWare.dll
```

```powershell
Test-Path .\x64\Release\TOMWare.dll
```

A rebuilt DLL is **not** the DLL from the legacy campaigns (SHA-256 prefix `4BBC6270`). For the hybrid framework, use the DLL you just generated, or the one from the CI artifact below.

### Step 5 — Build `TOMWare32.dll` (only for an x86 sample)

Skip this step for the first x64 test.

```powershell
& "${env:ProgramFiles}\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe" `
  TOMWare.sln /p:Configuration=Release /p:Platform=x86
New-Item -ItemType Directory -Force -Path .\x86\Release | Out-Null
Copy-Item .\Win32\Release\TOMWare.dll .\x86\Release\TOMWare32.dll -Force
Test-Path .\x86\Release\TOMWare32.dll
```

The solution maps `Release | x86` to the project's `Win32` platform. The build output file is `Win32\Release\TOMWare.dll`; the orchestrator looks for `x86\Release\TOMWare32.dll`.

### Step 6 — Build the oracle for the first test

`experiment\apps\oracles\EvasiveMalwareSim.exe` is **not** in git. Open the **x64 Native Tools Command Prompt for VS 2022**, go to the repository root, and build:

```bat
cl /O2 /MD /Oi- /EHsc /W3 /nologo experiment\apps\src\EvasiveMalwareSim\EvasiveMalwareSim.cpp /Fe:experiment\apps\oracles\EvasiveMalwareSim.exe /link psapi.lib winmm.lib advapi32.lib iphlpapi.lib
```

```powershell
Test-Path .\experiment\apps\oracles\EvasiveMalwareSim.exe
```

This binary is a laboratory simulator, not a malware sample. It can run on the host to validate the installation.

For the taxonomy test (step 10), also build the following in the same prompt:

```bat
cl /O2 /MD /Oi- /EHsc /W3 /nologo experiment\apps\src\TestTaxonomySuite\TestTaxonomySuite.cpp /Fe:experiment\apps\oracles\TestTaxonomySuite.exe /link psapi.lib winmm.lib
```

### Step 7 — Check the four files

At the repository root:

```powershell
@(
  ".\pin\pin.exe",
  ".\x64\Release\TOMWare.dll",
  ".\experiment\apps\oracles\EvasiveMalwareSim.exe",
  ".\framework\tomware_orchestrator.py"
) | ForEach-Object { "$_ -> $(Test-Path $_)" }
```

All four must show `True`. If any shows `False`, the orchestrator stops at step 1 of the execution with code 2.

Alternative to a local build: the workflow `.github/workflows/build-and-validate-v2.yml` publishes the artifact `tomware-v2-win64-artifacts` with both DLLs and the compiled oracles. Copy `TOMWare.dll` to `x64\Release\` and `EvasiveMalwareSim.exe` to `experiment\apps\oracles\`.

### Step 8 — First run of the framework

Still at the root, in PowerShell:

```powershell
py -3 .\framework\tomware_orchestrator.py `
  --sample .\experiment\apps\oracles\EvasiveMalwareSim.exe `
  --sample-args="--profile packer" `
  --pin .\pin\pin.exe `
  --tomware-dll .\x64\Release\TOMWare.dll `
  --out-dir .\hybrid_results
```

The program performs these actions, in this order:

1. Checks that the sample, `pin.exe`, and the DLL exist.
2. Performs static triage of the PE (architecture, entropy, packer indicators) and recommends `-ms` / `-mt` / `-mo`.
3. Selects the modules. Without `--modules`, it uses the triage recommendation; if there is no recommendation, it enables all three.
4. **Round 1:** Pin with the DLL and only `-q` (modules disabled).
5. **Round 2:** Pin with the selected modules, plus `-mc` and `-mcf` for telemetry.
6. Cross-checks the oracle gates, prints the wall-clock overhead, and writes the report.

Each round has a default timeout of **30 seconds**. To change it:

```powershell
py -3 .\framework\tomware_orchestrator.py `
  --sample .\experiment\apps\oracles\EvasiveMalwareSim.exe `
  --sample-args="--profile packer" `
  --pin .\pin\pin.exe `
  --tomware-dll .\x64\Release\TOMWare.dll `
  --out-dir .\hybrid_results `
  --timeout 60
```

### Step 9 — Read the result

With `--sample-args="--profile packer"`, the files from this execution are:

```text
hybrid_results\EvasiveMalwareSim_packer_hybrid_report.json
hybrid_results\EvasiveMalwareSim_packer_phase2_events.json
```

In the report, read `overhead_wall_clock` (laboratory time of round 1 compared with round 2) and `evasion_verdict`. The laboratory wall-clock time is not the virtual clock that the sample sees under `-mo`.

Sign of a completed first execution: both rounds finish, the terminal writes the report, and the process exits with code 0. Exit codes:

| Code | Meaning |
|------|---------|
| 0 | Rounds completed, oracle stdout readable, telemetry present |
| 2 | Sample, Pin, or DLL path does not exist |
| 3 | Static triage failed |
| 4 | x86 sample and `TOMWare32.dll` not found |
| 5 | Unknown token in `--modules` |
| 10 | Timeout in round 1 or round 2 |
| 11 | Unexpected exit code from Pin or the process |
| 12 | Oracle stdout without `PROFILE` / `PAYLOAD` |
| 13 | `-mcf` telemetry file missing after round 2 |

Do not copy into the article a time or a verdict that this execution did not print.

### Step 10 — Other runs of the same framework

Structural module only, anti-VM profile of the oracle:

```powershell
py -3 .\framework\tomware_orchestrator.py `
  --sample .\experiment\apps\oracles\EvasiveMalwareSim.exe `
  --sample-args="--profile antivm" `
  --pin .\pin\pin.exe `
  --tomware-dll .\x64\Release\TOMWare.dll `
  --modules="Transp-Structural" `
  --out-dir .\hybrid_results
```

`--modules` accepts `Transp-Structural`, `Transp-Temporal`, `Overhead`, or `-ms`, `-mt`, `-mo`, `-da`. `-da` enables the three v2 modules.

x86 sample, after step 5. In the **x86 Native Tools Command Prompt for VS 2022**:

```bat
cl /O2 /MD /Oi- /EHsc /W3 /nologo experiment\apps\src\EvasiveMalwareSim\EvasiveMalwareSim.cpp /Fe:experiment\apps\oracles\EvasiveMalwareSim32.exe /link psapi.lib winmm.lib advapi32.lib iphlpapi.lib
```

Then:

```powershell
py -3 .\framework\tomware_orchestrator.py `
  --sample .\experiment\apps\oracles\EvasiveMalwareSim32.exe `
  --sample-args="--profile packer" `
  --pin .\pin\pin.exe `
  --tomware-dll .\x64\Release\TOMWare.dll `
  --tomware-dll32 .\x86\Release\TOMWare32.dll `
  --out-dir .\hybrid_results32
```

Taxonomy smoke test, without the orchestrator, after building `TestTaxonomySuite.exe`:

```powershell
.\pin\pin.exe -t .\x64\Release\TOMWare.dll -da -q -- .\experiment\apps\oracles\TestTaxonomySuite.exe
```

### Step 11 — Real sample, only in the VM

Do not run `samples/infected/` on a host with network access. In the isolated VM, with no network and a clean snapshot:

1. Extract the `.zip` with the password in `samples\infected\password.txt`.
2. Restore the snapshot between one sample and the next.
3. Run the same orchestrator, replacing `--sample` with the extracted `.exe` and omitting `--sample-args` if the sample takes no arguments.
4. If the round exceeds the default 30 seconds, repeat it with a larger `--timeout` and record the value used.
5. Copy `hybrid_results\` out of the VM **before** restoring the snapshot.

Versioned benign sample, example path:

```powershell
py -3 .\framework\tomware_orchestrator.py `
  --sample .\samples\benign\4D6937E8D7D58CD1D9224A11E48549A08505836EFABD6FED17A67D42466265BB.exe `
  --pin .\pin\pin.exe `
  --tomware-dll .\x64\Release\TOMWare.dll `
  --out-dir .\hybrid_results
```

The tables already published for the 31-PE and Access campaigns remain in `experiment\results\`. They are not the output of this orchestrator. Do not mix those cells with a new `*_hybrid_report.json`.

### ZIP packages

The samples and results in this checkout are organized in [`archive/`](archive/README.md):

* `archive/samples/` — 31-PE benign samples and the infected ZIPs, in two volumes
* `archive/results/` — the 17+14 corpus, oracles, the 9,000-run campaign, and the sample stratum of 2026-12-18
* `archive/corpus/freeze_3133_hashes.csv` — list of freeze hashes
* `archive/SHA256SUMS.txt` — hashes of the packages

Windows extraction: [archive/README.md](archive/README.md).

---

## 8. Experiments

Principal claims (19/19 `-da`, orthogonality, 0% FP, dual-arch, overhead wall-clock, anti-VM under `-ms`): **[docs/CLAIMS.md](docs/CLAIMS.md)**.

Related work (pinVMShield, Park & Park, Arancino BLOCKED): [docs/RELATED_WORK.md](docs/RELATED_WORK.md).

### Results for the 3161-sample corpus

The index of all **3161 samples** (2000 benign and 1161 malware), the frozen protocol, and the available execution results are in **[experiment/results/corpus-3161/](experiment/results/corpus-3161/README.md)**.

The consolidated scientific execution summary covers **948** samples. Including earlier campaign and oracle results, **1015** samples have at least one available result record. The coverage table records, for every sample, which result sources are available. Individual raw logs for the remaining samples are not present in this repository.

### Legacy campaigns

Historical 31-PE / Access measured tables remain under [`experiment/results/`](experiment/results/). Campaign DLL SHA-256 prefix **`4BBC6270`** (not in git). **Do not change** `SkewMask.cpp`. Do not mix 31-PE / 10 s cells with the 100-PE / 9 000-run campaign. See [`experiment/README.md`](experiment/README.md).

---

## 9. License

Academic / research distribution — see [`LICENSE`](LICENSE). Intel Pin has its own license under `pin/licensing/` after unpack.
