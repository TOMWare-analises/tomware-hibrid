# Pintool sources (SeloS)

Visual Studio project `TOMWare.vcxproj`, included from repository-root `../TOMWare.sln`. **Not** a nested git clone.

Build: root `TOMWare.sln` → **TOMWare** | Release | **x64** → `x64\Release\TOMWare.dll`.  
Win32 Release → copy/rename to `x86\Release\TOMWare32.dll` for dual-arch.  
A local rebuild is **not** the legacy campaign DLL `4BBC6270`. Do **not** change `SkewMask.cpp` unless you accept invalidating frozen N=30 timing tables.

Knobs / coverage: [`docs/MODULES.md`](../docs/MODULES.md). Architecture: [`docs/ARCHITECTURE.md`](../docs/ARCHITECTURE.md).

## Module file map

| File | Role |
|------|------|
| `TOMWare.cpp` | `main` / `PIN_Init` entry |
| `Instrumentation.cpp` / `.h` | Knob parse; wire `-ms`/`-mt`/`-mo`/`-da` and legacy v1 flags |
| `AntiDebugMask.cpp` / `.h` | PEB/syscalls/TLS; CPUID anti-VM (`-ms`); INT2D/ICEBP/FPU (`-mt`) |
| `SanitizePinEnvVars.cpp` / `.h` | PEB `PIN_*` / command-line scrub (`-ms` / `-de`) |
| `ProcessEnumMask.cpp` / `.h` | Process/module/handle/IPC hide; VM reg/file/SMBIOS; MAC OUI under `-ms` (no 4th module) |
| `InstMemcmpMask.cpp` / `.h` | memcmp/str wrappers + signatures (`-ms` / `-dm`) |
| `SkewMask.cpp` / `.h` | Timing / JIT / RAM floors (`-mo` / `-mt` / `-do`) — **frozen for legacy N=30** |
| `DbiArtifactRegistry.cpp` / `.h` | Shared Pin/VM artifact lists, baselines, hidden regions |
| `CallerAttribution.cpp` / `.h` | Target vs system-noise origin (benign FP gate) |
| `SyscallDispatcher.cpp` / `.h` | Direct-syscall SSN routing |
| `ModuleCounters.cpp` / `.h` | Taxonomy telemetry (`-mc` / `-mcf`) |
| `TomwareLog.cpp` / `.h` | Logging / quiet mode |
| `InstrumentationUtils.cpp` / `.h`, `utils.cpp` / `.h` | Shared helpers |
| `NtStructures.h` | NT / PEB layouts; Themida `PROCESSINFOCLASS` research backlog notes |
| `YaraContradef.cpp` / `.h` | Optional YARA-related helpers |

## Quick run

```powershell
..\pin\pin.exe -t ..\x64\Release\TOMWare.dll -da -q -- ..\experiment\apps\oracles\TestTaxonomySuite.exe
```
