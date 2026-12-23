# TOMWare.M — Future plan: Pin-style documentation + 4 documentation badges

**Status:** **APPLIED** (user authorized 2026-12-06). Landing + `docs/` artifact set written; experiment evidence retained.

**Objective:** make the repository usable by other scientists (clear entry, little bureaucracy), in the spirit of the [Intel Pin page](https://www.intel.com/content/www/us/en/developer/articles/tool/pin-a-dynamic-binary-instrumentation-tool.html), and aligned with the requirements of documentation (available / runnable / documented / claims).

**Reference:** [artifact’25 submission instructions](https://doc-artefatos.github.io/sbseg2025/subinstrucoes.html).

---

## 1. Pin mental model (what to copy)

The Pin landing page is short:

1. What is it
2. Download
3. License
4. User Manual
5. Tutorials
6. Support

The details are in the *User Manual*, not on the first screen. Scientists should not give up at the README.

---

## 2. documentation requirements (4 badges)

| Badge | Name | Requires |
| :--- | :--- | :--- |
| **D** | Available | Stable repository + README with **all** minimum sections |
| **F** | Functional | Dependencies, versions, environment, installation, **1 minimum test** |
| **S** | Sustainable | Modular code + minimum documentation (files/functions/APIs) + claims that can be located in the artifact |
| **R** | Reproducible | Steps/scripts for the article's **main claims** (expected time and resources) |

### Required sections of README.md (in this order)

1. Title + abstract (objective of the artifact + title/abstract of the article)
2. README structure / repository organization
3. Badges considered
4. Basic information (HW/SW environment)
5. Dependencies (explicit versions)
6. Security concerns
7. Installation
8. Minimum test
9. Experiments (one subsection per claim)
10. LICENSE

**Note:** validate on a clean VM following *only* the README before submitting.

---

## 3. Current diagnosis (do not change now)

- The root `README.md` already has many sections in the artifact spirit, but it is **heavy with legacy campaign material** (hashes `4BBC6270`, JCVHT/Access, “do not change SkewMask” warnings, two worlds mixed together).
- This discourages new users and confuses a new reader.
- The live state in `phd-v2-framework` (hybrid, `-ms` / `-mt` / `-mo`, dual-arch x64/x86, orchestrator, partial anti-VM) is still **not** the happy entry path of the README.

---

## 4. Target file organization (when authorized)

```
README.md                 ← short, artifact template, 1 happy path (Windows VM + Pin 3.28)
docs/
  ARTIFACT_GITHUB_PLAN.md    ← this file (plan)
  GETTING_STARTED.md      ← Pin style: ~15 min to the first [✓]
  ARCHITECTURE.md         ← Pin engine vs TOMWare.M policy layer
  MODULES.md              ← -ms / -mt / -mo, knobs, coverage
  EXPERIMENT_PROTOCOL.md  ← A/B native Pin vs Pin+policy; time/memory; channel checklist
  CLAIMS.md               ← article claims ↔ command ↔ expected result (claims)
  RELATED_WORK.md         ← pinVMShield, Arancino, Park & Park
  SECURITY.md             ← isolated VM, AV, AMSI ≠ anti-DBI, infected samples
TOMWare/README.md         ← map of the .cpp files (documented sources), without repeating the root
framework/README.md       ← orchestrator + static triage
experiment/README.md      ← live protocol; old campaigns marked as legacy
```

JCVHT / Access campaigns: keep the evidence, but **outside** the happy path (e.g. `docs/legacy/` or a “Historical results” section).

---

## 5. “Less bureaucratic” README content (message draft)

1. **One sentence:** pintool + hybrid orchestrator on Intel Pin for anti-DBI transparency (19 techniques) and partial anti-VM, Windows x64/x86.
2. **Badges:** D+F+S+R (when requested).
3. **Installation:** Pin 3.28 + `TOMWare.dll` / `TOMWare32.dll` (CI or build) + Python 3 — without a campaign SHA at the top.
4. **Minimum test (runnable):** `tomware_orchestrator.py` on `EvasiveMalwareSim` / `EvasiveMalwareSim32` → A/B + overhead in the terminal.
5. **Experiments (claims):** 3–5 claims, each with a command, time, and expected result. Candidate examples:
   - `19/19` transparent with `-da` (x64 and x86)
   - orthogonality of `-ms` / `-mt` / `-mo`
   - `0%` false positives on benign samples (`CallerAttribution`)
   - automatic dual-arch
   - real overhead of native Pin vs TOMWare.M (time + memory)
6. **Security:** isolated lab; real malware only offline; AMSI/AV ≠ verdict of the 19 techniques.
7. **Legacy:** link to old campaigns, not mixed with the happy path.
8. **Numbers in the README:** only what CI/VM measured — never invent them.

---

## 6. Principles (do not bloat GitHub)

- Short landing page; depth in `docs/`.
- One happy path; advanced material optional.
- Release with binaries when publishing (analogous to Pin “Download”).
- Do not mix v1 knobs (`-dd`/`-dp`/…) with v2 knobs (`-ms`/`-mt`/`-mo`) in the same table without a legend.
- Fixed concepts to document: **engine (Pin)** vs **policy layer (TOMWare.M)** vs **orchestration (`tomware_orchestrator.py`)**.

---

## 7. Execution order (only when authorized)

1. Draft the README in the artifact template (replace the legacy “Reproduce” block at the top).
2. Write `docs/GETTING_STARTED.md` + `docs/CLAIMS.md`.
3. Maps in `TOMWare/README.md` + `framework/README.md` (documented sources).
4. Archive/reference old campaigns without erasing evidence.
5. Tag/release on GitHub + test on a **clean VM using only the README**.
6. (Optional) documentation appendix if there is a private resource (VM snapshot, Drive, etc.).

---

## 8. Concepts already agreed (for future documentation)

- **Policy layer:** decides what to hide / let through / record; it is not a second engine.
- **A/B protocol:** Round 1 native Pin; Round 2 Pin + policy; record time, memory, exit, JSON, channel, and cause of termination (evasion vs AV).
- **Channel checklist** (malware ↔ VM): CPUID, WinAPI, syscall, SMBIOS/firmware, WMI/MAC, ETW/AMSI, Heaven’s Gate — covered vs measured vs out of scope.
- **AMSI:** outside anti-DBI scope; external interference to be noted, not mixed with the 19 techniques.

---

## 9. Contact / trigger

**Applied** under explicit user authorization. artifact landing page + `docs/*` created; evidence in `experiment/results/` preserved.
