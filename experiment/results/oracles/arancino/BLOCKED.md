# Step 8 — documented blockage (Arancino)

Date: 2026-10-23. Host only. No clone, no build, no bake-off in the VM.
Decision: **block**. There is no fair experimental comparison under the Pin 3.28 / 100 PE x64 protocol.

## Decision

Arancino is not run against TOMWare.M in this review.
The manuscript already says this (Table 1; Sec. V-C). This step only **closes the evidence** for why.
No superiority in coverage, compatibility, or cost is claimed.

## What exists (facts)

| Item | Evidence |
|---|---|
| Arancino in the TOMWare repository | **Missing.** Glob `*Arancino*` = 0. Also 0 for COBAI and Peekaboo. |
| Public source | [necst/arancino](https://github.com/necst/arancino), HEAD `7de9dd89` (2017-06-06). GitHub `pushed_at` 2022-04-28; last code commit 2017. |
| Pin required by the Arancino README | **Pin 2.14-71313-msvc10-windows** (`src/README.md`). VS **2010 required**. |
| Arancino architecture | DIMVA 2017 article [4]: *“Arancino currently supports only 32-bit binaries”*; 64-bit remains future work (WoW64 / far jmp). The release uses `ScyllaDLLx86.dll`. |
| Pin used in this campaign | **3.28.98749** (`pin/README`; `01_freeze/freeze_meta.json`). The kit **has** `ia32\bin\pin.exe` and `intel64\bin\pin.exe`. |
| Corpus `corpus_aligned_10k` | **100/100 x64.** Zero `,x86,` rows in `corpus.csv`. |

`pin.exe -version` was not used on the host: Pin on the host hangs IPC (lab rule: Pin only in the VM). The version is recorded in the README and in the frozen manifest.

## Why a bake-off is not valid here

Any “Arancino vs TOMWare.M” comparison in this setup mixes at least four factors:

1. **Pin generation**: 2.14 (2015, CRT/VS2010) vs 3.28 (API, PinCRT, layout). Porting the 2017 code to 3.28 **is not the published Arancino**; it is another tool.
2. **Target ISA**: Arancino is 32-bit. The 100 PEs in the campaign are x64. `ia32\bin\pin.exe` from kit 3.28 does not instrument this corpus.
3. **Protocol**: 9 arms NAT/EMPTY/TMW0/modules/`-da`, 60 s, collector 2.1, seed 705851366. Arancino is an integrated unpacker (`-antiev` / PINdemonium), not independent knobs on the same ladder.
4. **Environment**: paper: VirtualBox + Windows 7, 7006 VT samples from 2016–2017. Here: VMware Windows 10, 100 PEs from 2026. The OS and the corpus are confounders.

Rejected approaches (do not execute):

- Compile `PinUnpacker.sln` with VS2010 + Pin 2.14 in an extra VM: different Pin, different OS, different corpus — not comparable.
- Compile the 2017 source against Pin 3.28 ia32: unofficial; Pin 2.x API; still 32-bit; x64 corpus excluded.
- Rewrite Arancino for x64/Pin 3.28: a new implementation, outside the review deadline, and it would no longer be [4].

## What the article can (and cannot) say

It can (this is already in the text from 13/10; keep it in Step 9):

- Table 1: Arancino is the closest defensive pintool; comparative benefit **not tested**.
- Sec. V-C: *“No direct experimental comparison was conducted with Arancino [4].”*
- Responses R1.3 / R2.5: architectural table only; no experimental ranking.

It cannot:

- “TOMWare.M outperforms Arancino.”
- Any coverage / crash / memory / time figure versus Arancino, COBAI, or Peekaboo.
- Present the `ia32` kit of Pin 3.28 as if it made the bake-off feasible.

Future work (Step 9, request of 23/10): (a) TOMWare Win32 + Pin 3.28 ia32, oracles, and an optional 32-bit corpus; (b) Arancino bake-off under a shared 32-bit protocol. Text for §VIII: `09_values/FUTURE_WORK.md`. It is not a debt of this review.

## Prep status (2026-12, phd-v2-framework) — still NOT a bake-off

| Item | Status |
|---|---|
| `TOMWare32.dll` (Pin 3.28 ia32) | Built + CI hard-gated 19/19 |
| `EvasiveMalwareSim32.exe` / `TestTaxonomySuite32.exe` | Built; hybrid antivm `-ms` in CI |
| Shared 32-bit malware corpus for Arancino protocol | **Still absent** |
| Pin 2.14 + VS2010 Arancino build | **Not in repo** — still blocked |

Conclusion unchanged: architectural prep for (a) advanced; (b) bake-off remains invalid until a shared 32-bit protocol exists. Do **not** claim coverage/crash/perf vs Arancino.

## Relationship to COBAI / Peekaboo

Missing from the repository. They are different architectures (dedicated DBI; behavior extraction), not pintools on Pin 3.28. Only Table 1 remains.

## Snapshot / VM

Not needed. Nothing to install in the guest. Restore `tomware_go` only if the next step dirties the VM (Step 9 and host).
