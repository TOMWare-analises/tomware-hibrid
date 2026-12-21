# Regression fixtures — TOMWare.M behavioral evaluator

24 synthetic cases, one per rule of `behavioral_efficacy_metric` 1.0.1, plus a minimal
reference oracle and a runner that compares the oracle and the production evaluator with the
expected outputs.

All fixtures have `telemetry_provenance = SYNTHETIC_FIXTURE`. They are not observed
telemetry and must not be included in any corpus aggregation.

## Contents

| File | Role |
|---|---|
| `gen_fixtures.py` | generates `fixtures/`; the expected outputs are written by hand, not derived from the oracle |
| `spec_oracle.py` | minimal implementation of the specification (stage 1); reference, not production |
| `run_fixture_tests.py` | compares the output with `expected.json` (subset comparison) |
| `behavioral_efficacy_metric_v1.0.1_draft.json` | specification with the amendments below |
| `fixtures/` | already generated; `INDEX.json` lists each case and the rule tested |

## Usage

```
python gen_fixtures.py fixtures                 # regenerate (optional)
python run_fixture_tests.py fixtures            # oracle only
python run_fixture_tests.py fixtures --cmd "tools\python-embed\python.exe framework\tomware_behavioral_evaluator.py --fixture {fixture} --out {out}"
```

`{fixture}` is the case folder and `{out}` is the JSON that the evaluator must write.
`--only F16` runs a single case.

## Fixture format

```
fixtures/F01_reversed_basic/
  meta.json        # category, validity, rounds (root_pid, root_image, exit_code,
                   # termination, t_end_ms, stderr_tail, leaves, sysmon_integrity)
  R1_sysmon.json   # list of Sysmon events (absent if sysmon = null)
  R2_sysmon.json
  expected.json    # only the checked fields
fixtures/noise_profile.json   # [{EventID, target}] shared
fixtures/decoys.json          # paths of the decoy files
```

The events use the Sysmon EventData field names (`EventID`, `UtcTime`,
`RecordID`, `ProcessId`, `ParentProcessId`, `Image`, `CommandLine`, `TargetFilename`,
`TargetObject`, `QueryName`, `DestinationIp`, `SourceProcessId`, `TargetProcessId`,
`GrantedAccess`, `PipeName`). If `sysmon_evtx_to_json.ps1` generates another structure, or if the
evaluator reads the leaves from `phase2_events.json` schema v2, a thin adapter from
fixture → production format is enough. The fixtures do not need to change.

`leaves` in `meta.json` is the minimal projection of phase2 that the gate needs:
`{leaf, tier: "A" | "MODERATE_DUAL_USE", target_calls, countermeasure_applied}`.

## Specification amendments 1.0.0 → 1.0.1 (motivated by testing the evaluator)

1. **`NOT_AVAILABLE` state.** Without Sysmon, the round is `NOT_AVAILABLE`, not `INCONCLUSIVE`,
   and the sample is `EXCLUDED_NO_TELEMETRY` / `NOT_APPLICABLE`. The gate is still
   calculated (F15).
2. **Inactive states require `medium_score = 0`.** With any MEDIUM activity, the round is
   `INCONCLUSIVE` (F10, F22).
3. **Self-delete is not a payload.** A LOLBin with `del`/`erase`/`Remove-Item` that names the image
   of the target is pruned together with its descendants (the `PING.EXE` of `cmd /c ping & del`) and
   marked as `self_delete = true`. Without this rule, the classic evasive exit would count
   as payload (F16).
4. **No double counting.** An event that triggered a STRONG class is not counted again in
   MEDIUM (F18, F21).
5. **Explicit eligibility and exhaustive classification.** The `eligibility` field and the
   classes `UNGATED_ACTIVATION` (activation without a gate or without new behavior) and
   `CRASH_INVOLVED` are included. Every pair falls into exactly one class.
6. **`telemetry_provenance`** as an enumerated field. `validate_scientific_dataset` must
   reject `SYNTHETIC_FIXTURE`.

## About the reported case (medium_score = 3)

F23 and F24 reproduce output B (child 1, file 1, registry 1, network 1). According to the specification, the
`.exe` file and the Run key are consumed by P3 and P1 and do not count in MEDIUM. What remains is
network (1) and child (1, or 2 if it is a LOLBin). Therefore `medium_score = 3` is correct only if the
child is a LOLBin (F23). With an ordinary child the result is 2 (F24).

## Validation of the set itself

The oracle passes all 24 cases. Mutation test: each defect injected into the oracle causes
the fixtures of the corresponding rule to fail.

| Injected defect | Fixtures that fail |
|---|---|
| LOLBin counts as 1 instead of 2 | F19, F23 |
| double counting STRONG→MEDIUM | F18, F21 |
| WerFault/conhost counted as children | F08 |
| self-delete not recognized | F16 |
| gate ignored | F06 |
| NOT_AVAILABLE treated as observed | F15 |

## Out of scope (next batch)

Stage 2 fixtures (B0, replicas with a 2/3 majority, ablation, promotion to
`VERIFIED_BEHAVIORAL`), `TOMWARE_CRASH`, and benign metrics (functional breakage
by Jaccard).
