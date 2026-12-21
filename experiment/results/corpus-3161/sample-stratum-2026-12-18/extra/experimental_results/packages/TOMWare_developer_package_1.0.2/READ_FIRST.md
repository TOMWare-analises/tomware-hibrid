# TOMWare.M — behavioral package (metric 1.0.2): delivery to the developer

This package only reads telemetry and JSON. **Nothing here changes the Pin countermeasures**
(TOMWare.dll / TOMWare32.dll, flags -ms/-mt/-mo/-mc/-smc_strict).

## Target: the terminal output must look EXACTLY like this

- `examples/terminal/EXPECTED_OUTPUT_1_c87c_real_3.2.0.txt`: the real c87c sample (without Sysmon).
- `examples/terminal/EXPECTED_OUTPUT_2_3.3.0_with_Sysmon_REVERSED_illustrative.txt`: Sysmon + REVERSED (illustrative).

Where it says "(UNCHANGED)", keep the current output. Everything else must come out the same,
character by character. Use `framework/tomware_behavioral_render.py` (`render_behavioral_sections` + `render_verdict_lines`).

## Integration on this host (status)

Applied from the content pasted into the chat (the zip did not reach the worker):

| Item | Status |
|------|--------|
| Gate PASS / DUAL_USE_ONLY / FAIL | OK in `framework/tomware_behavioral_spec.py` |
| Class REVERSED_DUAL_USE | OK |
| Official F07 + F25 | OK — fixtures 25/25 (oracle + production) |
| Render 7.1/7.2 + verdict | OK + integrated into `tomware_orchestrator.py` |
| Real c87c | `DUAL_USE_ONLY` + `EXCLUDED_NO_TELEMETRY` |

```
cd experimental_results/fixtures/behavioral_v101/tomware_fixtures
python run_fixture_tests.py fixtures
python run_fixture_tests.py fixtures --cmd "<python> framework/tomware_behavioral_evaluator.py --fixture {fixture} --out {out}"
```

## Pending items outside this package

- Delta ~+3000 ms in R2
- Guest 3.3.0 Sysmon + noise profile + pilot
- Stage 2 fixtures
