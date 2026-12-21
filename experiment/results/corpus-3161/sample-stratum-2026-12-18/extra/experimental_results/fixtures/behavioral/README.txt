Behavioral efficacy reference evaluator (collaborator metric v1.1-draft)

Scripts:
  scripts/sysmon_evtx_to_json.ps1     — EVTX → normalized JSON
  scripts/evaluate_behavioral_one.ps1 — one-sample runner
  framework/tomware_behavioral_evaluator.py

Python host:
  tools/python-embed/python.exe

Outputs from 00d3f42dc0c6527d test:
  out_00d3_as_is.json                 — real corpus artifacts, Sysmon NOT_AVAILABLE (3.2.0)
  out_00d3_with_sysmon_fixture.json   — same phase2/hybrid + SYNTHETIC Sysmon (pipeline proof)

Important:
  REVERSED from stage-1 does NOT auto-promote L3 to VERIFIED_BEHAVIORAL.
  L3 VERIFIED_BEHAVIORAL requires stage-2 confirmation (B0 / replicates) per schema.
