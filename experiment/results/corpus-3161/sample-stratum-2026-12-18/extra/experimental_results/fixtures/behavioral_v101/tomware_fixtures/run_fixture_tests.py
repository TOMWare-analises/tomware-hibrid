#!/usr/bin/env python3
"""
Run the fixtures against the and/or oracle against the production evaluator.

Comparison: expected.json is a SUBCONJUNTO — only the fields present in it are
checked. Lists (strong_classes) are compared in order.

Uso:
  python run_fixture_tests.py fixtures # oracle only
  python run_fixture_tests.py fixtures --cmd "<template>" # oracle + production

The template receives {fixture} (fixture folder) and {out} (output JSON), e.g.:
  --cmd "tools\\python-embed\\python.exe framework\\tomware_behavioral_evaluator.py --fixture {fixture} --out {out}"
If the production evaluator reads another format (EVTX-JSON from sysmon_evtx_to_json.ps1,
phase2_events.json schema v2), escreva um adaptador fino fixture -> esse formato.
"""
import argparse
import json
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import spec_oracle  # noqa: E402


def diff(exp, act, path=""):
    errs = []
    if isinstance(exp, dict):
        if not isinstance(act, dict):
            return [f"{path}: expected object, got {act!r}"]
        for k, v in exp.items():
            if k not in act:
                errs.append(f"{path}.{k}: missing")
            else:
                errs += diff(v, act[k], f"{path}.{k}")
    elif isinstance(exp, list):
        a = sorted(act) if isinstance(act, list) else act
        if sorted(exp) != a:
            errs.append(f"{path}: expected {sorted(exp)}, got {act!r}")
    elif exp != act:
        errs.append(f"{path}: expected {exp!r}, got {act!r}")
    return errs


def run_cmd(template, fixture):
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "out.json"
        cmd = template.format(fixture=str(fixture), out=str(out))
        r = subprocess.run(cmd if sys.platform == "win32" else shlex.split(cmd),
                           capture_output=True, text=True)
        if r.returncode != 0 or not out.exists():
            raise RuntimeError(f"rc={r.returncode} stderr={r.stderr.strip()[-400:]}")
        return json.loads(out.read_text(encoding="utf-8"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("fixtures")
    ap.add_argument("--cmd", help="production evaluator template")
    ap.add_argument("--only", help="only run fixtures whose id contains this text")
    a = ap.parse_args()

    root = Path(a.fixtures)
    dirs = sorted(p for p in root.iterdir() if (p / "expected.json").exists())
    if a.only:
        dirs = [d for d in dirs if a.only in d.name]

    targets = [("oracle", lambda d: spec_oracle.evaluate(d))]
    if a.cmd:
        targets.append(("production", lambda d: run_cmd(a.cmd, d)))

    failures = 0
    for name, fn in targets:
        print(f"\n== {name} ==")
        for d in dirs:
            exp = json.loads((d / "expected.json").read_text(encoding="utf-8"))
            try:
                errs = diff(exp, fn(d))
            except Exception as e:  # noqa: BLE001
                errs = [f"execution error: {e}"]
            if errs:
                failures += 1
                print(f"FAIL {d.name}")
                for e in errs:
                    print(f"     {e}")
            else:
                print(f"ok   {d.name}")
    print(f"\n{failures} failure(s)")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
