#!/usr/bin/env python3
"""
Terminal rendering of the behavioral evaluator output (behavioral_efficacy_metric 1.0.2).

It only reads JSON and prints text: it doesn't execute anything, it doesn't touch countermeasures. Just stdlib.

Placement in the orchestrator (8-step layout):

    [7/8] Scientific Outcome Validation
        ... 10 dimensions + epistemic separation (existing) ...
        print(render_behavioral_sections(res))            # 7.1 and 7.2

    [8/8] ... FINAL SCIENTIFIC VERDICT (existing)
        Evidence Levels / Efficacy / Heuristic Confidence / Comparison Validity (existing)
        for line in render_verdict_lines(res): print(line) # new lines, same alignment

    [ISOLATED RUN] finished # remains the last line

API:
    render_behavioral_sections(res, ascii_only=None, section_prefix="7.") -> str
    render_verdict_lines(res, ascii_only=None, label_width=22) -> list[str]
    render_sample(res, phase2=None, ascii_only=None, section_prefix="7.") -> str
    render_corpus(results, ascii_only=None, controls=None) -> str

CLI:
    python tomware_behavioral_render.py sample <eval.json> [--phase2 summary.json] [--ascii]
    python tomware_behavioral_render.py integrated <eval.json> [--ascii]
    python tomware_behavioral_render.py corpus <folder|files...> [--controls N] [--ascii] [--include-synthetic]
"""
import argparse
import json
import math
import sys
from pathlib import Path

INACTIVE = {"EARLY_EXIT", "STAGNATE"}

CLAIMS = {
    "REVERSED": "Under the countermeasure, the sample displayed missing payload in the instrumented baseline"
                "(stage 1, N=1)",
    "REVERSED_DUAL_USE": "payload only under the countermeasure, but the evasion signal is only dual-use; "
                         "only enters sensitivity analysis until confirmation with B0",
    "BROKEN": "under the countermeasure, the sample no longer displays payload present in the baseline"
              "(candidate induced breakdown, stage 1, N=1)",
    "CONCORDANT_ACTIVE": "payload in both rounds; the countermeasure did not change the observable result",
    "CONCORDANT_INACTIVE": "no payload in any round; nothing stated about effectiveness",
    "UNGATED_ACTIVATION": "payload only on R2 with no evasion signal observed or no new behavior; "
                          "not attributable to the countermeasure",
    "CRASH_RESOLVED": "R1 crashed and R2 became active; not counted as rollback",
    "CRASH_INVOLVED": "pair with crash; no efficacy claim",
    "OTHER": "inconclusive result; no statement of efficacy",
    "NOT_APPLICABLE": "no behavioral assertion",
}

GATE_NOTE = {
    "PASS": "Tier A observed in R1",
    "DUAL_USE_ONLY": "only dual-use leaves; reversal counts only in sensitivity analysis",
    "FAIL": "no evasion leaf observed in R1",
    "NOT_APPLICABLE": "phase2 leaves unavailable",
}


def _ascii_default():
    enc = (getattr(sys.stdout, "encoding", None) or "").lower()
    return "utf" not in enc


_ASCII_MAP = str.maketrans({"—": "-", "–": "-", "→": "->", "≥": ">=", "≤": "<="})


def _finish(text, ascii_only):
    """In ASCII mode, changes dashes and arrows (Portuguese accents remain: cp1252/cp850 displays them)."""
    return text.translate(_ASCII_MAP) if ascii_only else text


def _box(ascii_only):
    if ascii_only:
        return dict(tl="+", tr="+", bl="+", br="+", h="-", v="|", tm="+", bm="+", lm="+", rm="+", x="+")
    return dict(tl="┌", tr="┐", bl="└", br="┘", h="─", v="│", tm="┬", bm="┴", lm="├", rm="┤", x="┼")


def table(headers, rows, ascii_only, indent="  "):
    b = _box(ascii_only)
    cols = list(zip(headers, *rows)) if rows else [(h,) for h in headers]
    w = [max(len(str(c)) for c in col) for col in cols]

    def line(l, m, r):
        return indent + l + m.join(b["h"] * (x + 2) for x in w) + r

    def row(cells):
        return indent + b["v"] + b["v"].join(f" {str(c):<{w[i]}} " for i, c in enumerate(cells)) + b["v"]

    out = [line(b["tl"], b["tm"], b["tr"]), row(headers), line(b["lm"], b["x"], b["rm"])]
    out += [row(r) for r in rows]
    out.append(line(b["bl"], b["bm"], b["br"]))
    return "\n".join(out)


def _fmt(v):
    if v is None:
        return "NOT_AVAILABLE"
    if isinstance(v, list):
        return ", ".join(v) if v else "—"
    if isinstance(v, bool):
        return "yes" if v else "no"
    if isinstance(v, float):
        return f"{v:.1f}"
    return str(v)


def _counts(c, keys):
    if not isinstance(c, dict):
        return _fmt(c)
    return " / ".join(_fmt(c.get(k, "NOT_AVAILABLE")) for k in keys)


def _exit(r):
    code = r.get("exit_code")
    if isinstance(code, int):
        return f"0x{code & 0xFFFFFFFF:08X}" if code < 0 or code > 0xFFFF else str(code)
    return None


def _gate_text(res, phase2=None):
    gate = res.get("signal_tier_gate", "NOT_AVAILABLE")
    s = gate
    if gate == "PASS" and phase2 and phase2.get("tier_a"):
        s += f" (Tier A: {', '.join(phase2['tier_a'])})"
    elif gate in GATE_NOTE:
        s += f" ({GATE_NOTE[gate]})"
    if res.get("eligibility") == "EXCLUDED_NO_TELEMETRY":
        s += " → priority for rerun with Sysmon" if gate == "PASS" else " → no rerun priority"
    return s


def _pair_text(res):
    cls = res.get("pairwise_class", "NOT_AVAILABLE")
    R1, R2 = res["rounds"]["R1"], res["rounds"]["R2"]
    if cls in ("NOT_APPLICABLE", "NOT_AVAILABLE") or not isinstance(R1.get("state"), str):
        return cls
    s = f"{cls}  ({R1.get('state')} → {R2.get('state')}"
    if cls in ("REVERSED", "REVERSED_DUAL_USE") and isinstance(R2.get("strong_classes"), list):
        novel = [c.split("_")[0] for c in R2["strong_classes"] if c not in (R1.get("strong_classes") or [])]
        if novel:
            s += f", new: {', '.join(novel)}"
    return s + ")"


def _claim(res):
    cls = res.get("pairwise_class", "NOT_AVAILABLE")
    c = CLAIMS.get(cls, CLAIMS["OTHER"])
    if cls == "NOT_APPLICABLE":
        c += f" (motivo: {res.get('eligibility', 'NOT_AVAILABLE')})"
    return c


def _l3_text(res):
    l3 = res.get("L3", "NOT_AVAILABLE")
    if l3 == "NOT_VERIFIED" and res.get("pairwise_class") in ("REVERSED", "REVERSED_DUAL_USE", "BROKEN"):
        l3 += " → candidate for stage 2 (B0 + N=3 + ablation)"
    return l3


def render_behavioral_sections(res, ascii_only=None, section_prefix="7."):
    """Blocks <prefix>1 (behavioral result) and <prefix>2 (payload evidence)."""
    if ascii_only is None:
        ascii_only = _ascii_default()
    R1, R2 = res["rounds"]["R1"], res["rounds"]["R2"]
    p = section_prefix
    out = []

    prov = res.get("telemetry_provenance", "NOT_AVAILABLE")
    if prov == "SYNTHETIC_FIXTURE":
        out += [" !! telemetry_provenance=SYNTHETIC_FIXTURE: NOT OBSERVED TELEMETRY; "
                "do not use in aggregates or in the article !!", ""]
    elif prov != "OBSERVED":
        out += [f" (notice: telemetry_provenance={prov}; real samples must declare OBSERVED)", ""]

    out.append(f"  [{p}1 BEHAVIORAL OUTCOME (Sysmon) — R1 Pin Baseline vs R2 TOMWare.M | "
               f"{res.get('metric_version', 'metric NOT_AVAILABLE')}]")
    if R1.get("behavior_collection") == "NOT_AVAILABLE" and R2.get("behavior_collection") == "NOT_AVAILABLE":
        out.append("   R1: NOT_AVAILABLE   R2: NOT_AVAILABLE   (protocol without Sysmon collection)")
        out.append(f" [{p}2 PAYLOAD EVIDENCE] NOT_AVAILABLE")
        return _finish("\n".join(out), ascii_only)

    def term(r):
        t = r.get("t_end_ms")
        s = _fmt(r.get("termination"))
        if isinstance(t, (int, float)):
            s += f" @ {t:.1f} ms"
        ex = _exit(r)
        return s + (f" (exit {ex})" if ex and ex != "0" else "")

    def state(r):
        s = _fmt(r.get("state"))
        return s + ("  (inactive)" if s in INACTIVE else "")

    rows = [
        ("Sysmon collection", _fmt(R1.get("behavior_collection")), _fmt(R2.get("behavior_collection"))),
        ("Termination", term(R1), term(R2)),
        ("Crash attribution", _fmt(R1.get("crash_attribution")), _fmt(R2.get("crash_attribution"))),
        ("Self-delete", _fmt(R1.get("self_delete")), _fmt(R2.get("self_delete"))),
        ("STRONG", _fmt(R1.get("strong_classes")), _fmt(R2.get("strong_classes"))),
        ("MEDIUM score", _fmt(R1.get("medium_score")), _fmt(R2.get("medium_score"))),
        ("child/file/reg/net", _counts(R1.get("counts"), ["child", "file", "reg", "net"]),
         _counts(R2.get("counts"), ["child", "file", "reg", "net"])),
        ("inj/pipe", _counts(R1.get("counts"), ["inj", "pipe"]), _counts(R2.get("counts"), ["inj", "pipe"])),
        ("ROUND STATE", state(R1), state(R2)),
    ]
    out.append(table(("Campo", "R1 Pin Baseline", "R2 Pin + TOMWare.M"), rows, ascii_only))

    out += ["", f" [{p}2 PAYLOAD EVIDENCE — R2 (new classes compared to R1)]"]
    ev = R2.get("evidence")
    if not isinstance(ev, list):
        out.append(" evidence: NOT_AVAILABLE (the evaluator did not export rounds.R2.evidence)")
    else:
        r1_strong = set(R1["strong_classes"]) if isinstance(R1.get("strong_classes"), list) else set()
        ev = [e for e in ev if e.get("class") not in r1_strong]
        if not ev:
            out.append(" — no new evidence in R2")
        else:
            out.append(f"   {'Time(ms)':>9}  {'Class':<28} {'Sysmon':<7} Evidence")
            for e in ev:
                t = e.get("t_ms")
                tstr = f"{t:9.1f}" if isinstance(t, (int, float)) else f"{'n/a':>9}"
                out.append(f"   {tstr}  {e.get('class', '?'):<28} EID {str(e.get('eid', '?')):<3} {e.get('detail', '')}")
    return _finish("\n".join(out), ascii_only)


def render_verdict_lines(res, ascii_only=None, label_width=22):
    """Rows for existing FINAL SCIENTIFIC VERDICT (same 'Label: value' style)."""
    if ascii_only is None:
        ascii_only = _ascii_default()
    kv = [
        ("Behavior Eligibility", res.get("eligibility", "NOT_AVAILABLE")),
        ("Signal Tier Gate", _gate_text(res)),
        ("Pairwise Class", _pair_text(res)),
        ("L3 Status", _l3_text(res)),
        ("Allowed Claim", f"\"{_claim(res)}\""),
    ]
    return [_finish(f" {k + ':':<{label_width}} {v}", ascii_only) for k, v in kv]


def render_sample(res, phase2=None, ascii_only=None, section_prefix="7."):
    """Single version (review): blocks + epistemic verdict with L1/L2 from phase2."""
    if ascii_only is None:
        ascii_only = _ascii_default()
    out = [render_behavioral_sections(res, ascii_only, section_prefix), "",
           "  [BEHAVIORAL VERDICT — EPISTEMIC LEVELS]"]
    l1 = l2 = "NOT_AVAILABLE (ver [6/8])"
    if phase2:
        if phase2.get("l1_leaves") is not None:
            l1 = (f"{len(phase2['l1_leaves'])} leaves ({', '.join(phase2['l1_leaves'])})"
                  if phase2["l1_leaves"] else "no leaf observed")
        if phase2.get("countermeasures_applied") is not None:
            l2 = (f"COUNTERMEASURE_APPLIED ({', '.join(phase2['countermeasures_applied'])})"
                  if phase2["countermeasures_applied"] else "no countermeasure applied")
    kv = [("eligibility", res.get("eligibility", "NOT_AVAILABLE")), ("signal_tier_gate", _gate_text(res, phase2)),
          ("pairwise_class", _pair_text(res)), ("L1 Observation", l1), ("L2 Intervention", l2),
          ("L3 Effect", _l3_text(res)), ("Assertion allowed", f"\"{_claim(res)}\"")]
    out += [f"   {k:<19}: {v}" for k, v in kv]
    return _finish("\n".join(out), ascii_only)


def render_integrated_preview(res, ascii_only=None):
    """Docking preview: [7/8] with 7.1/7.2 and the single FINAL SCIENTIFIC VERDICT."""
    if ascii_only is None:
        ascii_only = _ascii_default()
    bar = "=" * 52
    out = ["[7/8] Scientific Outcome Validation",
           " ... 10 dimensions + epistemic separation (existing) ...", "",
           render_behavioral_sections(res, ascii_only), "",
           "[8/8] Reproducibility, Integrity & Dataset Export",
           "  ... (existing) ...", bar, " FINAL SCIENTIFIC VERDICT", bar,
           " Evidence Levels:       (existing)",
           " Efficacy (L3 only):    (existing)",
           " Heuristic Confidence:  (existing)",
           " Comparison Validity:   (existing)"]
    out += render_verdict_lines(res, ascii_only)
    out += [bar, "[ISOLATED RUN] finished"]
    return _finish("\n".join(out), ascii_only)


def wilson(k, n, z=1.959964):
    if n == 0:
        return None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return p, max(0.0, c - h), min(1.0, c + h)


def mcnemar_exact(b, c):
    n = b + c
    if n == 0:
        return None
    k = min(b, c)
    tail = sum(math.exp(math.lgamma(n + 1) - math.lgamma(i + 1) - math.lgamma(n - i + 1) - n * math.log(2))
               for i in range(k + 1))
    return min(1.0, 2 * tail)


def _pct(t):
    if t is None:
        return "NOT_APPLICABLE (n=0)"
    p, lo, hi = t
    return f"{100 * p:5.1f}%   95% CI Wilson [{100 * lo:4.1f}%, {100 * hi:4.1f}%]"


def render_corpus(results, ascii_only=None, controls=None):
    if ascii_only is None:
        ascii_only = _ascii_default()
    synth = [r for r in results if r.get("telemetry_provenance") == "SYNTHETIC_FIXTURE"]
    obs = [r for r in results if r.get("telemetry_provenance") != "SYNTHETIC_FIXTURE"]
    unk = [r for r in obs if r.get("telemetry_provenance") != "OBSERVED"]
    mal = [r for r in obs if r.get("eligibility") != "EXCLUDED_NOT_MALWARE"]
    ben = [r for r in obs if r.get("eligibility") == "EXCLUDED_NOT_MALWARE"]
    version = next((r.get("metric_version") for r in results if r.get("metric_version")), "NOT_AVAILABLE")

    out = [f"[CORPUS SUMMARY — {version} | stage 1 | N=1 per round]",
           f" malware: {len(mal)}   benign: {len(ben)}   SYNTHETIC rejected: {len(synth)}"]
    if synth and not obs:
        out.append(" !! synthetic fixtures only: no valid aggregates for article !!")
    if unk:
        out.append(f" warning: {len(unk)} sample(s) without telemetry_provenance=OBSERVED (aggregated; correct in evaluator)")

    def count(items, key):
        d = {}
        for r in items:
            v = r.get(key, "NOT_AVAILABLE")
            d[v] = d.get(v, 0) + 1
        return d

    el = count(mal, "eligibility")
    out += ["", " Eligibility (malware)"]
    for k in ("ELIGIBLE", "EXCLUDED_INVALID", "EXCLUDED_PIN_CRASH", "EXCLUDED_NO_TELEMETRY",
              "EXCLUDED_COMPARISON_INVALID"):
        out.append(f"   {k:<28}{el.get(k, 0):>6}")
    nt = [r for r in mal if r.get("eligibility") == "EXCLUDED_NO_TELEMETRY"]
    if nt:
        g = count(nt, "signal_tier_gate")
        out.append(f" reexecution with Sysmon: {g.get('PASS', 0)} priority (Tier A) | "
                   f"{g.get('DUAL_USE_ONLY', 0)} dual-use | {g.get('FAIL', 0)} no signal")

    elig = [r for r in mal if r.get("eligibility") == "ELIGIBLE"]
    pc = count(elig, "pairwise_class")
    out += ["", f" Pairwise (ELIGIBLE = {len(elig)})"]
    left = ["REVERSED", "REVERSED_DUAL_USE", "BROKEN", "UNGATED_ACTIVATION", "CRASH_INVOLVED"]
    right = ["CONCORDANT_ACTIVE", "CONCORDANT_INACTIVE", "CRASH_RESOLVED", "OTHER", ""]
    for l, r in zip(left, right):
        rs = f"{r:<20}{pc.get(r, 0):>6}" if r else ""
        out.append(f"   {l:<20}{pc.get(l, 0):>6}     {rs}".rstrip())

    st = lambda r, k: r["rounds"][k]["state"]  # noqa: E731
    r1_inactive = [r for r in elig if st(r, "R1") in INACTIVE]
    r1_active = [r for r in elig if st(r, "R1") == "ACTIVE"]
    rev, rdu, brk = pc.get("REVERSED", 0), pc.get("REVERSED_DUAL_USE", 0), pc.get("BROKEN", 0)
    paired = [r for r in elig if "INCONCLUSIVE" not in (st(r, "R1"), st(r, "R2"))]
    bb = sum(1 for r in paired if st(r, "R1") != "ACTIVE" and st(r, "R2") == "ACTIVE")
    cc = sum(1 for r in paired if st(r, "R1") == "ACTIVE" and st(r, "R2") != "ACTIVE")
    n_in = len(r1_inactive)

    out += ["", " Metrics"]
    out.append(f"   ERR       = {rev:>4} / {n_in:<4} (R1 inactive) = {_pct(wilson(rev, n_in))}")
    out.append(f"   ERR_sens  = {rev + rdu:>4} / {n_in:<4} (+dual-use)   = {_pct(wilson(rev + rdu, n_in))}")
    out.append(f"   IBR       = {brk:>4} / {len(r1_active):<4} (R1 ACTIVE)   = {_pct(wilson(brk, len(r1_active)))}")
    p = mcnemar_exact(bb, cc)
    if p is None:
        out.append("   Exact McNemar: NOT_APPLICABLE (b + c = 0)")
    else:
        if bb > 0 and cc > 0:
            orr, se = bb / cc, math.sqrt(1 / bb + 1 / cc)
            or_s = (f"OR={orr:.2f} 95% CI [{math.exp(math.log(orr) - 1.96 * se):.2f}, "
                    f"{math.exp(math.log(orr) + 1.96 * se):.2f}]")
        else:
            or_s = "OR=NOT_APPLICABLE (b or c = 0)"
        out.append(f"   Exact McNemar (ACTIVE R1 x R2): b={bb} c={cc}  "
                   f"{'p < 1e-6' if p < 1e-6 else f'p = {p:.4g}'}  {or_s}")

    if ben:
        with_codes = [r for r in ben if isinstance(r["rounds"]["R1"].get("exit_code"), int)
                      and isinstance(r["rounds"]["R2"].get("exit_code"), int)]
        if with_codes:
            brk_b = sum(1 for r in with_codes
                        if r["rounds"]["R1"]["exit_code"] != r["rounds"]["R2"]["exit_code"]
                        or (st(r, "R2") == "CRASH" and st(r, "R1") != "CRASH"))
            out.append(f" Benign: functional break {brk_b}/{len(with_codes)} = "
                       f"{_pct(wilson(brk_b, len(with_codes)))}  (new exit code or crash; Jaccard pending)")
        else:
            out.append(" Benign: functional break NOT_AVAILABLE (exit_code missing per round)")
        fp = [r for r in ben if r.get("signal_tier_gate") == "PASS"]
        out.append(f" Benign: gate PASS (FP Tier A proxy) {len(fp)}/{len(ben)} = {_pct(wilson(len(fp), len(ben)))}")

    pool = pc.get("CONCORDANT_ACTIVE", 0) + pc.get("CONCORDANT_INACTIVE", 0)
    if controls is None:
        controls = min(pool, max(50, math.ceil(0.10 * pool))) if pool else 0
    out += ["", f" Stage 2 → {rev} REVERSED + {rdu} REVERSED_DUAL_USE + {brk} BROKEN + "
                f"{controls} controls to be scheduled (B0, N=3, ablation)"]
    l3 = count(elig, "L3")
    ver = sum(v for k, v in l3.items() if str(k).startswith("VERIFIED"))
    out.append(f" L3: VERIFIED_* = {ver}  |  REFUTED = {l3.get('REFUTED', 0)}  |  "
               f"NOT_VERIFIED = {l3.get('NOT_VERIFIED', 0)}")
    return _finish("\n".join(out), ascii_only)


def _load(paths):
    files = []
    for p in paths:
        p = Path(p)
        files += sorted(p.rglob("*behavioral_eval*.json")) if p.is_dir() else [p]
    res = []
    for f in files:
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
            if isinstance(data, dict) and "samples" in data:
                res.extend(data["samples"])
            else:
                res.append(data)
        except (OSError, json.JSONDecodeError) as e:
            print(f"[render] skipped {f}: {e}", file=sys.stderr)
    return res


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="mode", required=True)
    s = sub.add_parser("sample")
    s.add_argument("eval_json")
    s.add_argument("--phase2")
    s.add_argument("--ascii", action="store_true")
    i = sub.add_parser("integrated")
    i.add_argument("eval_json")
    i.add_argument("--ascii", action="store_true")
    c = sub.add_parser("corpus")
    c.add_argument("paths", nargs="+")
    c.add_argument("--controls", type=int)
    c.add_argument("--ascii", action="store_true")
    c.add_argument("--include-synthetic", action="store_true",
                   help="treat fixtures as OBSERVED (just to test rendering)")
    a = ap.parse_args()

    asc = True if a.ascii else None
    if a.mode in ("sample", "integrated"):
        data = json.loads(Path(a.eval_json).read_text(encoding="utf-8"))
        res = data["samples"][0] if isinstance(data, dict) and "samples" in data else data
        if a.mode == "sample":
            ph = json.loads(Path(a.phase2).read_text(encoding="utf-8")) if a.phase2 else None
            print(render_sample(res, ph, asc))
        else:
            print(render_integrated_preview(res, asc))
    else:
        res = _load(a.paths)
        if a.include_synthetic:
            res = [dict(r, telemetry_provenance="OBSERVED") for r in res]
        print(render_corpus(res, asc, a.controls))


if __name__ == "__main__":
    main()
