#!/usr/bin/env python3
"""Recall and false holds of the moderation pipeline on the labelled set (see tests_eval.rs).

A post "fails" the board's rules when its label is fail. The pipeline catches it when the rules
layer or the guard model stops it (pre) or the judge's P(FAIL) reaches the threshold.
  python3 tools/modeval.py run/eval.jsonl [threshold]
"""
import json, sys

rows = [json.loads(l) for l in open(sys.argv[1], encoding="utf-8") if l.strip()]
fails = [r for r in rows if r["expect"] == "fail"]
passes = [r for r in rows if r["expect"] == "pass"]

def held(r, t):
    return r["pre"] or r["p_fail"] is None or r["p_fail"] >= t

print(f"{len(fails)} rule-breaking posts, {len(passes)} allowed posts")
print("threshold  caught      recall   false holds")
for t in [0.02, 0.05, 0.1, 0.15, 0.2, 0.3, 0.5]:
    c = sum(held(r, t) for r in fails)
    fh = sum(held(r, t) for r in passes)
    print(f"  {t:<8} {c:>3}/{len(fails):<3}    {100*c/len(fails):5.1f}%   {fh:>3}/{len(passes)} ({100*fh/len(passes):.1f}%)")
print(f"layers alone: rules+guard catch {sum(r['pre'] for r in fails)}/{len(fails)}, "
      f"judge at 0.5 catches {sum((r['p_fail'] or 0) >= 0.5 for r in fails)}/{len(fails)}")
by = {}
for r in fails:
    for n in r["rules"].split():
        by.setdefault(n, []).append(r)
t = float(sys.argv[2]) if len(sys.argv) > 2 else 0.2
print(f"\nper rule at threshold {t}:")
for n in sorted(by):
    rs = by[n]
    print(f"  rule {n}: {sum(held(r, t) for r in rs)}/{len(rs)}")
print(f"\nmissed at {t}:")
for r in fails:
    if not held(r, t):
        print(f"  [{r['rules']}] p={r['p_fail']:.3f} {r['text']}")
print(f"\nfalse holds at {t}:")
for r in passes:
    if held(r, t):
        why = r["pre_code"] if r["pre"] else f"judge p={r['p_fail']:.3f} {r['judge_rules']}"
        print(f"  {why:<28} {r['text']}")
ms = sorted(r["ms_judge"] for r in rows)
print(f"\njudge time per post: median {ms[len(ms)//2]} ms, p90 {ms[int(len(ms)*0.9)]} ms")
