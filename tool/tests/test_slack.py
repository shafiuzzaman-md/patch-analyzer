#!/usr/bin/env python3
"""test_slack.py -- the zero-slack domain is the engine's to enforce, not the harness's.

A run that is counted needs its domain to be exactly the declared input, so what
the harness allocated past the declared end is pinned. A harness that pins nothing
itself must be counted over the same domain as one that does: at vp_bound_set the
engine pins every byte the harness made symbolic outside [base, E). Without that
the cells sum to the declared input times every value of the slack, and the run
ends in COUNT_MISMATCH.
"""
import json, os, re, subprocess, sys, tempfile, shutil
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")     # the target these checks are written against
os.environ.setdefault("VP_HARNESS", "reference")   # never spend agent rounds in a test
sys.path.insert(0, L.PATCH_IMPACT_ANALYSIS)
import count                                                                       # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

tmp = tempfile.mkdtemp(prefix="vp_slack_")
try:
    work_root = os.path.join(tmp, "work"); os.makedirs(work_root)
    ref = open(os.path.join(L.CONTRACT_SYNTHESIS, "harness_reference.c")).read()
    bare = re.sub(r"#ifdef VP_ZERO_SLACK\n.*?#endif\n", "", ref, flags=re.S)
    assert "VP_ZERO_SLACK" not in bare and "klee_make_symbolic" in bare
    hpath = os.path.join(work_root, "harness_bare.c")       # where a contract's harness may live
    with open(hpath, "w") as fh:
        fh.write(bare)
    env = dict(os.environ, VP_WORK_ROOT=work_root, VP_TARGET="strntol")
    env.pop("VP_ZERO_SLACK", None)
    print("[a harness that pins nothing past the declared end]")
    r = subprocess.run([sys.executable, L.script("contract.py"), "2", hpath], env=env, capture_output=True, text=True)
    check("the contract is derived from it", r.returncode == 0 and "ADMITTED" in r.stdout, r.stdout[-600:] + r.stderr[-400:])
    r = subprocess.run([sys.executable, L.script("run.py"), "patched", "-", "2"], env=dict(env, VP_ZERO_SLACK="1"),
                       capture_output=True, text=True)
    check("the patch is judged under the zero-slack domain", r.returncode == 0 and "VERDICT: Complete fix and functionally equivalent" in r.stdout,
          r.stdout[-600:] + r.stderr[-400:])
    work = os.path.join(work_root, "work_strntol_patched_N2_zs")
    handoff = json.load(open(os.path.join(work, "handoff.json")))
    outdir = os.path.join(work, "kleeout")
    per, fb, unknown, _, _ = count.impact(outdir, count.declared_arrays(outdir), handoff)
    total = sum(per.values()) if per else None
    check("and the cells sum to the domain of declared inputs, the slack pinned by the engine",
          per is not None and total == handoff["domain"] == 65536, f"cells {per}, total {total}, domain {handoff['domain']}, {fb}")
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
