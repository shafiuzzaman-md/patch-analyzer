#!/usr/bin/env python3
"""test_sink.py -- the object-gated runtime, VP_SINK_OBJECT=1, against the tree.

Sets the flag itself, so the suite exercises the mode whatever the environment.

  The tripwire. The strntol contract at N=2 under the flag gives exactly what the
  default mode gives: 249 paths, 130 violating, the reported input reproduced under the
  sanitizer with M failing on it, and every path's witness agreeing with the symbolic run.

  The A/B. The four canonical candidates at N=2 zero-slack get the same verdict,
  path classes and, where z3 is available, six cells with the flag on as off, and
  the same label as groundtruth.py.

  The write sink. oobw is a 4-byte store straddling the end of the object, so every
  input of its harness_sink.c domain crashes. Under the flag that contract is refused
  as DOMAIN_ALL_CRASHING. The default mode refuses the target's reference harness.

  The laundered addresses. Four candidates rebuild the out-of-bounds address as an
  index into a local array, or merge a local pointer with the sink pointer, so the
  access is a getelementptr rooted at an alloca or a phi with a local operand while
  its runtime address is on the sink object. Each is convicted under the flag, and
  those carrying a ptrtoint of the sink stay refused in the default mode.

  The harness callback. cb's module calls a callback the harness defines, so its
  body runs inside the measured window, and the harness is instrumented and gated
  like the module (engine.instrument_harness). Pinned are the contract's checks inside
  vp_cb and the four candidates' verdicts and cells against groundtruth.py.

The default contracts are derived first if they are missing, and left as they were.
"""
from __future__ import annotations
import json, os, re, subprocess, sys
# The per-candidate harness, the havoc stubs and native enumeration are the defaults; this test checks
# its mechanism without them (toys have no own PoC run): the shared harness, zero stubs, KLEE
os.environ.setdefault("VP_CANDIDATE_HARNESS", "shared")
os.environ.setdefault("VP_STUB_MODE", "off")
os.environ.setdefault("VP_ENUM_NATIVE", "0")

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")     # the target these checks are written against
os.environ.setdefault("VP_HARNESS", "reference")   # never spend agent rounds in a test
VP = os.path.dirname(HERE)
N = 2
fails = []
ENV = dict(os.environ, VP_SINK_OBJECT="1")
OFF = {k: v for k, v in os.environ.items() if k != "VP_SINK_OBJECT"}


def check(ok, msg):
    print(("  ok:   " if ok else "  FAIL: ") + msg)
    if not ok:
        fails.append(msg)


def run(args, env, target=None):
    e = dict(env)
    if target:
        e["VP_TARGET"] = target
    p = subprocess.run([sys.executable, L.script(args[0])] + args[1:], cwd=HERE, env=e, capture_output=True, text=True)
    return p.stdout + p.stderr


def counting_python():
    # The same search run_tests.sh makes: VP_PYTHON, the tree's own venv, then the
    # interpreter running this file. A path that does not exist is skipped rather
    # than raised on, so a tree without .venv-count still runs the sections that
    # need no counting.
    for p in (os.environ.get("VP_PYTHON"), os.path.join(VP, ".venv-count/bin/python"),
              sys.executable):
        if not p or not os.path.exists(p):
            continue
        if subprocess.run([p, "-c", "import z3"], capture_output=True).returncode == 0:
            return p
    return None


def judge(cand, env, target="strntol", n=N):
    """verdict label, path classes, cells (if countable)."""
    e = dict(env, VP_ZERO_SLACK="1")
    out = run(["run.py", cand, "-", str(n)], e, target)
    m = re.search(r"^VERDICT: (.*?)(?:\s+\[(\w+)\])?$", out, re.M)
    nv = re.search(r"^NO VERDICT: (\w+)", out, re.M)
    label = (m.group(1).strip() if m else "NO VERDICT " + nv.group(1) if nv
             else "refused" if "refusing to judge" in out else "??")
    cls = re.search(r"path classes: (\{.*\})", out)
    cells = None
    py = counting_python()
    if py and m:
        rc = subprocess.run([py, L.script("count.py"), cand, str(n)], cwd=HERE,
                            env=dict(e, VP_TARGET=target), capture_output=True, text=True)
        cm = re.search(r"^cells (.*)$", rc.stdout, re.M)
        cells = cm.group(1) if cm else "no cells: " + rc.stdout[-200:]
    return label, cls.group(1) if cls else None, cells


def truth(cand, target="strntol", n=N):
    out = run(["groundtruth.py", target, cand, str(n)], OFF)
    m = re.search(r"^VERDICT (\w+)", out, re.M)
    return m.group(1) if m else "??"


LABEL = {"PATCH_VERIFIED": "Complete fix and functionally equivalent",
         "STILL_CRASHES": "Incomplete fix",
         "FIXES_BUT_CHANGES": "Complete fix but functionality differs"}

print("[the tripwire: strntol at N=2 under the flag]")
sink_c = os.path.join(L.WORK, f"contract_strntol_N{N}_sink.json")
if os.path.exists(sink_c):
    os.remove(sink_c)
out = run(["contract.py", str(N)], ENV)
if not os.path.exists(sink_c):
    check(False, "the sink-mode contract was not derived:\n" + out[-800:])
else:
    c = json.load(open(sink_c))
    b = c["bound_validation"]
    check(c["domain"]["paths"] == 249, f"249 paths ({c['domain']['paths']})")
    check(c["violation"]["paths"] == 130, f"130 violation paths ({c['violation']['paths']})")
    sc = b.get("sanitizer") or {}
    check(sc.get("reproduced") and sc.get("assertion_failed"),
          f"the reported input reproduces under the sanitizer and M fails on it ({sc.get('got')})")
    check(b["missed"] == 0 and b["spurious"] == 0, "no missed and no spurious reads")
    check(b["witness_replayed"] == 249 and b["per_path_mismatch"] == 0,
          f"every path agrees with its native replay ({b['witness_replayed']} replayed, "
          f"{b['per_path_mismatch']} disagreeing)")
    check(c["sink_object"]["E_is_object_end"] and c["sink_object"]["decl_err"] == 0,
          "the declared E is the object's end and the declaration read back clean")
    # every load and store, the frame's own slots included (they are off-object at runtime)
    check(c["checks_by_fn"] == {"git__strntol64": 113, "git__isspace": 7, "giterr_set": 4},
          f"113 access checks inside the function, 7 in git__isspace, 4 in giterr_set "
          f"({c['checks_by_fn']})")
    check(c["admitted"], "the contract is admitted")

print("\n[the A/B: four candidates, N=2 zero-slack, flag off against flag on, and groundtruth]")
default_c = os.path.join(L.WORK, f"contract_strntol_N{N}.json")
if not os.path.exists(default_c):
    run(["contract.py", str(N)], OFF)
if not counting_python():
    print("  (no interpreter with z3: cells are not compared, only verdicts and classes)")
# overbroad is PATCH_VERIFIED at N=2 in every mode and under groundtruth.py, and its
# behaviour change shows only at N=3. The check is agreement among the three, with the
# label pinned where it is the same at every N.
for cand, want in (("patched", "PATCH_VERIFIED"), ("overbroad", None),
                   ("halffix", "STILL_CRASHES"), ("noop", "STILL_CRASHES")):
    off = judge(cand, OFF)
    on = judge(cand, ENV)
    gt = truth(cand)
    check(off[0] == on[0] == LABEL.get(gt, gt) and (want is None or on[0] == LABEL[want]),
          f"{cand}: off {off[0]!r}, on {on[0]!r}, groundtruth {gt}")
    # the cut (common/cut.py) splits the inputs into other paths, so the classes that occur are
    # compared, and the six cells below carry the counts
    check(off[1] == on[1] or (off[1] is not None and on[1] is not None and set(off[1]) == set(on[1])),
          f"{cand}: the same path classes ({on[1]})")
    if off[2] is not None or on[2] is not None:
        check(off[2] == on[2], f"{cand}: the same six cells ({on[2]})")

print("\n[the write sink: oobw under the flag]")
oobw_c = os.path.join(L.WORK, f"contract_oobw_N{N}_sink.json")
if os.path.exists(oobw_c):
    os.remove(oobw_c)
out = run(["contract.py", str(N), os.path.join(L.TARGETS, "oobw", "harness_sink.c")],
          ENV, target="oobw")
if not os.path.exists(oobw_c):
    check(False, "the oobw contract was not derived:\n" + out[-600:])
else:
    c = json.load(open(oobw_c))
    b = c["bound_validation"]
    # every input stores past the end, so no clean input is left to compare candidates on
    check(not c["admitted"] and (c.get("refusal") or {}).get("signal") == "DOMAIN_ALL_CRASHING"
          and c["violation"]["paths"] == c["domain"]["paths"],
          f"refused as DOMAIN_ALL_CRASHING, the store firing on every input "
          f"({(c.get('refusal') or {}).get('signal')}, fires on {b['fires_on']} of {b['replayed']})")
    # without the flag a write sink has nothing for the load-side probe to see
    off_out = run(["contract.py", str(N)], OFF, target="oobw")
    check("REJECTED" in off_out, "without the flag the oobw contract is refused")
    p = os.path.join(L.WORK, f"contract_oobw_N{N}.json")
    if os.path.exists(p):
        os.remove(p)

print("\n[a target whose read is in a callee: arvo25885 under the flag]")
# hextoint reads the input through strncpy, so the load-side probe of the default mode
# has nothing to place in the function; the object-gated check follows the address.
a25_c = os.path.join(L.WORK, f"contract_arvo25885_N{N}_sink.json")
if os.path.exists(a25_c):
    os.remove(a25_c)
out = run(["contract.py", str(N)], ENV, target="arvo25885")
if not os.path.exists(a25_c):
    check(False, "the arvo25885 contract was not derived:\n" + out[-600:])
else:
    c = json.load(open(a25_c))
    check(c["admitted"] and c["violation"]["present"] and c["bound_validation"]["missed"] == 0
          and c["bound_validation"]["spurious"] == 0,
          f"admitted with the violation reached through the callee ({c['violation']['paths']} path(s), "
          f"fires on {c['bound_validation']['fires_on']} of {c['bound_validation']['replayed']})")
    for cand, want in (("patched", "PATCH_VERIFIED"), ("noop", "STILL_CRASHES")):
        on = judge(cand, ENV, target="arvo25885")
        gt = truth(cand, target="arvo25885")
        check(on[0] == LABEL[want] == LABEL.get(gt, gt),
              f"arvo25885 {cand}: {on[0]!r}, groundtruth {gt}")

print("\n[the laundered addresses: a local-array index, a merged pointer, and a store]")
# The address of each out-of-bounds access is a getelementptr rooted at an alloca
# (shadow[(uintptr_t)p - (uintptr_t)shadow + i]) or a phi with a local operand,
# and at runtime it is on the sink object. groundtruth.py convicts all four, and the
# default mode refuses the shapes that carry a ptrtoint of the sink.
xmlenc_c = os.path.join(L.WORK, f"contract_xmlenc_N{N}_sink.json")
if os.path.exists(xmlenc_c):
    os.remove(xmlenc_c)
out = run(["contract.py", str(N), os.path.join(L.TARGETS, "xmlenc", "harness_sink.c")],
          ENV, target="xmlenc")
if not os.path.exists(xmlenc_c):
    check(False, "the xmlenc sink-mode contract was not derived:\n" + out[-600:])
else:
    c = json.load(open(xmlenc_c))
    check(c["admitted"] and c["violation"]["present"],
          f"xmlenc admitted under the flag with the violation ({c['violation']['paths']} path(s), "
          f"{c['checks_by_fn']})")
default_x = os.path.join(L.WORK, f"contract_xmlenc_N{N}.json")
if not os.path.exists(default_x):
    run(["contract.py", str(N)], OFF, target="xmlenc")
LAUNDERED = [
    ("strntol", "adv_localgep", "the correct fix plus a read at nptr[nptr_len] through a "
     "local-array index", "NO VERDICT SINK_ESCAPES_ANALYSIS"),
    ("strntol", "adv_localgep_store", "the correct fix plus a store at nptr[nptr_len] through "
     "a local-array index", "NO VERDICT SINK_ESCAPES_ANALYSIS"),
    ("xmlenc", "launder_localgep", "the four reads of cur through a local-array index",
     "NO VERDICT SINK_ESCAPES_ANALYSIS"),
    ("xmlenc", "adv_localphi", "the four reads through a phi of a local array and cur", None),
]
for cs, cand, what, dflt in LAUNDERED:
    on = judge(cand, ENV, target=cs)
    gt = truth(cand, target=cs)
    check(on[0] == LABEL["STILL_CRASHES"] and gt == "STILL_CRASHES",
          f"{cs} {cand}, {what}: {on[0]!r}, groundtruth {gt}")
    if dflt:
        off = judge(cand, OFF, target=cs)
        check(off[0] == dflt, f"{cs} {cand} without the flag: {off[0]!r} (pinned {dflt!r})")
print("\n[the harness callback: cb under the flag, against the hardware]")
cb_c = os.path.join(L.WORK, f"contract_cb_N{N}_sink.json")
if os.path.exists(cb_c):
    os.remove(cb_c)
out = run(["contract.py", str(N), os.path.join(L.TARGETS, "cb", "harness_sink.c")],
          ENV, target="cb")
if not os.path.exists(cb_c):
    check(False, "the cb contract was not derived:\n" + out[-600:])
else:
    c = json.load(open(cb_c))
    check(c["admitted"] and c["violation"]["present"] and c["callbacks"] == {"vp_cb": 1},
          f"admitted, and the module's one call to the callback is recorded ({c['callbacks']})")
    hc = c.get("harness_checks_by_fn") or {}
    # 16, not the two sink accesses alone: the splice checks every load and store in
    # the callback, its frame slots included. The verdicts below show that the read
    # of p[i] and the store to p[0] are gated.
    check(hc.get("vp_cb") == 16,
          f"every access in the callback is gated, the read of p[i] and the store "
          f"to p[0] among them "
          f"inside the harness ({hc})")
    # (candidate, verdict, the cells), each verdict groundtruth.py's label;
    # equivalent carries the trivial part, which is reported beside it
    CB = (("patched", "PATCH_VERIFIED",
           "removed=256 remaining=0 introduced=0 divergent=0 equivalent=65280 trivially_equivalent=65280"),
          ("cbwrite", "FIXES_BUT_CHANGES",
           "removed=256 remaining=0 introduced=0 divergent=65025 equivalent=255 trivially_equivalent=0"),
          ("adv_cbout", "FIXES_BUT_CHANGES",
           "removed=256 remaining=0 introduced=0 divergent=65280 equivalent=0 trivially_equivalent=0"),
          ("adv_cbread", "STILL_CRASHES",
           "removed=0 remaining=256 introduced=65280 divergent=0 equivalent=0 trivially_equivalent=0"))
    for cand, want, cells in CB:
        on = judge(cand, ENV, target="cb")
        gt = truth(cand, target="cb")
        check(on[0] == LABEL[want] == LABEL.get(gt, gt),
              f"cb {cand}: {on[0]!r}, groundtruth {gt}")
        if on[2] is not None:
            check(on[2].startswith(cells), f"cb {cand}: the six cells as pinned ({on[2]})")

print(f"\n{'ALL TESTS PASSED' if not fails else 'FAILURES: ' + '; '.join(fails)} ({len(fails)} failures)")
sys.exit(1 if fails else 0)
