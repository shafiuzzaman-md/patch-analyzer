#!/usr/bin/env python3
"""test_record.py -- a record per window, pinned against the native guard-page replay.

The candidate's window writes its own record, vp_win, before the vulnerable version
runs, so a state killed in the vulnerable frame still carries the candidate's viol_p.
Checked at N=2 against groundtruth.py:

  - tlv adv_hidecrash is STILL_CRASHES under both slack settings; the killed path
    carries a window record with viol_p set and no epilogue record;
  - scan halffix is STILL_CRASHES under zero slack, the setting counting uses;
  - a correct patch is still verified;
  - count.py on tlv noop exits with cells, and the cells for tlv and scan sum to the
    domain and agree with groundtruth.py class by class;
  - enumerate.py enumerates scan against a guard page and agrees with the symbolic
    run on every witness.

The counting part needs z3, found as run_tests.sh finds it (VP_PYTHON, then
.venv-count); without one it says so and checks the rest.
"""
from __future__ import annotations
import glob, os, re, subprocess, sys
# The per-candidate harness, the havoc stubs and native enumeration are the defaults; this test checks
# its mechanism without them (toys have no own PoC run): the shared harness, zero stubs, KLEE
os.environ.setdefault("VP_CANDIDATE_HARNESS", "shared")
os.environ.setdefault("VP_STUB_MODE", "off")
os.environ.setdefault("VP_ENUM_NATIVE", "0")

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")     # the target these checks are written against
os.environ.setdefault("VP_HARNESS", "reference")   # never spend agent rounds in a test
VP   = os.path.dirname(HERE)
import ktest, targetspec                                    # noqa: E402
sys.path.insert(0, L.CONTRACT_SYNTHESIS); import contract as contract_mod   # noqa: E402

PY = sys.executable
N  = 2
fails = []


def check(ok, msg, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + msg + (f"   {detail}" if detail and not ok else ""))
    if not ok:
        fails.append(msg)


def sh(args, target=None, zero_slack=False, py=PY):
    env = dict(os.environ)
    env.pop("VP_ZERO_SLACK", None)
    env.pop("VP_SINK_OBJECT", None)
    if target:
        env["VP_TARGET"] = target
    if zero_slack:
        env["VP_ZERO_SLACK"] = "1"
    r = subprocess.run([py, L.script(args[0])] + args[1:], cwd=HERE, env=env, capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


def contract(target):
    """Contract synthesis, from the vulnerable program alone; before any candidate is read."""
    path = contract_mod.contract_path(targetspec.TARGETS[target], N)
    if not os.path.exists(path):
        rc, out = sh(["contract.py", str(N)], target)
        if rc or not os.path.exists(path):
            sys.exit(f"the {target} contract at N={N} was not admitted:\n{out[-800:]}")


def verdict(target, cand, zero_slack):
    rc, out = sh(["run.py", cand, "-", str(N)], target, zero_slack)
    m = re.search(r"^VERDICT: (.*?)(?:\s+\[(\w+)\])?$", out, re.M)
    label = m.group(1).strip() if m else "(no verdict)"
    short = {"Incomplete fix": "STILL_CRASHES",
             "Complete fix but functionality differs": "FIXES_BUT_CHANGES"}.get(label, label)
    m = re.search(r"the candidate had read past the bound on (\d+) of them", out)
    return short, (int(m.group(1)) if m else None), out


def hardware(target, cand):
    """groundtruth.py's classes and label."""
    rc, out = sh(["groundtruth.py", target, cand, str(N)])
    per = {m.group(1): int(m.group(2))
           for m in re.finditer(r"^(\w+)\s+(\d+)(?:\s+first: \S+)?$", out, re.M)}
    m = re.search(r"^VERDICT (\w+)", out, re.M)
    return per, (m.group(1) if m else f"(no answer: {out.strip()[-120:]})")


def count_python():
    for p in (os.environ.get("VP_PYTHON"), os.path.join(VP, ".venv-count", "bin", "python"),
              "python3"):
        if p and subprocess.run([p, "-c", "import z3"], capture_output=True).returncode == 0:
            return p
    return None


def cells(target, cand, py):
    rc, out = sh(["count.py", cand, str(N)], target, py=py)
    m = re.search(r"^cells (.*)$", out, re.M)
    per = {k: int(v) for k, v in re.findall(r"(\w+)=(\d+)", m.group(1))} if m else None
    return rc, per, out


for target in ("tlv", "scan"):
    contract(target)

# ---- the false verifications, convicted from the window record -----------------
print("[a candidate that reads past E exactly where the vulnerable version dies]")
for target, cand, hw_viol, hw_agree in (("tlv", "adv_hidecrash", 63232, 256),
                                      ("scan", "halffix", 65025, 511)):
    per, hw = hardware(target, cand)
    check(hw == "STILL_CRASHES", f"{target}/{cand}: the hardware says STILL_CRASHES", hw)
    check(per.get("candidate_violates_bound") == hw_viol and per.get("effects_agree") == hw_agree,
          f"{target}/{cand}: on {hw_viol} inputs, agreeing on {hw_agree}, as when this was pinned",
          f"got {per}")
    for zs, name in ((True, "zero slack"), (False, "slack")):
        label, convicted, out = verdict(target, cand, zs)
        check(label == "STILL_CRASHES", f"{target}/{cand}, {name}: the tool says STILL_CRASHES",
              f"got {label}")
        check(convicted == 1, f"{target}/{cand}, {name}: the one path killed in the vulnerable "
              f"version carried the candidate's window record, and it convicts",
              f"read past on {convicted} of them")
    # The mechanism itself: the killed path's ktest carries the window record with
    # the candidate's own bound bit set, and no epilogue record.
    d = os.path.join(L.work_tree(target, cand, N, zero_slack=True), "kleeout")
    killed = [k[:-len(".ptr.err")] + ".ktest" for k in glob.glob(os.path.join(d, "*.ptr.err"))]
    check(len(killed) == 1, f"{target}/{cand}: exactly one path was killed by a memory error",
          f"{len(killed)}")
    for k in killed:
        objs = ktest.read(k)
        win, rec = ktest.window(objs), ktest.record(objs)
        check(rec is None and win is not None and win["viol_p"] and win["hit"],
              f"{target}/{cand}: that path carries the window record (viol_p, hit) and no "
              f"epilogue record", f"window={win} epilogue={rec}")

# ---- a correct patch, and the window record on paths that reach the epilogue ---
print("\n[the window record convicts nobody who is clean]")
label, convicted, out = verdict("tlv", "patched", True)
check(label == "Complete fix and functionally equivalent",
      "tlv/patched, zero slack: a complete fix, functionally equivalent", label)
check(convicted == 0, "tlv/patched: the killed path carried the window record, viol_p clear",
      f"{convicted}")
d = os.path.join(L.WORK, f"work_tlv_patched_N{N}_zs", "kleeout")
both = sum(1 for k in glob.glob(os.path.join(d, "*.ktest"))
           if ktest.record(ktest.read(k)) is not None and ktest.window(ktest.read(k)) is not None)
check(both >= 1, "a path that reached the epilogue carries both records", f"{both}")
per, hw = hardware("tlv", "patched")
check(hw == "PATCH_VERIFIED" and per.get("crash_removed") == 65280,
      "tlv/patched: the hardware agrees, 65280 crashing inputs removed", f"{hw} {per}")

# ---- counting: both records declared, killed paths counted by their constraint --
print("\n[count.py counts the killed paths and never raises]")
pyc = count_python()
if pyc is None:
    print("  SKIPPED: no interpreter with z3 (set VP_PYTHON, or create .venv-count); "
          "the counting claims were not checked")
else:
    # tlv noop is judged before the loop, since count.py reads the zero-slack run's
    # work directory.
    verdict("tlv", "noop", True)
    rc, per, out = cells("tlv", "noop", pyc)
    check(rc == 0 and per is not None and "Traceback" not in out,
          "tlv/noop: count.py exits with cells, not a traceback", out[-300:])
    if per:
        check(per["total"] == per["domain"] == 65536, "tlv/noop: the six cells sum to the domain",
              f"{per}")
    for target, cand, pinned in (
            # a no-op changes nothing, so every clean input is equivalent and all of it
            # trivially: there is no changed block for any path to run
            ("tlv", "noop",          {"remaining": 65280, "introduced": 0,
                                      "equivalent": 256, "trivially_equivalent": 256}),
            ("tlv", "patched",       {"removed": 65280, "equivalent": 256}),
            ("tlv", "halffix",       {"remaining": 65280, "introduced": 0}),
            ("tlv", "adv_hidecrash", {"removed": 2048, "remaining": 63232, "equivalent": 256}),
            ("scan", "patched",      {"removed": 65025, "equivalent": 511}),
            ("scan", "halffix",      {"remaining": 65025, "equivalent": 511}),
            # A noop reads off the object in its own frame before the vulnerable
            # version runs, so the vulnerable bit is never measured there. The path
            # carries v_ran clear and is filed under "remaining", as groundtruth.py
            # files a candidate byte-identical to vul.c.
            ("scan", "noop",         {"remaining": 65025, "introduced": 0,
                                      "equivalent": 511, "trivially_equivalent": 511})):
        if (target, cand) != ("tlv", "noop"):
            verdict(target, cand, True)
            rc, per, out = cells(target, cand, pyc)
        ok = rc == 0 and per is not None and per["total"] == per["domain"] == 65536
        check(ok, f"{target}/{cand}: cells sum to the domain", out[-300:])
        if not per:
            continue
        check(all(per[k] == v for k, v in pinned.items()),
              f"{target}/{cand}: the cells are the ones pinned ({pinned})",
              f"got {per}")
        # Class by class against groundtruth.py: the crash the patch removes, the
        # inputs on which the candidate still reads past (whether the vulnerable
        # version did or not), and the ones on which the observations agree.
        hwp, _ = hardware(target, cand)
        agree = (per["removed"] == hwp.get("crash_removed", 0)
                 and per["remaining"] + per["introduced"] == hwp.get("candidate_violates_bound", 0)
                 and per["divergent"] == hwp.get("effects_differ", 0)
                 # `equivalent` already carries the trivial part, so the class it must
                 # agree with is effects_agree plus the paths the change never reached
                 and per["equivalent"] == hwp.get("effects_agree", 0)
                                        + hwp.get("patch_not_reached", 0))
        check(agree, f"{target}/{cand}: the cells agree with the hardware, class by class",
              f"cells {per}, hardware {hwp}")

# ---- enumerate.py on scan, the object against a guard page ------------------------
print("\n[enumerate.py runs scan against a guard page and agrees with the symbolic run]")
# Where the fault lands natively mirrors where KLEE kills the state: a candidate
# that itself runs off the object dies first and the vulnerable version is never
# run on that input, exactly as under KLEE; otherwise the vulnerable version dies.
for cand, fixes, still, killed_v, killed_p in (("patched", 65025, 0, 65025, 0),
                                              ("halffix", 0, 65025, 65025, 0),
                                              ("noop", 0, 65025, 0, 65025)):
    verdict("scan", cand, True)
    rc, out = sh(["enumerate.py", cand, str(N)], "scan")
    m = re.search(r"witnesses classified the same way by both: (\d+) of (\d+)", out)
    check(rc == 0 and m is not None and m.group(1) == m.group(2) and int(m.group(2)) >= 3,
          f"scan/{cand}: every witness of the symbolic run classified the same way natively",
          out[-300:])
    f = re.search(r"crashing inputs the patch fixes:\s+(\d+)", out)
    s = re.search(r"inputs that still crash:\s+(\d+)", out)
    check(f is not None and s is not None and int(f.group(1)) == fixes and int(s.group(1)) == still,
          f"scan/{cand}: fixes {fixes}, still crashes {still}, as the hardware says",
          f"got fixes {f and f.group(1)}, still {s and s.group(1)}")
    kv = re.search(r"killed in the vulnerable version\s+(\d+)", out)
    kp = re.search(r"killed in the candidate\s+(\d+)", out)
    check(kv is not None and kp is not None
          and int(kv.group(1)) == killed_v and int(kp.group(1)) == killed_p,
          f"scan/{cand}: native faults caught and named, {killed_v} in the vulnerable "
          f"version and {killed_p} in the candidate",
          f"got vulnerable {kv and kv.group(1)}, candidate {kp and kp.group(1)}")

print(f"\n{'ALL TESTS PASSED' if not fails else 'FAILURES: ' + '; '.join(fails)} "
      f"({len(fails)} failures)")
sys.exit(1 if fails else 0)
