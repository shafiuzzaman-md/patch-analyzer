#!/usr/bin/env python3
"""test_domain.py -- a domain the harness narrows is recorded, and every later claim
is scoped to it.

A harness declares the domain to be every N-byte input, and a klee_assume in it
narrows that. The narrowing is legitimate only if the contract records how many
inputs survive and everything downstream is over that number: the domain line,
the completeness word, the six cells, and the oracle the tool is checked against.
This runs the whole pipeline once under a harness that excludes every input whose
first byte is a space (harnesses/harness_assume.c), on a candidate that keeps the
out-of-bounds read only on those inputs (strntol/adv_spacebug.c), and pins
every resulting number.

The contract and the run go to a directory of this test's own (VP_CONTRACT,
VP_WORK), so the tree's contracts are never touched.
"""
from __future__ import annotations
import json, os, re, shutil, subprocess, sys, tempfile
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
SCR = os.environ.get("VP_WORK") or tempfile.mkdtemp(prefix="vp_test_domain_")
ENV = {k: v for k, v in os.environ.items() if k not in ("VP_SINK_OBJECT", "VP_WORK")}
ENV.update(VP_TARGET="strntol", VP_CONTRACT=os.path.join(SCR, "contract_strntol_N2.json"),
           VP_WORK=os.path.join(SCR, "work"))
fails = []


def check(ok, msg):
    print(("  ok:   " if ok else "  FAIL: ") + msg)
    if not ok:
        fails.append(msg)


def run(args, env, py=sys.executable):
    p = subprocess.run([py, L.script(args[0])] + args[1:], cwd=HERE, env=env, capture_output=True, text=True)
    return p.stdout + p.stderr, p.returncode


def counting_python():
    for p in (os.environ.get("VP_PYTHON"), os.path.join(VP, ".venv-count/bin/python")):
        try:
            if p and subprocess.run([p, "-c", "import z3"], capture_output=True).returncode == 0:
                return p
        except OSError:                      # no such interpreter here
            pass
    return None


print("[contract synthesis: the harness excludes every input whose first byte is a space]")
out, rc = run(["contract.py", "2", os.path.join(L.CONTRACT_SYNTHESIS, "harnesses", "harness_assume.c")], ENV)
c = json.load(open(ENV["VP_CONTRACT"])) if os.path.exists(ENV["VP_CONTRACT"]) else {}
d = c.get("domain", {})
check(rc == 0 and c.get("admitted"), "the contract is admitted")
check(d.get("space") == 65536 and d.get("inputs") == 65280 and d.get("excluded") == 256,
      f"it records 65280 of 65536 inputs, 256 excluded ({d.get('inputs')} of "
      f"{d.get('space')}, {d.get('excluded')} excluded)")
check("65280 of 65536 2-byte inputs admitted by the harness" in out,
      "and the report says so")
listing = d.get("excluded_file") or ""
listed = [l.strip() for l in open(listing)] if listing and os.path.exists(listing) else []
check(len(listed) == 256 and all(l.startswith("20") for l in listed)
      and os.path.dirname(listing) == os.path.dirname(ENV["VP_CONTRACT"]),
      f"the 256 excluded inputs are listed beside the contract, each starting with a space "
      f"({len(listed)} listed)")
check(d.get("paths") == 219 and c.get("violation", {}).get("paths") == 114,
      f"219 paths, 114 of them violating, against 249 and 130 over the whole domain "
      f"({d.get('paths')}, {c.get('violation', {}).get('paths')})")

print("\n[differential analysis and patch impact analysis: a candidate broken only on the excluded inputs, judged over "
      "what is admitted]")
env = dict(ENV, VP_ZERO_SLACK="1")
out, rc = run(["run.py", "adv_spacebug", "-", "2"], env)
m = re.search(r"^VERDICT: (.*?)\s+\[(\w+)\]$", out, re.M)
check(m is not None and m.group(1) == "Complete fix and functionally equivalent"
      and m.group(2) == "EXHAUSTIVE",
      f"a complete, equivalent fix, EXHAUSTIVE, over the admitted domain "
      f"({m.group(0) if m else out.strip()[-200:]})")
check("2-byte inputs, 65280 of 65536 admitted by the harness (256 excluded by klee_assume)"
      in out, "the domain line names the admitted count, not all 2-byte inputs")
check("the verdict is over those 65280" in out, "and the verdict says what it is over")
hp = os.path.join(ENV["VP_WORK"], "handoff.json")
h = json.load(open(hp)) if os.path.exists(hp) else {}
check(h.get("domain") == 65280 and h.get("space") == 65536,
      f"handoff.json hands patch impact analysis the admitted domain ({h.get('domain')} of {h.get('space')})")

print("\n[patch impact analysis: the six cells sum to the admitted domain]")
py = counting_python()
if py is None:
    print("  (no interpreter with z3: the cells are not counted)")
else:
    out, rc = run(["count.py", "adv_spacebug", "2"], env, py)
    cm = re.search(r"^cells (.*)$", out, re.M)
    cells = dict(kv.split("=") for kv in cm.group(1).split()) if cm else {}
    check(cells.get("total") == "65280" and cells.get("domain") == "65280" and rc == 0,
          f"total 65280 over a domain of 65280 (total {cells.get('total')}, "
          f"domain {cells.get('domain')})")
    check(cells.get("removed") == "30" and cells.get("remaining") == "0"
          and cells.get("divergent") == "0",
          f"removed 30, remaining 0, divergent 0 ({cm.group(1) if cm else out[-200:]})")
    check("the domain is the 65280 inputs the harness admits, of 65536" in out,
          "the count says which domain it is over")

print("\n[the oracle, restricted to the same domain, agrees; over every input it does not]")
out, _ = run(["groundtruth.py", "strntol", "adv_spacebug", "2", "--exclude", listing], ENV)
check("VERDICT PATCH_VERIFIED" in out
      and re.search(r"^candidate_violates_bound\s+0\s*$", out, re.M) is not None
      and re.search(r"^crash_removed\s+30\b", out, re.M) is not None
      and re.search(r"^excluded\s+256\b", out, re.M) is not None,
      "the hardware over the 65280 admitted inputs: PATCH_VERIFIED, 30 removed, 256 skipped")
out, _ = run(["groundtruth.py", "strntol", "adv_spacebug", "2"], ENV)
check("VERDICT STILL_CRASHES" in out
      and re.search(r"^candidate_violates_bound\s+2\b", out, re.M) is not None,
      "over every input the hardware convicts it on 2, which the domain line must not hide")

print("\n[the reference harness admits every input, and nothing about it moves]")
ref = dict(ENV, VP_CONTRACT=os.path.join(SCR, "contract_ref_N2.json"))
out, rc = run(["contract.py", "2"], ref)
c = json.load(open(ref["VP_CONTRACT"])) if os.path.exists(ref["VP_CONTRACT"]) else {}
d = c.get("domain", {})
check(c.get("admitted") and d.get("inputs") == 65536 and d.get("excluded") == 0
      and d.get("pinned") is None,
      f"65536 of 65536 admitted, nothing excluded, no byte pinned ({d.get('inputs')})")
check(d.get("paths") == 249 and c.get("violation", {}).get("paths") == 130
      and c.get("bound_validation", {}).get("fires_on") == 32,
      f"249 paths, 130 violating, the bound fires on 32 ({d.get('paths')}, "
      f"{c.get('violation', {}).get('paths')}, {c.get('bound_validation', {}).get('fires_on')})")
check("all 65536 2-byte inputs admitted by the harness" in out, "and the report says so")

if not os.environ.get("VP_WORK"):
    shutil.rmtree(SCR, ignore_errors=True)
print(f"\n{'ALL TESTS PASSED' if not fails else 'FAILURES: ' + '; '.join(fails)} "
      f"({len(fails)} failures)")
sys.exit(1 if fails else 0)
