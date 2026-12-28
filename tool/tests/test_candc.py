#!/usr/bin/env python3
"""test_candc.py: (a) run.py binds CAND_C before the g2_try call, which would otherwise end the run
(NameError, no verdict and no signal); (b) the domain gate names a callee return the carve never recorded instead of
dying on it; (c) the impact extension builds C on C_vul's carve where the re-captured impact carve cannot carry C_vul's
domain; (d) the synthesis drops a gated plan this carve cannot hold, naming D1; (e) the extension's materialization
failure names the exception's type and frame."""
import ast, json, os, re, sys, tempfile, types

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), os.path.join(SRC, "differential_analysis")]
import domain_gate as DG                                              # noqa: E402
import materialize                                                    # noqa: E402
import extend                                                         # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:300]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


def read(rel):
    with open(os.path.join(SRC, rel)) as fh:
        return fh.read()


# (a) run.py: the module binds CAND_C before the first g2_try call, and g2_try reads it
src = read("differential_analysis/run.py")
tree = ast.parse(src)
assigns = [n.lineno for n in tree.body if isinstance(n, ast.Assign)
           and any(isinstance(t, ast.Name) and t.id == "CAND_C" for t in n.targets)]
calls = [n.lineno for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
         and n.func.id == "g2_try" and n.args and isinstance(n.args[0], ast.Attribute)
         and n.args[0].attr == "OWN_HARNESS_NOT_LAID"]
g2 = next((n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "g2_try"), None)
reads = g2 is not None and any(isinstance(n, ast.Name) and n.id == "CAND_C" and isinstance(n.ctx, ast.Load)
                               for n in ast.walk(g2))
print("(a) run.py: CAND_C before the layout g2_try")
check("g2_try passes CAND_C to the candidate-side edit", reads)
check("the OWN_HARNESS_NOT_LAID call is at module level", bool(calls), calls)
check("a module-level CAND_C binding precedes that call", bool(assigns) and bool(calls) and min(assigns) < min(calls),
      f"assigns at {assigns}, call at {calls}")
check("the build's candidate_c still refines it", "CAND_C = info.get(\"candidate_c\") or CAND_C" in src)


# (b) the domain gate on a carve without the record a plan names
class FakeCarve:
    """The parts of a carve D1 and plan_for read (test_recorded_address_not_domain's shape)."""
    def __init__(self, records):
        self.d = {"calls": {"records": records}, "args": []}
        self.regions, self.blocks, self.outs = {}, {}, {}
        self.carried = {}

    def region_bytes(self, r):
        return b""


INT = {"ret": "0400000000000000", "seq": 1}
LOCS = [("ret", "pdf_ps_stack_count", k) for k in range(4)]
print("(b) domain_gate: a return the carve never recorded")
bare = FakeCarve({})
d1 = DG.d1(bare, LOCS)
check("D1 names the missing record", any("pdf_ps_stack_count has no recorded call" in x for x in d1), d1)
try:
    DG.plan_for(bare, LOCS, 8, {})
    check("plan_for refuses the plan", False, "no exception")
except ValueError as e:
    check("plan_for refuses the plan by name (ValueError, not TypeError)", "pdf_ps_stack_count" in str(e), e)
except Exception as e:  # noqa: BLE001
    check("plan_for refuses the plan by name (ValueError, not TypeError)", False, f"{type(e).__name__}: {e}")
try:
    DG.poc_byte(bare, LOCS[0])
    check("poc_byte refuses the location", False, "no exception")
except ValueError as e:
    check("poc_byte refuses the location by name", "pdf_ps_stack_count" in str(e), e)
except Exception as e:  # noqa: BLE001
    check("poc_byte refuses the location by name", False, f"{type(e).__name__}: {e}")
have = FakeCarve({"pdf_ps_stack_count": [INT]})
p = DG.plan_for(have, LOCS, 8, {})
check("with the record the plan stands as before", p["callee_returns"] == {"pdf_ps_stack_count": 64}
      and p["callee_return_seq"] == {"pdf_ps_stack_count": 1} and len(p["parts"]) == 4, p.get("callee_returns"))


# (c) extend.carve_carries_domain: a gated plan of callee-return bytes and region bytes
def carve_doc(records):
    d = {"regions": [{"id": 3, "size": 4, "bytes_inline": "01020304", "pointers": [], "role": "other", "base_addr": 4096},
                     {"id": 4, "size": 8, "bytes_inline": "00" * 8, "pointers": [], "role": "target", "base_addr": 8192}],
         "target_region": 4, "args": [], "split": True}
    if records is not None:
        d["calls"] = {"records": records}
    return d


print("(c) extend: C's carve where the impact carve cannot carry C_vul's domain")
check("extend defines carve_carries_domain", hasattr(extend, "carve_carries_domain"))
with tempfile.TemporaryDirectory() as td:
    if not hasattr(extend, "carve_carries_domain"):
        td = None                                         # without carve_carries_domain the checks below cannot run
with tempfile.TemporaryDirectory() if td is None else tempfile.TemporaryDirectory() as td:
    tgt = types.SimpleNamespace(directory=td, path=lambda n, _d=td: os.path.join(_d, n))
    icarve = os.path.join(td, "impact_carve")
    os.makedirs(icarve)
    with open(os.path.join(icarve, "carve.json"), "w") as fh:
        json.dump(carve_doc(None), fh)
    ccd = getattr(extend, "carve_carries_domain", None) or (lambda *a: (None, ["carve_carries_domain absent"]))
    ok, why = ccd(tgt, icarve, 8)
    check("no gated plan: the carve carries the domain", ok and why == [], (ok, why))
    locs = [["ret", "pdf_ps_stack_count", k] for k in range(4)] + [[3, k] for k in range(4)]
    with open(os.path.join(td, DG.WIDTH_FILE), "w") as fh:
        json.dump({"n": 8, "from": 2, "rec": {"ok": True, "locs": locs}}, fh)
    ok, why = ccd(tgt, icarve, 8)
    check("the impact carve without call records cannot carry it", ok is False, (ok, why))
    check("the reason is D1's, naming the callee", any("pdf_ps_stack_count has no recorded call" in x for x in why), why)
    check("the region bytes raise no D1 line", not any("region 3" in x for x in why), why)
    with open(os.path.join(icarve, "carve.json"), "w") as fh:
        json.dump(carve_doc({"pdf_ps_stack_count": [INT]}), fh)
    ok, why = ccd(tgt, icarve, 8)
    check("a carve with the record carries it", ok and why == [], (ok, why))
    check("a plan of another width is not this run's", ccd(tgt, icarve, 6) == (True, []))
esrc = read("differential_analysis/extend.py")
m = re.search(r"elif cdir != materialize\.carve_dir\(target\):(.*?)prop = impact_proposer", esrc, re.S)
check("main falls back to C_vul's carve on that reason", m is not None and "carve_carries_domain(target, cdir, N)" in m.group(1)
      and "cdir = materialize.carve_dir(target)" in m.group(1))

# (d) synthesize: a loaded gated plan is checked against this carve before it is taken
ssrc = read("contract_synthesis/synthesize.py")
stree = ast.parse(ssrc)
step = next((n for n in ast.walk(stree) if isinstance(n, ast.FunctionDef) and n.name == "domain_step"), None)
seg = ast.get_source_segment(ssrc, step) if step else ""
print("(d) synthesize.domain_step: D1 before the gated plan is taken")
check("domain_step runs D1 on the loaded plan", "DG.d1(carve, [tuple(l) for l in got[\"locs\"]])" in seg)
check("D1's failure keeps the analysis's plan", seg.find("DG.d1(carve") < seg.find("self.domain_rec = got")
      and "the analysis's plan stands" in seg)

# (e) the extension's failure names the exception
print("(e) extend.main: the materialization failure is named")
check("the failure names the exception's type and frame", "could not be materialized: {type(e).__name__}" in esrc
      and "_tb.lineno" in esrc)
check("traceback is imported", re.search(r"^import .*\btraceback\b", esrc, re.M) is not None)

print(f"\n{len(fails)} failure(s)" if fails else "\nALL CHECKS PASSED")
sys.exit(1 if fails else 0)
