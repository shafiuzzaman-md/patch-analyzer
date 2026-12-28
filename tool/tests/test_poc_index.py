#!/usr/bin/env python3
"""A load at a dynamic index is placed where the PoC run read it (pocreads.py; materialize.access_leaves,
extend.region_slice), so the domain reaches the bytes that decide the access.

The static walk cannot place a load at a dynamic index. Without the PoC run's reads it is dropped, and the
domain is left to leaves the PoC path may never use.

The toy (gtoy's carve: buf -> the 8-byte object 01..08): F reads buf[at] (line 9), at = pick(buf), and pick, a
callee in the module, scans buf[0..3] for the value 2 and returns buf[i + 4] + 4 (line 15). On
the PoC run i = 1, at = buf[5] + 4 = 10: a read past the object. The deciding byte, buf[5] (region 0 offset 5), is
read at an index the PoC run decides.
1. pocreads.record: the PoC run read b[i + 4] (line 15) once, at region 0 offset 5, before the vulnerable access.
2. materialize.analyse: the plan's input is region 0 offset 5, placed by the PoC run (plan["poc_placed"]).
3. extend.region_slice from pick's block that reads b[i + 4] (the last block with a byte load at line 15): with the run's reads, a captured source at region 0 offset 5
   (poc=True); without them, the scan rule.

Needs the image (clang-14). Ends with ALL TESTS PASSED.
"""
import os, re, shutil, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
TMP = tempfile.mkdtemp(prefix="vp_test_pocidx_")
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC, os.path.join(HERE, "fixtures")]
import gtoy                                                             # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:900]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


if not shutil.which("clang-14"):
    print("SKIPPED: no clang-14"); sys.exit(0)

VUL = """#include "shim.h"
long helper(long x); long pick(const unsigned char *b);
int F(struct S *s)
{
    long at = pick(s->buf);
    long h = helper(s->len);
    /* at: the byte four after the first 2 in buf[0..3], plus 4 */
    h += 0;
    return s->buf[at] + (int)h;
}
long pick(const unsigned char *b)
{
    long i;
    for (i = 0; i < 4; i++)
        if (b[i] == 2) return b[i + 4] + 4;
    return 0;
}
"""
assert VUL.splitlines()[gtoy.LINE - 1].strip() == "return s->buf[at] + (int)h;"
td, T = gtoy.make(TMP, name="pocidx", extra_files={"vul.c": VUL, "patched.c": VUL, "noop.c": VUL})
os.environ.update(VP_TARGETS=td, VP_TARGET="pocidx", VP_SINK_OBJECT="1", VP_RZ="8", VP_CANDIDATES="patched")
import vp_layout as L                                                   # noqa: E402
L.WORK = os.path.join(TMP, "work"); os.makedirs(L.WORK, exist_ok=True)
import targetspec, materialize                                          # noqa: E402
t = targetspec.TARGETS["pocidx"]
carve = materialize.Carve.load(T)

try:
    import pocreads                                                     # noqa: E402
except ImportError as e:
    pocreads = None
check("pocreads exists", pocreads is not None)
if pocreads is not None:
    reads = pocreads.record(t, carve, 1, os.path.join(TMP, "pr"))
    at15 = {k: v for k, v in reads.items() if k[1] == 15 and k[3] == 1}
    check("1. the PoC run read b[i + 4] once, at region 0 offset 5, before the access",
          any(v == [(0, 5)] for v in at15.values()), reads)
    check("   (the vulnerable byte read itself, past the object, is not among the reads)",
          not any(k[1] == 9 and k[3] == 1 for k in reads), reads)

plan, _env = materialize.analyse(td + "/pocidx", carve, 1, work=os.path.join(TMP, "an"))
locs = [(p["region"], p["off"]) for p in plan.get("parts") or [] if p.get("kind") == "region"]
check("2. the plan's input is region 0 offset 5, placed by the PoC run", locs[:1] == [(0, 5)]
      and any(x["region"] == 0 and x["off"] == 5 for x in plan.get("poc_placed") or []), (locs, plan.get("reason")))
check("   its reason says so", "placed by the PoC run" in (plan.get("reason") or ""), plan.get("reason"))

import extend, controldeps, slice as vp_slice                           # noqa: E402
ll = open(os.path.join(TMP, "an", "vul.ll")).read()
ssa = vp_slice.ssa_form(ll)
_p, lines, _t = vp_slice._function(ssa, "pick")
bl = controldeps.blocks(lines)
dbg = {k: int(v) for k, v in re.findall(r"^(![0-9]+) = !DILocation\(line: (\d+)", ssa, re.M)}
acc = [i for i, (_l, body) in enumerate(bl) for ln in body
       if re.search(r"!dbg (![0-9]+)", ln) and dbg.get(re.search(r"!dbg (![0-9]+)", ln).group(1)) == 15
       and re.search(r"= load i8", ln)]
pl = {"parts": [{"kind": "region", "region": 1, "off": 0}]}
with_r = extend.region_slice(ll, "pick", sorted(set(acc))[-1:], carve, pl, 0,
                             reads=lambda: pocreads.record(t, carve, 1, os.path.join(TMP, "pr"), stop_at_fault=False))
without = extend.region_slice(ll, "pick", sorted(set(acc))[-1:], carve, pl, 0)
check("3. region_slice with the run's reads: a captured source at region 0 offset 5",
      any(o["kind"] == "captured" and o.get("region") == 0 and o.get("off") == 5 and o.get("poc") for o in with_r), with_r)
check("   without them: the scan rule as before, no PoC placement",
      not any(o.get("poc") for o in without) and any(o["kind"] in ("scan", "unresolved") for o in without), without)

print()
if fails:
    print(f"{len(fails)} FAILED: {fails}")
    sys.exit(1)
print("ALL TESTS PASSED")
