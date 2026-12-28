#!/usr/bin/env python3
"""C2 over the calls a harness replays (harness_check.replay_check), and the single-path note of
DOMAIN_ALL_CRASHING.

A callee the module defines runs its own code in the build, so vp_rr_ret is never called for it and a plan
that says it is replayed or symbolic describes nothing the run uses.

The toy (gtoy): F's access s->buf[h + *s->ext] at line 9 takes h from helper(k), k = s->len, an input byte.
1. helper outside the module, replayed at its recorded return 6, its argument computed from the input: refused,
   naming the address it decides and the input byte. gtoy as it is (h added to the byte read, not to the address it
   is read at): accepted.
2. The same replay where the domain is elsewhere (helper reads no input): accepted.
3. A replay case that returns a symbolic value: accepted.
4. helper defined in the module (its run stays there): a plan saying preserves=symbolic is refused (the build runs
   its own code); preserves=real, or no plan entry, is accepted.
5. The pieces: rr_cases, recorded_value; diagnose's single-path note.

Needs the image (clang-14). Ends with ALL TESTS PASSED.
"""
import os, shutil, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
TMP = tempfile.mkdtemp(prefix="vp_test_rrinf_")
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC,
                os.path.join(HERE, "fixtures")]
import gtoy                                                             # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:900]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


if not shutil.which("clang-14"):
    print("SKIPPED: no clang-14"); sys.exit(0)

VUL = """#include "shim.h"
long helper(long x);
int F(struct S *s)
{
    long k = s->len;
    long h = helper(k);
    if (!s->ext)
        return (int)h;
    return s->buf[h + *s->ext];
}
"""
assert VUL.splitlines()[gtoy.LINE - 1].strip() == "return s->buf[h + *s->ext];"
OWN = VUL.replace("long helper(long x);", "long helper(long x) { return x; }")


TD, T1 = gtoy.make(TMP, name="rrinf", extra_files={"vul.c": VUL, "patched.c": VUL, "noop.c": VUL})
_td, T2 = gtoy.make(TMP, name="rrown", extra_files={"vul.c": OWN, "patched.c": OWN, "noop.c": OWN})
_td, T3 = gtoy.make(TMP, name="rrval")      # gtoy as it is: h is added to the byte read, not to its address
os.environ.update(VP_TARGETS=TD, VP_TARGET="rrinf", VP_SINK_OBJECT="1", VP_RZ="8", VP_CANDIDATES="patched")
import vp_layout as L                                                   # noqa: E402
L.WORK = os.path.join(TMP, "work"); os.makedirs(L.WORK, exist_ok=True)
import targetspec, materialize                                          # noqa: E402
import harness_check as hc                                              # noqa: E402


def target_for(name, T):
    return targetspec.TARGETS[name], materialize.Carve.load(T)


t, carve = target_for("rrinf", T1)
draft = gtoy.draft(carve)
names = hc.replay_names(draft)
cases = hc.rr_cases(draft, names)
check("the draft replays helper, its one case the recorded 6", names == ["helper"] and len(cases.get("helper") or []) == 1
      and hc.recorded_value(cases["helper"][0]), (names, cases))
check("recorded_value: literals, NULL and region pointers are fixed; an input variable is not",
      all(hc.recorded_value(e) for e in ("0x4fULL", "(unsigned long long)(unsigned long)(vp_rr_reg[1] + 368)", "NULL",
                                         "0xffffffffffffffffULL", "(long)6"))
      and not any(hc.recorded_value(e) for e in ("off", "(unsigned long long)vp_g_in[0]", "vp_rr_reg[1] + k")))

INPUT = {(1, 0)}          # s->len's low byte, the plan's input (gtoy.PLAN)
work = os.path.join(TMP, "w1")
os.makedirs(work)
r = hc.replay_check(t, carve, draft, {}, INPUT, work)
check("1. a recorded return that decides the access while its argument reads the input is refused",
      len(r) == 1 and "helper is replayed at its recorded result" in r[0] and "line 9" in r[0]
      and "region 1 offset 0" in r[0], r)
r = hc.replay_check(t, carve, draft, {}, {(0, 3)}, work)
check("2. the same replay when the call reads no input byte: accepted", r == [], r)
sym = draft.replace(cases["helper"][0] + ";", "(unsigned long long)vp_sym_h;", 1)
check("   (the edit applies)", sym != draft)
r = hc.replay_check(t, carve, sym, {}, INPUT, work)
check("3. a replay case returning a symbolic value: accepted", r == [], r)
t3, carve3 = target_for("rrval", T3)
w3 = os.path.join(TMP, "w3")
os.makedirs(w3)
r = hc.replay_check(t3, carve3, gtoy.draft(carve3), {}, INPUT, w3)
check("   a recorded result that reaches the vulnerable line only in the value read (gtoy): accepted", r == [], r)

t2, carve2 = target_for("rrown", T2)
draft2 = gtoy.draft(carve2)
w2 = os.path.join(TMP, "w2")
os.makedirs(w2)
r = hc.replay_check(t2, carve2, draft2, {"helper": {"preserves": "symbolic"}}, INPUT, w2)
check("4. helper defined in the module: a plan saying symbolic is refused (the build runs its own code)",
      len(r) == 1 and "runs helper's own code" in r[0] and "never calls vp_rr_ret" in r[0], r)
r = hc.replay_check(t2, carve2, draft2, {"helper": {"preserves": "real"}}, INPUT, w2)
check("   preserves=real: accepted", r == [], r)
r = hc.replay_check(t2, carve2, draft2, {}, INPUT, w2)
check("   no plan entry (the draft's own replay list): accepted", r == [], r)

import synthesize                                                       # noqa: E402
note = synthesize.single_path_note()
check("5. DOMAIN_ALL_CRASHING over one path says the domain decides nothing and to widen it",
      "one path" in note and "widen the domain" in note, note)

print()
if fails:
    print(f"{len(fails)} FAILED: {fails}")
    sys.exit(1)
print("ALL TESTS PASSED")
