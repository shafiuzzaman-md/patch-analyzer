#!/usr/bin/env python3
"""C_p's widening obeys C2's replay rule (harness_check.replay_reads, extend.hold_replayed,
own_edit.reach_replayed).

A callee such as a string constructor f(uri, len) is replayed at its recorded result, the buffer the
vulnerable access writes. A widening of len or of a byte of uri would give violating paths that need the
value off the one the result was recorded at.

The toy (gtoy): F's access s->buf[h + *s->ext] at line 9 takes h from helper, replayed at its recorded 6.
1. helper(k), k = s->len: the bytes of s->len are reported, another location is not; a symbolic replay case or
   a helper the module defines reports nothing.
2. helper(n), n an integer argument of F: the argument is reported when it is asked about.
3. helper(s->buf, n): the object the pointer leads into is reported with the argument.
4. helper as the program allocator bound to the sized target: its size operand stays free where the call takes
   no pointer into the carved state, and is reported where it takes one.
5. hold_replayed moves such values and arguments to the held list under "replayed", which no reach plan is
   offered; reach_replayed refuses a plan entry on one.

Needs the image (clang-14). Ends with ALL TESTS PASSED.
"""
import json, os, shutil, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
TMP = tempfile.mkdtemp(prefix="vp_test_widening_replay_rule_")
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

BODY = """{
    long k = s->len;
    long h = helper(%s);
    if (!s->ext)
        return (int)h;
    return s->buf[h + *s->ext];
}
"""
VUL = '#include "shim.h"\nlong helper(long x);\nint F(struct S *s)\n' + BODY % "k"
assert VUL.splitlines()[gtoy.LINE - 1].strip() == "return s->buf[h + *s->ext];"
OWN = VUL.replace("long helper(long x);", "long helper(long x) { return x; }")
ARG = '#include "shim.h"\nlong helper(long x);\nint F(struct S *s, long n)\n' + BODY % "n + k * 0"
PTR = '#include "shim.h"\nlong helper(unsigned char *p, long x);\nint F(struct S *s, long n)\n' + BODY % "s->buf, n"


def make(name, vul, int_arg=False):
    td, T = gtoy.make(TMP, name=name, extra_files={"vul.c": vul, "patched.c": vul, "noop.c": vul})
    if int_arg:
        sp = os.path.join(td, name + ".json")
        spec = json.load(open(sp))
        spec["params"].append(["long", "a_n"])
        spec["replay_call"] = "{ vp_obs = F_vul((struct S *)VPBUF, 6); }"
        spec["truth_call"] = "{ vp_obs = FN((struct S *)buf, 6); }"
        json.dump(spec, open(sp, "w"), indent=1)
        cp = os.path.join(T, "carve.json")
        carve = json.load(open(cp))
        carve["args"].append({"index": 1, "name": "n", "kind": "int", "value": 6})
        json.dump(carve, open(cp, "w"), indent=1)
    return td, T


TD, T1 = make("rr207", VUL)
_td, T2 = make("rr207own", OWN)
_td, T3 = make("rr207arg", ARG, int_arg=True)
_td, T4 = make("rr207ptr", PTR, int_arg=True)
os.environ.update(VP_TARGETS=TD, VP_TARGET="rr207", VP_SINK_OBJECT="1", VP_RZ="8", VP_CANDIDATES="patched")
os.environ.setdefault("VP_HARNESS", "reference")
import vp_layout as L                                                   # noqa: E402
L.WORK = os.path.join(TMP, "work"); os.makedirs(L.WORK, exist_ok=True)
import targetspec, materialize                                          # noqa: E402
import harness_check as hc                                              # noqa: E402
import allocmodel                                                       # noqa: E402
import extend, own_edit                                                 # noqa: E402


def setup(name, T):
    w = os.path.join(TMP, "w_" + name)
    os.makedirs(w)
    t, carve = targetspec.TARGETS[name], materialize.Carve.load(T)
    return t, carve, gtoy.draft(carve), w


print("[1. the bytes a replayed call's argument is computed from]")
t, carve, draft, work = setup("rr207", T1)
r = hc.replay_reads(t, carve, draft, {(1, 0), (0, 3)}, work)
check("s->len's byte is reported, with the callee and the reason",
      r == [((1, 0), "helper", "its argument 0 is computed from input bytes at region 1 offset 0")], r)
check("a location the call does not read is not", hc.replay_reads(t, carve, draft, {(0, 3)}, work) == [])
case = hc.rr_cases(draft, hc.replay_names(draft))["helper"][0]
sym = draft.replace(case + ";", "(unsigned long long)vp_sym_h;", 1)
check("a symbolic replay case reports nothing", sym != draft and hc.replay_reads(t, carve, sym, {(1, 0)}, work) == [])
c2 = hc.replay_check(t, carve, draft, {}, {(1, 0)}, work)
check("replay_check still refuses the same byte for the domain",
      len(c2) == 1 and "helper is replayed at its recorded result" in c2[0] and "region 1 offset 0" in c2[0], c2)
t2, carve2, draft2, w2 = setup("rr207own", T2)
check("a callee the module defines (its own code runs) reports nothing",
      hc.replay_reads(t2, carve2, draft2, {(1, 0)}, w2) == [])

print("[2. an integer argument of F]")
t3, carve3, draft3, w3 = setup("rr207arg", T3)
r = hc.replay_reads(t3, carve3, draft3, set(), w3, args={1})
check("the argument is reported", [(k, c) for k, c, _h in r] == [(("arg", 1), "helper")]
      and "computed from F's argument 1" in r[0][2], r)
check("only when asked about", hc.replay_reads(t3, carve3, draft3, {(0, 3)}, w3) == [])
check("call_reads_domain keeps to the bytes", hc.replay_check(t3, carve3, draft3, {}, {(0, 3), ("arg", 1)}, w3) == [])

print("[3. the object a pointer argument leads into]")
t4, carve4, draft4, w4 = setup("rr207ptr", T4)
r = hc.replay_reads(t4, carve4, draft4, {(0, 3), (1, 16)}, w4, args={1})
check("the target's byte and the argument are reported, the unrelated byte is not",
      {k for k, _c, _h in r} == {(0, 3), ("arg", 1)} and len(r) == 2 and all(c == "helper" for _k, c, _h in r), r)

print("[4. the program allocator bound to the sized target]")
real = allocmodel.program_alloc_site
try:
    allocmodel.program_alloc_site = lambda target: {"callee": "helper", "size_arg": 0}
    check("its size operand stays free where the call takes no pointer",
          hc.replay_reads(t3, carve3, draft3, set(), w3, args={1}) == [])
    allocmodel.program_alloc_site = lambda target: {"callee": "helper", "size_arg": 1}
    r = hc.replay_reads(t4, carve4, draft4, {(0, 3)}, w4, args={1})
    check("and is reported where it takes one into the carved state",
          {k for k, _c, _h in r} == {(0, 3), ("arg", 1)} and len(r) == 2, r)
finally:
    allocmodel.program_alloc_site = real

print("[5. C_p keeps them]")
V = [{"region": 0, "off": 3, "width": 1, "captured": 4, "by": "patched", "rule": extend.RULE_VALUE, "kind": "bounded"},
     {"region": 1, "off": 16, "width": 8, "captured": 0, "by": "patched", "rule": extend.RULE_VALUE, "kind": "bounded"}]
A = [{"index": 1, "width": 8, "captured": 6, "by": "patched", "rule": extend.RULE_VALUE, "kind": "bounded", "bound": 8}]
reads = extend.replay_reads(t4, carve4, draft4, V, A, w4)
kv, ka, held = extend.hold_replayed(V, A, reads)
check("the read value and argument move to the held list", kv == [V[1]] and ka == []
      and [(h.get("region"), h.get("off"), h.get("index"), h["captured"]) for h in held] == [(0, 3, None, 4),
                                                                                           (None, None, 1, 6)], held)
check("recorded under \"replayed\", naming the callee",
      all(h["kind"] == extend.REPLAYED and "helper is replayed at a recorded result" in h["why"] for h in held), held)
check("so no reach plan is offered them",
      own_edit.held_records({"impact_extension": {"impact": {"determined": held}}}) == [])
check("nothing read, nothing held", extend.hold_replayed(V, A, []) == (V, A, []))
E = lambda **d: dict({"values": {7}, "range": None, "guard": "patched.c:6", "raw": ""}, **d)
r = own_edit.reach_replayed(t4, [E(region=0, off=3, width=1), E(region=1, off=16, width=8), E(arg=1)], carve4,
                            draft4, w4)
check("a reach plan entry on such a location or argument is refused, another is not",
      len(r) == 2 and r[0].startswith("REACH: region 0 offset 3 is read by helper")
      and r[1].startswith("REACH: argument 1 is read by helper"), r)
check("a plan on other locations passes", own_edit.reach_replayed(t, [E(region=0, off=3, width=1)], carve, draft,
                                                                  work) == [])
esrc = open(os.path.join(SRC, "differential_analysis", "extend.py")).read()
osrc = open(os.path.join(SRC, "differential_analysis", "own_edit.py")).read()
check("the impact extension applies the hold", "values, args, rep = hold_replayed(values, args, replay_reads(" in esrc)
check("validate_edit applies the refusal", "fails += reach_replayed(target, entries, pcarve or vcarve, agent, rd)" in osrc)

print()
if fails:
    print(f"{len(fails)} FAILED: {fails}")
    sys.exit(1)
print("ALL TESTS PASSED")
