#!/usr/bin/env python3
"""test_symbolic_location_census.py -- the constrained-symbolic question is answered by a census of the harness's symbolic locations.

PRECISE-4 asks whether every symbolic location carries a constraint, so none is free over its type. It is answered
by a census, not by one assertion. The domain is an array the
runtime makes symbolic and the harness constrains byte by byte, so a byte with no assume is the domain's EXTENT
rather than a fault. A stub's output is unconstrained by design, because an unknown call result must not be
narrowed and the prompt requires exactly that. Only an introduced object, a reach widening or a patch variable,
that carries no constraint is a value symbolic over its type with nothing recorded.

So the answer is a census: every symbolic location by kind, how many carry a constraint, and the introduced ones
that do not, named.

1. the kinds are told apart: the domain, a carrier, a stub's value, an introduced object.
2. a domain byte with no assume is counted as the domain's extent, never reported.
3. a stub's output with no constraint is counted and is NOT reported as unrecorded.
4. an introduced object with no constraint IS named, since that is the case the principle is about.
5. one with a constraint in its own window is counted as constrained.
6. the census is reported beside C1, C2, C3 and the domain lock, and never turns into a failure.
7. questions.py's PRECISE-4 names it, and only FAITHFUL-4 is left unchecked.
Ends with ALL TESTS PASSED.
"""
import inspect, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import harness_check as HC, questions as Q, ktest                              # noqa: E402
fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

HARNESS = """
void vp_harness_setup(void)
{
    unsigned char *vp_in = (unsigned char *)vp_input();
    klee_assume(vp_in[0] == 0xc0);   /* held at the PoC's value */
    klee_assume(vp_in[1] == 0x00);
    klee_assume(vp_in[2] == 0x00);
    static unsigned char vp_cov_o[8];
    klee_make_symbolic(vp_cov_o, sizeof vp_cov_o, "vp_cov");
    static unsigned char vp_hv_a[8];
    vp_make_symbolic(vp_hv_a, sizeof vp_hv_a, "vp_hv_read");
    static unsigned char vp_pv[4];
    vp_make_symbolic(vp_pv, sizeof vp_pv, "vp_intro_pv");
    {
      uint64_t vp_v = 0;
      klee_assume(((vp_v & 255ULL) <= 46ULL) | ((vp_v & 255ULL) == 46ULL));
    }
    static unsigned char vp_bare[2];
    vp_make_symbolic(vp_bare, sizeof vp_bare, "vp_intro_bare");
}
"""

print("[1. the kinds]")
c = HC.symbolic_census(HARNESS, n=12)
kinds = {o["name"]: o["kind"] for o in c["objects"]}
check("a carrier is a carrier", kinds.get("vp_cov") == "carrier", kinds)
check("a havoc value is a stub", kinds.get("vp_hv_read") == "stub", kinds)
check("an introduced object is introduced",
      kinds.get("vp_intro_pv") == "introduced" and kinds.get("vp_intro_bare") == "introduced", kinds)
check("the domain is not one of the objects, since the runtime makes it symbolic",
      "domain" not in {o["kind"] for o in c["objects"]}, c["objects"])
check("the patch-variable prefix is classified as introduced",
      HC._symbolic_kind(ktest.PATCH_VAR_PREFIX) == "introduced", ktest.PATCH_VAR_PREFIX)
check("every record object is a carrier",
      all(HC._symbolic_kind(x) == "carrier" for x in ktest.RECORD_OBJECTS), ktest.RECORD_OBJECTS)

print("[2. the domain's extent]")
check("the constrained bytes are the ones an assume names", c["domain"]["constrained"] == 3, c["domain"])
check("the rest are the domain's extent", c["domain"]["free"] == 9, c["domain"])
check("and it is counted, not reported", "vp_input" not in c["unrecorded"], c["unrecorded"])
check("with no size given the extent is unknown rather than zero",
      HC.symbolic_census(HARNESS)["domain"]["free"] is None, HC.symbolic_census(HARNESS)["domain"])

print("[3. a stub's output]")
st = c["by_kind"].get("stub") or {}
check("it is counted", st.get("n") == 1, c["by_kind"])
check("as unconstrained", st.get("constrained") == 0, c["by_kind"])
check("and it is NOT reported, since an unknown call result must not be narrowed",
      "vp_hv_read" not in c["unrecorded"], c["unrecorded"])

print("[4. an introduced object with nothing recorded]")
check("it is named", c["unrecorded"] == ["vp_intro_bare"], c["unrecorded"])
check("and the one with a constraint is not",
      next(o for o in c["objects"] if o["name"] == "vp_intro_pv")["constrained"], c["objects"])
check("the introduced kind counts one of two as constrained",
      (c["by_kind"].get("introduced") or {}) == {"n": 2, "constrained": 1}, c["by_kind"])

print("[5. the assume count]")
check("every assume of the harness is counted", c["assumes"] == 4, c["assumes"])
check("a harness with nothing symbolic censuses cleanly",
      HC.symbolic_census("void f(void) { }", n=4)["objects"] == [], HC.symbolic_census("void f(void) { }", n=4))
check("and comments cannot create a symbolic location",
      HC.symbolic_census('/* vp_make_symbolic(x, 1, "vp_intro_x"); */', n=1)["objects"] == [],
      HC.symbolic_census('/* vp_make_symbolic(x, 1, "vp_intro_x"); */', n=1))

print("[6. where it is reported]")
src = inspect.getsource(HC.check)
check("beside the other checks", 'res["constrained"] = symbolic_census(agent_text, n)' in src, src[:300])
check("and never as a failure",
      'res["constrained"]' in src and "fails.append" not in src.split('res["constrained"]')[1][:200], src[:200])
check("a failure to census does not fail the check",
      'res["constrained"] = {"error"' in src, src[:200])

print("[7. the question now has its check]")
pr4 = next(r for r in Q.TABLE if r[0] == "PRECISE-4")
check("PRECISE-4 names it", pr4[2] == "the symbolic census", pr4)
check("and points at the function", "harness_check.symbolic_census" in pr4[3], pr4[3])
check("its kind is static", pr4[4] == "static", pr4)
check("only one question is left unchecked", {r[0] for r in Q.unchecked()} == {"FAITHFUL-4"},
      sorted(r[0] for r in Q.unchecked()))
check("the prompt says what settles it", "the symbolic census" in Q.prompt_block(),
      [l for l in Q.prompt_block().splitlines() if "PRECISE-4" in l])
check("and the module says why it is a census rather than one assertion",
      "kind-dependent" in (Q.__doc__ or ""), (Q.__doc__ or "")[:300])
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
