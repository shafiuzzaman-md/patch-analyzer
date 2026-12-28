"""test_redirected_leaf_stub_plan.py -- a redirected replay leaf is looked up in the stub plan under the callee it stands for.

Every replayed leaf is redirected under stubs.RR_DEFINED, wherever its call is. harness_check.stub_plan_check must
not take such a leaf for a stub the agent added and demand a VP_STUB_PLAN entry keyed by the redirect name: the
agent keys its plan by the callee, and nothing tells it the tool renames the leaf.

The requirement itself stands, so these also pin that it still bites: a stub with no entry is still refused,
and an entry keyed only by the redirect name does NOT excuse a bare stub. The mapping is one-directional.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "t")
os.environ.setdefault("VP_HARNESS", "reference")
import harness_check as hc                                                   # noqa: E402
import stubs                                                                 # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name + ("" if ok else "\n        " + str(detail)[:400]))
    if not ok:
        fails.append(name)


RR = stubs.RR_DEFINED
DRAFT = "void vp_harness_setup(void) { }\n"
LEAF = "unsigned %sfoo(void) { return 1; }\n" % RR
BARE = "unsigned foo(void) { return 1; }\n"
# the real syntax: _PLAN finds /* VP_STUB_PLAN ... */ and each entry inside is "callee: key=value; ..."
PLAN_CALLEE = "/* VP_STUB_PLAN\n * foo: influence=vulnerability; constraint=recorded\n */\n"
PLAN_RR = "/* VP_STUB_PLAN\n * %sfoo: influence=vulnerability; constraint=recorded\n */\n" % RR


def influence_none(nm):
    return {"class": "none", "evidence": ["x"]}


def complains(agent_text, influence=influence_none):
    msgs = hc.stub_plan_check(None, DRAFT, agent_text, influence)
    return any("has no VP_STUB_PLAN entry" in m for m in msgs)


print("\n[1.] the fixture parses as intended, so a pass is not an accident")

check("an entry keyed by the callee parses", sorted(hc.stub_plan(PLAN_CALLEE)) == ["foo"],
      sorted(hc.stub_plan(PLAN_CALLEE)))
check("an entry keyed by the redirect name parses", sorted(hc.stub_plan(PLAN_RR)) == [RR + "foo"],
      sorted(hc.stub_plan(PLAN_RR)))
check("the redirect prefix is what the emitter uses", RR == "vprr__", RR)

print("\n[2.] the lookup: a redirected leaf is answered by the callee's entry")

check("a redirected leaf with the callee's entry is accepted",
      not complains(DRAFT + LEAF + PLAN_CALLEE))
check("a redirected leaf with an entry under its own redirect name is accepted too",
      not complains(DRAFT + LEAF + PLAN_RR))
check("a redirected leaf with NO entry is still refused, so the requirement still bites",
      complains(DRAFT + LEAF))

print("\n[3.] nothing is weakened: the mapping is one-directional")

check("a bare stub with the callee's entry is accepted", not complains(DRAFT + BARE + PLAN_CALLEE))
check("a bare stub with NO entry is still refused", complains(DRAFT + BARE))
check("a bare stub is NOT excused by an entry keyed only under the redirect name",
      complains(DRAFT + BARE + PLAN_RR))
check("an unrelated callee's entry excuses nothing",
      complains(DRAFT + LEAF + "/* VP_STUB_PLAN\n * other: influence=none\n */\n"))

print("\n[4.] the other C2 checks still apply to a redirected leaf")

# a leaf that influences the vulnerability and forces a fixed result must still be refused on that
# ground, which is a different message from the missing-entry one
def influence_vuln(nm):
    return {"class": "vulnerability", "evidence": ["it decides line 7"]}


forced = "unsigned %sfoo(unsigned a) { return 7; }\n" % RR
msgs = hc.stub_plan_check(None, DRAFT, DRAFT + forced + PLAN_CALLEE, influence_vuln)
check("an influencing redirected leaf is still examined, not waved through",
      any("C2" in m for m in msgs), msgs)
check("and the complaint is no longer the missing-entry one",
      not any("has no VP_STUB_PLAN entry" in m for m in msgs), msgs)

print("\n[5.] it survives the shapes it can be handed")

for name, agent in (("empty agent text", ""),
                    ("draft only", DRAFT),
                    ("a leaf whose name is exactly the prefix", DRAFT + "unsigned %s(void) { return 1; }\n" % RR),
                    ("a plan block with no entries", DRAFT + LEAF + "/* VP_STUB_PLAN */\n")):
    try:
        r = hc.stub_plan_check(None, DRAFT, agent, influence_none)
        check("stub_plan_check survives: " + name, isinstance(r, list), r)
    except Exception as e:
        check("stub_plan_check survives: " + name, False, "%s: %s" % (type(e).__name__, e))

print()
if fails:
    print("%d FAILURE(S): %s" % (len(fails), ", ".join(fails)))
    sys.exit(1)
print("ALL TESTS PASSED")
