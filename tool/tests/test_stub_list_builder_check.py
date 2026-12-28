"""test_stub_list_builder_check.py -- the stub-list builder check fires on the names that actually caused
RETURN_NOT_OBSERVED, stays quiet on the rest of the same stub lists, and does not disturb
alloc_standin_check.

The two cases are stub lists that include sds_alloc and flb_sds_increase, and
gf_strdup and gf_dynstrcat. In both the entry function
returns a pointer the stubbed builder was supposed to produce, so stubs._zero's `ret ptr null`
leaves the return in neither window's block list and vp_ret_pair answers -1.

These run stub_builder_check directly on the two stub lists, so a
regression has to break the function rather than only a message.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
for d in (SRC, os.path.join(SRC, "contract_synthesis"), os.path.join(SRC, "common")):
    if d not in sys.path:
        sys.path.insert(0, d)

fails = []


def check(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name + ("" if ok else "\n        " + str(detail)[:400]))
    if not ok:
        fails.append(name)


import harness_check as H                                                # noqa: E402

# The stub lists of the two cases.
ARVO27710 = ["flb_sds_destroy", "sds_alloc", "flb_sds_increase"]
OSSFUZZ14 = ["gf_log_tool_level_on", "gf_log_lt", "gf_net_get_utc", "gf_log", "gf_error_to_string",
             "gf_strdup", "gf_list_get", "gf_mpd_resolve_url", "gf_dynstrcat", "gf_free"]

print("\n[1.] the builders that caused it are recognised")

for nm in ("gf_strdup", "gf_dynstrcat", "flb_sds_increase"):
    check("builder name: " + nm, H._BUILDER_NAME.search(nm) is not None)
check("sds_alloc is already an allocator name", H._ALLOC_NAME.search("sds_alloc") is not None)

print("\n[2.] the rest of the same stub lists stay quiet")

for nm in ("gf_log", "gf_log_lt", "gf_free", "gf_list_get", "gf_net_get_utc",
           "gf_error_to_string", "gf_mpd_resolve_url", "flb_sds_destroy"):
    check("not a builder: " + nm,
          H._BUILDER_NAME.search(nm) is None and H._ALLOC_NAME.search(nm) is None)

print("\n[3.] the check fires on each case and names the right functions")

m = H.stub_builder_check(ARVO27710)
check("A task fires once", len(m) == 1, m)
if m:
    check("it names sds_alloc and flb_sds_increase",
          "sds_alloc" in m[0] and "flb_sds_increase" in m[0], m[0])
    check("and not the destroy it must not touch", "flb_sds_destroy" not in m[0], m[0])
    # Advice, not a failure. A C2 entry reaches `static`, and anything in `static` skips C1 and returns.
    check("it is advice, not a C2 failure",
          m[0].startswith("ADVICE: ") and not m[0].startswith("C2"), m[0])
    check("it says where to define them", "closure.h" in m[0], m[0])
    check("it names the signal the agent will otherwise get",
          "RETURN_NOT_OBSERVED" in m[0], m[0])

m2 = H.stub_builder_check(OSSFUZZ14)
check("A task fires once", len(m2) == 1, m2)
if m2:
    check("it names gf_strdup and gf_dynstrcat",
          "gf_strdup" in m2[0] and "gf_dynstrcat" in m2[0], m2[0])
    check("and none of the loggers", "gf_log" not in m2[0], m2[0])

print("\n[4.] a function that returns no pointer is not this check's business")

check("no pointer return, no message", H.stub_builder_check(ARVO27710, ret_is_pointer=False) == [])

print("\n[5.] it does not raise on the shapes a stub list can take")

for name, args in (("empty list", ([],)), ("None", (None,)), ("no builders", (["gf_log", "gf_free"],)),
                   ("a runtime name", (["vp_malloc"],)), ("duplicate names", (["gf_strdup", "gf_strdup"],))):
    try:
        r = H.stub_builder_check(*args)
        ok, detail = isinstance(r, list), r
    except Exception as e:
        ok, detail = False, "%s: %s" % (type(e).__name__, e)
    check("stub_builder_check survives: " + name, ok, detail)

check("a vp_ name is never named", "vp_malloc" not in "".join(H.stub_builder_check(["vp_malloc"])))
check("a duplicated name is named once",
      "".join(H.stub_builder_check(["gf_strdup", "gf_strdup"])).count("gf_strdup") == 1,
      H.stub_builder_check(["gf_strdup", "gf_strdup"]))

print("\n[6.] alloc_standin_check is undisturbed by the _FRESH edit")

DRAFT = """
void *rcfg_realloc(void *p, unsigned long n)
{
    if (!n) return 0;
    return (realloc)(p, n);
}
"""
CARVED = """
void *rcfg_realloc(void *p, unsigned long n)
{
    if (!n) return 0;
    return rcfg_obj_get();
}
"""
check("the parenthesized designator still counts as fresh", H.alloc_standin_check(DRAFT) == [],
      H.alloc_standin_check(DRAFT))
check("a carving stand-in still fires", len(H.alloc_standin_check(CARVED)) == 1,
      H.alloc_standin_check(CARVED))
check("_FRESH still matches a bare malloc", H._FRESH.search("void *q = malloc(n);") is not None)

print("[7.] the check is wired into harness_check.check, behind the pointer gate")
hc = open(os.path.join(SRC, "contract_synthesis", "harness_check.py")).read()
i_alloc = hc.find("static += alloc_standin_check(")
i_stub = hc.find("builder_advice = stub_builder_check(")      # never `static +=`
check("check() calls stub_builder_check", i_stub > 0)
check("it runs beside the other C2 checks", i_alloc > 0 and i_stub > i_alloc)
check("and it is collected apart from the fatal list",
      "static += stub_builder_check(" not in hc and 'res["advice"] = builder_advice' in hc)
check("it is gated on the pointer shape", 'return_shape(getattr(target, "ret", "void")' in hc)
check("it reads target.stubs", 'getattr(target, "stubs", None)' in hc)
w = open(os.path.join(SRC, "common", "wrapper.py")).read()
check("wrapper still gates vp_ret_pair on the same shape",
      'if shape == "pointer" else ""' in w)

import wrapper as W                                                      # noqa: E402
check("return_shape says pointer for a pointer return", W.return_shape("char *") == "pointer")
check("and not for a scalar or void",
      W.return_shape("int") != "pointer" and W.return_shape("void") != "pointer")


class _T:
    stubs = ["gf_strdup", "gf_log"]
    ret = "char *"


class _TV:
    stubs = ["gf_strdup"]
    ret = "void"


check("a pointer-returning target would fire",
      len(H.stub_builder_check(_T.stubs, W.return_shape(_T.ret) == "pointer")) == 1)
check("a void-returning target stays silent",
      H.stub_builder_check(_TV.stubs, W.return_shape(_TV.ret) == "pointer") == [])

print()
if fails:
    print("%d FAILURE(S): %s" % (len(fails), ", ".join(fails)))
    sys.exit(1)
print("ALL TESTS PASSED")
