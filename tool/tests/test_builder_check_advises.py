"""test_builder_check_advises.py -- the builder check advises and cannot refuse a contract.

stub_builder_check's findings reach the agent as advice. They never enter `static`, where everything skips C1
and returns, so a finding on a name cannot cost the contract.
"""
import os
import re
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

ARVO27710 = ["flb_sds_destroy", "sds_alloc", "flb_sds_increase"]

print("\n[1.] the message is advice, not a C2 failure")

m = H.stub_builder_check(ARVO27710)
check("it still fires", len(m) == 1, m)
if m:
    check("prefixed ADVICE", m[0].startswith("ADVICE: "), m[0])
    check("and NOT C2", not m[0].startswith("C2"), m[0])
    check("it still names the builders", "sds_alloc" in m[0] and "flb_sds_increase" in m[0], m[0])
    check("and still says where to define them", "closure.h" in m[0], m[0])

print("\n[2.] nothing routes it into `static`, which is fatal")

src = open(os.path.join(SRC, "contract_synthesis", "harness_check.py")).read()
check("check() no longer adds it to static", "static += stub_builder_check(" not in src)
check("it is collected separately", "builder_advice = stub_builder_check(" in src)
check("and reported on res", 'res["advice"] = builder_advice' in src)

print("\n[3.] it cannot reach the C2 or C3 or DOMAIN failure lists")

check("a C2 split would not pick it up",
      not any(x.startswith("C2") for x in H.stub_builder_check(ARVO27710)))
for pre in ("C3", "DOMAIN", "C1", "C4"):
    check("nor the " + pre + " list",
          not any(x.startswith(pre) for x in H.stub_builder_check(ARVO27710)))

print("\n[4.] the fatal branch is still the one this avoids")

i = src.find("if static:")
j = src.find("static checks failed")
check("`if static:` still skips C1 and returns", 0 < i < j, (i, j))

print("\n[5.] the behaviour that was right is unchanged")

check("the pointer gate still applies",
      H.stub_builder_check(ARVO27710, ret_is_pointer=False) == [])
check("a non-builder stub list is still silent",
      H.stub_builder_check(["gf_log", "gf_free", "gf_list_get"]) == [])
check("A task's builders are still named",
      "gf_strdup" in "".join(H.stub_builder_check(["gf_strdup", "gf_dynstrcat", "gf_log"])))
check("a duplicated name is still named once",
      "".join(H.stub_builder_check(["gf_strdup", "gf_strdup"])).count("gf_strdup") == 1)
for name, args in (("empty", ([],)), ("None", (None,)), ("runtime name", (["vp_malloc"],))):
    try:
        r = H.stub_builder_check(*args); ok = isinstance(r, list)
    except Exception as e:
        ok, r = False, f"{type(e).__name__}: {e}"
    check("survives: " + name, ok, r)

print()
if fails:
    print("%d FAILURE(S): %s" % (len(fails), ", ".join(fails)))
    sys.exit(1)
print("ALL TESTS PASSED")
