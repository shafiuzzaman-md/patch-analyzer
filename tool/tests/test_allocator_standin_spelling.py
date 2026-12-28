"""test_allocator_standin_spelling.py -- the allocator stand-in check reads the tool's own spelling, and names the return
and the file it actually means.

The generated closure may end its realloc stand-in with `return (realloc)(p, n);`, because
`#define realloc(p, n) rcfg_realloc(p, n)` sits on the next line and the bare name would recurse. The check
accepts that spelling, and its sentence does not quote `0`, a return the firing condition allows.

These run alloc_standin_check directly on those shapes.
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

# The draft's own stand-in: a null early return, then the real
# allocator reached through the parenthesized designator because the macro shadows the bare name.
DRAFT = """
void *rcfg_realloc(void *p, unsigned long n)
{
    if (!n) return 0;
    return (realloc)(p, n);
}
#define realloc(p, n) rcfg_realloc(p, n)
"""

# The same stand-in carving memory out of a fixed object, which is what the check is for.
CARVED = """
void *rcfg_realloc(void *p, unsigned long n)
{
    if (!n) return 0;
    return rcfg_obj_get();
}
"""

BARE = """
void *rcfg_realloc(void *p, unsigned long n)
{
    if (!n) return 0;
    void *q = malloc(n);
    if (q) memcpy(q, p, n);
    return q;
}
"""

print("\n[1.] the parenthesized designator counts as a fresh allocation")

check("(realloc)(p, n) is recognised", H._FRESH.search("return (realloc)(p, n);") is not None)
check("and the bare spelling still is", H._FRESH.search("void *q = malloc(n);") is not None)
check("spacing inside the designator is tolerated",
      H._FRESH.search("return ( realloc )(p, n);") is not None
      or H._FRESH.search("return (realloc) (p, n);") is not None)
check("a mere mention is still not a call",
      H._FRESH.search("/* uses realloc semantics */ int realloc_count;") is None)

check("the tool's own draft now passes the check", H.alloc_standin_check(DRAFT) == [],
      H.alloc_standin_check(DRAFT))
check("a stand-in with a bare malloc passes", H.alloc_standin_check(BARE) == [],
      H.alloc_standin_check(BARE))

print("\n[2.] a stand-in that really does carve from a fixed object still fires")

msgs = H.alloc_standin_check(CARVED)
check("it fires", len(msgs) == 1, msgs)
if msgs:
    m = msgs[0]
    check("and it names the offending return, not the null one",
          "rcfg_obj_get" in m and not re.search(r"returns\s+0\b", m), m)
    check("it is still a C2 failure", m.startswith("C2: "), m)

print("\n[3.] the message says which file the stand-in was read in")

h_only = H.alloc_standin_check(CARVED, "")
c_only = H.alloc_standin_check("", CARVED)
check("a stand-in in the harness says so", h_only and "the harness" in h_only[0], h_only)
check("a stand-in in the closure says so", c_only and "the closure" in c_only[0], c_only)
# only the "in <file>" slot may differ: the body says "an object the harness fixed" either way,
# because the harness is what fixed the object wherever the stand-in is written
check("the two messages differ only in the file named",
      h_only and c_only
      and h_only[0].replace("in the harness", "in X", 1) == c_only[0].replace("in the closure", "in X", 1),
      (h_only, c_only))
check("it tells the agent to fix that same file",
      c_only and "in that same file" in c_only[0], c_only)

print("\n[4.] a fresh allocation in one text does not excuse the other")

both = H.alloc_standin_check(BARE, CARVED)
check("the closure's carving stand-in still fires when the harness allocates",
      len(both) == 1 and "the closure" in both[0], both)

print("\n[5.] it does not raise on the shapes a harness can take")

for name, args in (("empty", ("",)), ("None", (None,)), ("no texts", ()),
                   ("a declaration only", ("void *rcfg_realloc(void *p, unsigned long n);",)),
                   ("an unbraced body", ("void *rcfg_realloc(void *p)",)),
                   ("a non-pointer return", ("int rcfg_realloc(void *p) { return rcfg_obj_get(); }",))):
    try:
        r = H.alloc_standin_check(*args)
        ok, detail = isinstance(r, list), r
    except Exception as e:
        ok, detail = False, "%s: %s" % (type(e).__name__, e)
    check("alloc_standin_check survives: " + name, ok, detail)

check("a stand-in that returns no pointer is not this check's business",
      H.alloc_standin_check("int rcfg_realloc(void *p) { return rcfg_obj_get(); }") == [])

print()
if fails:
    print("%d FAILURE(S): %s" % (len(fails), ", ".join(fails)))
    sys.exit(1)
print("ALL TESTS PASSED")
