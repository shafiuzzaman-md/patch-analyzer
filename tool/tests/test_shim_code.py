#!/usr/bin/env python3
"""A shim.h routine is the module's own pure code, so it is never recorded, replayed or offered as a
domain source. capture.call_sites leaves shim_ callees out, a carve that lists them loads without them
(materialize.without_shims), the facts' call tree does not list them, and the domain gate refuses a plan naming
a shim's return. Host only. Ends with ALL TESTS PASSED."""
import os, sys, types

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import capture, materialize, domain_gate                                        # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:700]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


LL = """define i8* @f(i8* %h, i64 %n) {
entry:
  %a = call i32 @shim_strncmp(i8* %h, i8* %h, i64 %n)
  %b = call i8* @shim_memchr(i8* %h, i32 0, i64 %n)
  %c = call i32 @sc_read(i8* %h)
  ret i8* %b
}
"""
print("the recorder")
s = capture.call_sites(LL, "f")
check("a program callee is a call site", "sc_read" in s, s)
check("shim.h's routines are not", not [n for n in s if n.startswith("shim_")], sorted(s))

print("a carve an earlier capture wrote")
D = {"calls": {"ids": {"shim_memchr": 0, "shim_strncmp": 1, "sc_read": 2},
               "records": {"shim_strncmp": [{"seq": 0, "ret": "ffffffff", "writes": [], "args": {}}],
                           "sc_read": [{"seq": 0, "ret": "01000000", "writes": [], "args": {}}]},
               "params": {"shim_strncmp": ["i8*", "i8*", "i64"], "sc_read": ["i8*"]}, "error": None}, "regions": []}
W = materialize.without_shims(D)
check("the shim's records, ids and parameters are left out", set(W["calls"]["records"]) == {"sc_read"}
      and set(W["calls"]["ids"]) == {"sc_read"} and set(W["calls"]["params"]) == {"sc_read"}, W["calls"])
check("the names left out are kept", W["calls"].get("shims") == ["shim_memchr", "shim_strncmp"], W["calls"].get("shims"))
check("the document on disk is not changed", "shim_strncmp" in D["calls"]["records"] and "shims" not in D["calls"])
check("a carve with no shim call is the same object", materialize.without_shims({"calls": {"records": {"sc_read": []}}})["calls"].get("shims") is None)
N = {"regions": []}
check("a carve with no calls is returned as is", materialize.without_shims(N) is N)
check("the other keys keep", W["calls"]["error"] is None and W["regions"] == [])

print("the replay")
carve = types.SimpleNamespace(d=W)
rec = (carve.d.get("calls") or {}).get("records") or {}
check("the replay's names come from the records, so no shim case is written", sorted(rec) == ["sc_read"])

print("the domain gate")
carve_old = types.SimpleNamespace(d=W, regions={}, blocks={}, outs={})
check("a shim's return has no record to vary", domain_gate._ret_record(carve_old, "shim_strncmp") is None)
src = open(os.path.join(SRC, "contract_synthesis", "domain_gate.py")).read()
check("D1 says a shim runs as code", "is shim.h's own routine, which runs as code over its operands" in src)
check("the program callee's return is still a location", domain_gate._ret_record(carve_old, "sc_read") is not None)

print("the facts")
fsrc = open(os.path.join(SRC, "contract_synthesis", "facts.py")).read()
check("the call tree leaves shim.h's routines out", 'if not f.startswith("shim_")' in fsrc)

print("\n" + ("ALL TESTS PASSED" if not fails else f"{len(fails)} FAILED: {fails}"))
sys.exit(1 if fails else 0)
