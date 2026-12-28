#!/usr/bin/env python3
"""test_dependency_sources_klee_terms.py -- the dependency analysis's sources translated into KLEE terms by the agent, checked by the tool.

1. signed_value and window_expr: a signed source is compared sign-extended, an unsigned one by range_expr.
2. check_encoding: a byte the input may not stand for, a byte serving two sources, a width that does not match the
   bytes, and a source that does not reassemble the PoC's recorded value are each refused; a sound encoding gives the
   variables with their signedness, and "high_first" is stored low first.
3. encode: the prompt carries the sources, the tool's own rules and the places it is weakest, and the ones the
   analysis could not place; a source left out of the encoding becomes an assumption of the contract.
4. the window of a signed source is emitted signed, and synthesis runs the encoding before the relaxation.
Ends with ALL TESTS PASSED.
"""
import os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
sys.path.insert(0, os.path.dirname(HERE))
import widen as WD, materialize, domain_gate as DG                            # noqa: E402
fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:300]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

print("[1. the signed window]")
e = WD.window_expr([0, 1], -5, 5, signed=True, width=2)
check("a signed source is sign-extended, with no shift of a signed value",
      "(long long)" in e and "^ 32768ULL" in e and "- 32768LL" in e and ">= -5LL" in e and "<= 5LL" in e, e)
check("an unsigned source is as before", WD.window_expr([0, 1], 0, 300) == WD.range_expr([0, 1], 0, 300))
check("the bytes are assembled low first", "vp_in[0] << 0" in e and "vp_in[1] << 8" in e, e)

print("[2. check_encoding]")
# region 0 is the target, 16 bytes; region 1 holds a pointer word at offset 0, which the input may not stand for
cv = materialize.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": 0, "pointer_bytes": 8,
                        "crash": {"line": 1},
                        "args": [{"index": 2, "kind": "int", "value": 0x0105}],
                        "calls": {"ids": {"g": 0}, "records": {"g": [{"seq": 0, "line": 7, "ret": "2a000000",
                                                                      "writes": []}]}},
                        "regions": [{"id": 0, "size": 16, "role": "target", "base_addr": 4096,
                                     "bytes_inline": "00112233445566778899aabbccddeeff"}]}, "/nonexistent")
RECS = [{"i": 0, "kind": "argument", "line": 9, "fields": {"index": 2, "width": 2}, "default": [["arg", 2, 0],
                                                                                                ["arg", 2, 1]]},
        {"i": 1, "kind": "captured", "line": 7, "fields": {"region": 0, "off": 4, "width": 2},
         "default": [[0, 4], [0, 5]]},
        {"i": 2, "kind": "call", "line": 7, "fields": {"name": "g"}, "default": [["ret", "g", 0]]}]
good = [{"origin": 0, "bytes": [("arg", 2, 0), ("arg", 2, 1)], "width": 2, "signed": True},
        {"origin": 1, "bytes": [(0, 4), (0, 5)], "width": 2}]
v, f = WD.check_encoding(cv, RECS, good)
check("a sound encoding gives the variables", not f and len(v) == 2, (v, f))
check("the signedness is carried", v[0]["signed"] is True and v[1]["signed"] is False, v)
hi = [{"origin": 0, "bytes": [("arg", 2, 1), ("arg", 2, 0)], "order": "high_first", "width": 2}]
v2, f2 = WD.check_encoding(cv, RECS, hi)
check("high_first is stored low first", not f2 and v2[0]["bytes"] == [("arg", 2, 0), ("arg", 2, 1)], (v2, f2))
_v, f3 = WD.check_encoding(cv, RECS, [{"origin": 0, "bytes": [("arg", 2, 0)], "width": 2}])
check("a width that does not match the bytes is refused", f3 and "states width 2 over 1" in f3[0], f3)
_v, f4 = WD.check_encoding(cv, RECS, [{"origin": 0, "bytes": [("arg", 2, 0), ("arg", 2, 1)], "width": 2},
                                      {"origin": 1, "bytes": [("arg", 2, 0)], "width": 1}])
check("a byte serving two sources is refused", f4 and "already encoded" in f4[0], f4)
_v, f5 = WD.check_encoding(cv, RECS, [{"origin": 9, "bytes": [(0, 4)], "width": 1}])
check("a source the analysis never reported is refused", f5 and "did not report" in f5[0], f5)
# the PoC round trip: argument 2 recorded 0x0105, so taking only its low byte as a 1-byte value cannot reassemble it
_v, f6 = WD.check_encoding(cv, RECS, [{"origin": 0, "bytes": [("arg", 2, 1)], "width": 1}])
check("a source that does not reassemble the PoC's recorded value is refused",
      f6 and "does not reassemble" in f6[0], f6)
_v, f7 = WD.check_encoding(cv, RECS, [{"origin": 2, "bytes": [("ret", "g", 0)], "width": 1}])
check("a recorded return reassembles through a one-byte encoding of 0x2a", not f7, f7)

print("[3. encode]")
d = tempfile.mkdtemp(prefix="vp_test_dependency_sources_klee_terms_")
class T:
    function, ret, params = "f", "int", []
    report = {"frame": [0, "f", "v.c", 9], "kind": "heap-buffer-overflow", "access": "READ of size 4"}
    poc, name, vulnerable, directory = {}, "t", "vul.c", d
    def path(self, n): return os.path.join(d, n)
UNPLACED = [{"i": 3, "line": 11, "why": "a dynamic index the static walk cannot place"}]
saved = (WD.origin_records, WD.relax_facts)
prompts = []
try:
    WD.origin_records = lambda *a, **k: (RECS, UNPLACED)
    WD.relax_facts = lambda *a, **k: "# the report, the PoC run and the code"
    class Agent:
        unavailable = refused = rate_limited = None
        def __init__(self, reply): self.reply = reply
        def ready(self): return True, ""
        def answer(self, prompt, workdir):
            prompts.append(prompt)
            return self.reply
    ok_reply = ('reasoning\n```json\n{"encoding": [{"origin": 0, "bytes": [{"arg": 2, "byte": 0}, '
                '{"arg": 2, "byte": 1}], "width": 2, "signed": true}, {"origin": 1, "bytes": [{"region": 0, '
                '"off": 4}, {"region": 0, "off": 5}], "width": 2}, {"origin": 2, "bytes": [{"ret": "g", '
                '"byte": 0}], "width": 1}], "unplaceable": [{"origin": 3, "why": "no byte of the carve holds it"}]}\n```')
    r = WD.encode(T(), cv, os.path.join(d, "enc1"), agent=Agent(ok_reply), facts_md="# Facts")
    p = prompts[0]
    check("the prompt lists the sources with the tool's own translation",
          "The analysis's sources" in p and "the tool would take" in p and "argument" in p, p[:300])
    check("the prompt says where the tool's rules are weakest",
          "a scan has no length" in p and "only the callee's name" in p and "low byte first" in p)
    check("the prompt lists what the analysis could not place",
          "could NOT place" in p and "a dynamic index" in p)
    check("the encoding is admitted", r["ok"] and len(r["variables"]) == 3, r.get("rounds"))
    check("the source the agent could not place is recorded", r.get("unplaceable") == [3], r.get("unplaceable"))
    check("and it becomes an assumption of the contract",
          r.get("assumption") and "not in the domain" in r["assumption"], r.get("assumption"))
    # a source dropped from the encoding without a word is an assumption too, not a silence
    one = ('```json\n{"encoding": [{"origin": 0, "bytes": [{"arg": 2, "byte": 0}, {"arg": 2, "byte": 1}], '
           '"width": 2}]}\n```')
    r2 = WD.encode(T(), cv, os.path.join(d, "enc2"), agent=Agent(one), facts_md="")
    check("a source dropped in silence is still an assumption",
          r2["ok"] and r2.get("assumption") and "3 contributing source(s)" in r2["assumption"], r2.get("assumption"))
    r3 = WD.encode(T(), cv, os.path.join(d, "enc3"), agent=None)
    check("with no agent the tool's own rules stand", not r3["ok"] and r3.get("variables") is None, r3)
finally:
    WD.origin_records, WD.relax_facts = saved

print("[4. the window and the wiring]")
poc = bytes([0xfb, 0xff])
h, r, k = WD.apply_step([{"kind": "captured", "idx": [0, 1], "signed": True, "width": 2}], [(0, 0), (0, 1)], poc,
                        {0, 1}, [], {"range_group": 0, "range": [-10, 10]})
check("a signed source's window is stored with its signedness",
      r == [((0, 1), -10, 10, True, 2)] and h == set(), (h, r, k))
a = WD.assumes_for([(0, 0), (0, 1)], poc, set(), r)
check("and emitted signed", a and "(long long)" in a[0] and ">= -10LL" in a[0], a)
src = open(os.path.join(L.CONTRACT_SYNTHESIS, "synthesize.py")).read()
check("the encoding runs before the relaxation", 'enc = WD.encode(self.target, carve, os.path.join(root, "encoding")' in src)
check("its variables go to the relaxation",
      'variables = enc.get("variables") if enc.get("ok") else None' in src)
check("its assumption is carried onto the domain",
      'w.setdefault("assumptions", []).append(enc["assumption"])' in src
      and '"assumptions": list(w.get("assumptions") or [])' in src)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
