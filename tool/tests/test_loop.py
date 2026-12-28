#!/usr/bin/env python3
"""The contract synthesis loop (contract_synthesis/loop.py).

A toy F reads buf[k] (line 19, the reported access) with k = s->len passed through adjust(), whose branch on
s->mode (line 7) the patch changes; the PoC run has mode 0, so the draft (len symbolic, everything else carved)
never reaches line 7. The patch also changes unused_fn (line 12), which F never calls. helper is recorded on the
PoC run; probe is never called on it.

Host part (no clang): the signals; the patch's impacted lines; the scope; V, VAL, COV and their signals; the
sanitizer outcome rule; NO-TOUCH; no invented value; the bound rules (closed without the bounds check); the edit kinds;
UNDECIDED's cause; the PROVENANCE suffix; the stopping rules (cost cap, no agent); the klee instrument's listing
and budget; the canned agent; a round derive enumerated (VAL from its own check, the loop enumerating nothing).
Image part (clang-14, KLEE), the loop end to end through synthesize() with a canned CommandProposer agent:
 1. loop off: the draft is admitted, no loop record;
 2. loop on, no agent: round 1 meets V, VAL and C4 but not COV (line 7); the loop stops and admits it with
    patched's line 7 partial, line 12 listed outside F's call tree;
 3. loop on, canned agent: round 2 makes mode symbolic (a widen): COV holds, admitted, agent-edited, exhaustive,
    the edit, the feedback and the prompt kept;
 4. the cap: the canned edit stands in for adjust (NO-TOUCH); one agent round; the best round (1) is admitted;
 5. UNDECIDED: a carve whose PoC does not reproduce (len 6): no search in the loop (loop off finds one), the
    canned edit changes a carved byte (C1); UNDECIDED, cause C4.
10. VP_ENUM_NATIVE=1 and a KLEE run stopped at its limit: derive enumerates the round (contract._derive_sink, the
    one enumeration point); the loop's feedback and VAL are that enumeration's, and the round ends as in 2.
Ends with ALL TESTS PASSED.
"""
import json, os, re, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
TMP = tempfile.mkdtemp(prefix="vp_test_loop_")
TD = os.path.join(TMP, "targets")

SHIM = """#ifndef VP_SHIM_H
#define VP_SHIM_H
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
struct S { long len; unsigned char *buf; long mode; };
#endif
"""
VUL = """#include "shim.h"
long helper(long x);
long probe(long x);
static long adjust(struct S *s, long k)
{
    if (s->mode == 2)
        k = k + probe(k);
    return k;
}
long unused_fn(long x)
{
    return x + 1;
}
int F(struct S *s)
{
    long k = s->len;
    long h = helper(k);
    k = adjust(s, k);
    return s->buf[k] + (int)h;
}
"""
LINE = 19
PATCHED = (VUL.replace("        k = k + probe(k);\n", "        k = k + probe(k) + 1;\n")
           .replace("    return x + 1;\n", "    return x + 2;\n")
           .replace("    return s->buf[k] + (int)h;\n", "    if (k >= 8) return -1;\n    return s->buf[k] + (int)h;\n"))
assert VUL.split("\n")[LINE - 1].strip() == "return s->buf[k] + (int)h;"


def make_target(name, length, size=8):
    T = os.path.join(TD, name)
    os.makedirs(os.path.join(T, "task"))
    for f, text in (("shim.h", SHIM), ("vul.c", VUL), ("patched.c", PATCHED), ("noop.c", VUL),
                    ("closure.h", "/* closure.h */\n")):
        open(os.path.join(T, f), "w").write(text)
    report = {"kind": "heap-buffer-overflow", "access": "READ of size 1", "file": "vul.c", "lines": [14, 20],
              "frame": [0, "F", "vul.c", LINE], "object": {"kind": "heap", "size": size, "name": None, "line": None,
                                                           "frame": None, "at": {"bytes": 0, "side": "right"}}}
    spec = {"name": name, "function": "F", "ret": "int", "params": [["struct S *", "a_s"]], "sink_arg": 0,
            "dir": name, "headers": ["shim.h"], "vulnerable": "vul.c", "runtime": "object-gated",
            "replay_call": "{ vp_obs = F_vul((struct S *)VPBUF); }", "truth_call": "{ vp_obs = FN((struct S *)buf); }",
            "expect": {}, "poc": {}, "report": report,
            "environment": {"status": "READY", "sink": {"status": "READY", "origin": {"kind": "param", "index": 0, "name": "s"},
                                                        "size": size, "object": report["object"], "measured": None,
                                                        "access": {"line": LINE, "kind": "load", "write": False}}}}
    json.dump(spec, open(os.path.join(TD, name + ".json"), "w"), indent=1)
    s1 = length.to_bytes(8, "little") + (0x2000000).to_bytes(8, "little") + (0).to_bytes(8, "little")
    carve = {"format": "carve/v1", "target": name, "function": "F", "file": "vul.c", "pointer_bytes": 8,
             "budget": {"total_bytes_carved": 32},
             "crash": {"kind": "heap-buffer-overflow", "file": "vul.c", "line": LINE, "access_bytes": 1, "write": False,
                       "side": "right", "object_size": size, "past_bytes": 0},
             "regions": [
                 {"id": 0, "role": "target", "base_addr": str(0x2000000), "size": size, "alloc_size": size, "alloc_kind": "heap",
                  "bytes_inline": bytes(range(1, size + 1)).hex(), "pointers": [], "unresolved_pointers": [], "functions": []},
                 {"id": 1, "role": "arg", "base_addr": str(0x3000000), "size": 24, "alloc_size": 24, "alloc_kind": "heap",
                  "bytes_inline": s1.hex(), "pointers": [{"off": 8, "to_region": 0, "to_off": 0}],
                  "unresolved_pointers": [], "functions": []}],
             "args": [{"index": 0, "name": "s", "kind": "ptr", "to_region": 1, "to_off": 0}],
             "target_region": 0, "faulting": {}, "criteria": [],
             "calls": {"ids": {}, "records": {"helper": [{"seq": 0, "ret": "0000000000000000"}]}, "error": None}}
    json.dump(carve, open(os.path.join(T, "carve.json"), "w"), indent=1)
    return T


T8, T6, TX = make_target("ltoy", 8), make_target("ltoy6", 6), make_target("ltoyx", 8, size=16)
os.environ.update(VP_TARGETS=TD, VP_TARGET="ltoy", VP_SINK_OBJECT="1", VP_RZ="8", VP_CANDIDATES="patched,noop")
for v in ("VP_NO_AGENT", "VP_L_LOOP", "VP_G_EDIT", "VP_AGENT", "VP_L_COST_CAP"):
    os.environ.pop(v, None)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
import vp_layout as L                                                  # noqa: E402
L.WORK = os.path.join(TMP, "work"); os.makedirs(L.WORK, exist_ok=True)

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:700]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


try:
    import loop as LP                                                  # noqa: E402
except ImportError as e:
    print(f"FAIL: loop.py (the contract synthesis loop) is not in this tree: {e}")
    sys.exit(1)
import signals as SIG, harness_check as hc, synthesize                 # noqa: E402

print("[host: signals, lines, scope, criteria]")
check("the loop's three signals are agent-visible, UNDECIDED a status",
      all(SIG.agent_visible(s) for s in (LP.SIG_SITE, LP.SIG_VAL, LP.SIG_COV)) and "UNDECIDED" in SIG.STATUS)
check("the patch's impacted lines of the vulnerable version: 7, 12 and the two around the insertion",
      LP.changed_lines(VUL, PATCHED) == [7, 12, 18, 19], LP.changed_lines(VUL, PATCHED))


class FakeIndex:
    """F calls adjust; unused_fn is outside the call tree; line 5 holds no code."""
    fn, f_file = "F", "vul.c"
    lines = {"adjust": {6, 7, 8}, "unused_fn": {12}, "F": {16, 17, 18, 19}}
    defined = set(lines)

    def call_tree(self):
        return {"F", "adjust"}

    def function_of(self, line):
        return next((f for f, ls in self.lines.items() if line in ls), None)


FACTS = {"slice": {"lines": [19]}, "standin": True,
         "patches": [{"name": "patched", "impacted_lines": [5, 7, 12, 18, 19]},
                     {"name": "gpt", "impacted_lines": [18, {"line": 7, "in_tree": False}]}]}
FFACTS = {"slice": {"lines": [19]}, "f": {"call_tree": ["F", "adjust"]},
          "patches": [{"name": "patched", "impacted_lines": [7, 12, 18, 19, "other.c:3"], "outside_f": [12],
                       "impacted_functions": [{"name": "adjust", "change": "changed", "in_f_tree": True}]}]}
SC = LP.scope(FACTS, FakeIndex())
check("scope: line 12 (unused_fn) is outside F's call tree, line 5 holds no code, 7 18 19 are asked for",
      SC["impacted"]["patched"] == {"in": [7, 18, 19], "out": [12], "no_code": [5]}, SC)
check("scope: a line I1 marks outside the call tree is excluded", SC["impacted"]["gpt"]["out"] == [7], SC["impacted"]["gpt"])
check("NO-TOUCH holds F and adjust (the functions of the slice and impacted lines), not unused_fn's caller set",
      {"F", "adjust"} <= LP.held_functions(FACTS, FakeIndex()), LP.held_functions(FACTS, FakeIndex()))
FSC = LP.scope(FFACTS, FakeIndex())
check("scope from facts.py: outside_f listed and excluded, a line of another file kept",
      FSC["impacted"]["patched"] == {"in": [7, 18, 19, "other.c:3"], "out": [12], "no_code": []}, FSC)
check("NO-TOUCH from facts.py: impacted_functions are records", "adjust" in LP.held_functions(FFACTS, FakeIndex()))


def fb(viol, slice_missing=(), patched_missing=(), standin=False):
    return {"violations": viol, "standin": standin,
            "coverage": {"slice": {"covered": [19], "total": 1, "missing": list(slice_missing)},
                         "impacted": {"patched": {"covered": [18, 19], "total": 4, "missing": list(patched_missing)}}}}


VAL_OK = {"replayed": 2, "confirmed": 2}
cr = LP.criteria(fb([{"ktest": "t1", "at_reported_access": True}]), SC, VAL_OK, {"exploration_completed": True})
check("all three hold: no signal, label exhaustive", LP.signal_of(cr) == (None, "") and cr["label"] == "exhaustive", cr)
cr = LP.criteria(fb([{"ktest": "t1", "at_reported_access": False}]), SC, VAL_OK, {})
check("violations only at another access: VIOLATION_NOT_AT_ACCESS", LP.signal_of(cr)[0] == LP.SIG_SITE, cr)
cr = LP.criteria(fb([{"ktest": "t1", "at_reported_access": True}]), SC, {"replayed": 2, "confirmed": 1}, {})
check("a violating input not confirmed under ASan: REPLAY_NOT_CONFIRMED", LP.signal_of(cr)[0] == LP.SIG_VAL, cr)
cr = LP.criteria(fb([{"ktest": "t1"}], patched_missing=[7, 12], standin=True), SC, VAL_OK, {})
check("stand-in: line 7 missing gives COVERAGE_INCOMPLETE naming it; line 12 (outside the call tree) is not asked for",
      LP.signal_of(cr)[0] == LP.SIG_COV and cr["missing"] == {"patched": [7]} and "7" in LP.signal_of(cr)[1], cr)
cr = LP.criteria(fb([{"ktest": "t1", "at_reported_access": None}]), SC, VAL_OK, {})
check("klee_feedback: a violation it could not locate (None) does not confirm V", not cr["V"], cr)
cr = LP.criteria({"violations": [{"ktest": "t1", "at_reported_access": True}], "violations_total": 31,
                  "coverage": {"slice": {"covered": 1, "total": 1, "missing": []},
                               "impacted": {"patched": {"covered": 3, "total": 4, "missing": [7], "outside": [12]}}}},
                 SC, VAL_OK, {"exploration_completed": True})
check("klee_feedback: coverage counts, the missing lines as f gives them, the total of violations",
      cr["missing"] == {"patched": [7]} and cr["covered"] == 4 and cr["violations"] == 31, cr)
check("the label is partial where the exploration did not complete",
      LP.criteria(fb([{"ktest": "t1", "at_reported_access": True}]), SC, VAL_OK,
                  {"exploration_completed": False})["label"] == "partial")

print("[host: VAL, natively with M's own check]")
import collections                                                     # noqa: E402
R = collections.namedtuple("R", "declared faulted excluded assumes first_off at_obj frames in_obj off_obj")
g, ok = LP.native_outcome(R(1, 1, 0, 0, 9, 1, [1], 1, 0), LINE, LINE)
check("M fails natively and the guard-page run faults at the object at the reported line: confirmed, ASan not asked",
      ok and g["site_from"] == "native fault", g)
g, ok = LP.native_outcome(R(1, 1, 0, 0, 9, 1, [1], 1, 0), 7, LINE)
check("M fails natively on the target object at another line (38050: 224, the report at 251): confirmed, M is the "
      "object's, not the statement's", ok and g["site_from"] == "native fault" and g["at_reported_line"] is False, g)
g, ok = LP.native_outcome(R(1, 1, 0, 0, 10232, 0, [1], 1, 0), 593, LINE, klee_at=True)
check("M fails natively, the guard-page run faults later off the target object (42327: the access stays inside the "
      "block): that fault is not M's access; KLEE places M's failure at the reported access: confirmed",
      ok and g["site_from"] == "native M", g)
g, ok = LP.native_outcome(R(1, 1, 0, 0, 10232, 0, [1], 1, 0), 593, LINE, klee_at=False)
check("the same with KLEE placing it elsewhere: still M's failure on the object, confirmed", ok, g)
g, ok = LP.native_outcome(R(0, 1, 0, 0, -1, 1, [1], 1, 0), LINE, LINE)
check("M holds natively on the input: not confirmed", not ok, g)
g, ok = LP.native_outcome(R(1, 0, 0, 0, 12, 0, [], 1, 0), None, LINE, klee_at=True)
check("M fails natively with no fault (inside a larger block, past the object): KLEE's own stack places it at the "
      "reported access: confirmed", ok and g["site_from"] == "native M", g)
g, ok = LP.native_outcome(R(1, 0, 0, 0, 12, 0, [], 1, 0), None, LINE, klee_at=None)
check("the same with KLEE not placing it: M failed natively on the object, confirmed", ok, g)
g, ok = LP.native_outcome(R(0, 1, 0, 0, -1, 0, [1], 0, 1), 224, LINE)
check("M holds natively and the run faults off the object: not confirmed (another object's fault is not M's)",
      not ok, g)
g, ok = LP.native_outcome(R(1, 1, 1, 1, 9, 1, [1], 1, 0), LINE, LINE)
check("an input a klee_assume excludes: not confirmed", not ok, g)
vt = LP.val_text({"replayed": 1, "confirmed": 0, "want": {"function": "F", "file": "vul.c", "line": LINE},
                  "inputs": [{"ktest": "t9", "ok": False, "got": {"M": True, "faulted": True, "at_object": True,
                                                                  "line": 7, "site_from": "native fault"}}]})
vt2 = LP.val_text({"replayed": 1, "confirmed": 0, "want": {"function": "F", "file": "vul.c", "line": LINE},
                   "inputs": [{"ktest": "t8", "ok": False, "got": {"M": True, "faulted": True, "at_object": False,
                                                                   "line": 593, "site_from": "KLEE"}}]})
check("and for a fault off the object, that KLEE does not place it and where the later fault was",
      "KLEE does not place it" in vt2 and "line 593" in vt2, vt2)
check("the VAL detail names the input and what the native run gave", "t9" in vt and "line 7" in vt, vt)

print("[host: NO-TOUCH, no invented value, bounds, edit kinds]")
DRAFT0 = ('const char vp_rr_names[] = "helper";\nvoid vp_harness_setup(void)\n{\n}\n'
          'int vp_harness_call(void)\n{\n    return F(0);\n}\n')
held, ids = {"F", "adjust"}, LP.held_identifiers(FACTS, VUL)
check("the identifiers on the slice and impacted lines include probe and buf", {"probe", "buf"} <= ids, sorted(ids))
nt = LP.no_touch(DRAFT0, "long adjust(struct S *s, long k) { return k; }\n" + DRAFT0, "", None, held, ids, "F")
check("NO-TOUCH: a stand-in for adjust (it holds impacted line 7) is refused", any("adjust" in x for x in nt), nt)
nt = LP.no_touch(DRAFT0, DRAFT0, "/* closure.h */\n", "/* closure.h */\n#define probe(x) 0\n", held, ids, "F")
check("NO-TOUCH: a closure #define of probe (on impacted line 7) is refused", any("probe" in x for x in nt), nt)
nt = LP.no_touch(DRAFT0, DRAFT0.replace('"helper"', '"helper,adjust"'), "", None, held, ids, "F")
check("NO-TOUCH: adding adjust to the replay is refused", any("replay" in x for x in nt), nt)
check("NO-TOUCH: the draft itself passes", LP.no_touch(DRAFT0, DRAFT0, "", None, held, ids, "F") == [])
hint = LP.lock_hint({"C3": {"failures": ["C3: vp_harness_call differs from the draft's (the call of F is locked)"]}})
check("a C3 refusal of the call points the agent to the locked text and to vp_harness_setup",
      hint and "THE LOCKED TEXT" in hint[0] and "vp_harness_setup" in hint[0], hint)
check("no hint for other refusals", LP.lock_hint({"C3": {"failures": ["C3: the harness #defines VP_S"]}}) == [])
inv = LP.invented({"additions": [{"region": 1, "off": 16, "kind": "frontier word", "symbolic": False},
                                 {"arg": 1, "kind": "cut argument", "symbolic": True}]})
check("no invented value: a concrete value at a frontier word is refused, a symbolic one passes",
      len(inv) == 1 and "region 1 offset 16" in inv[0], inv)
BTEXT = 'size_t n = vp_bounded("len", 16400, 1);\n'
HP = os.path.join(TMP, "bh.c")
open(HP, "w").write(BTEXT)
_b_real = LP._b
LP._b = lambda: (None, None)
f0, t0, _ = LP.bound_rules(BTEXT + "/* vp_bound_t: 64 */\n", HP, LP.LoopState(None, 1, TMP), None, 1, TMP)
check("BOUND: without the bound modules a bounded size is refused (closed)", f0 and t0 is None, f0)


class FakeBounds:
    """bounds.py as its interface gives it: static_check (B0, B1s) -> items and plan; native_check -> items."""
    static_items, native_items, calls = [], [], []

    def literal_table(self, target, work, cands, slice_lines=None, impacted=None):
        return [("vul", 7, 4096)]

    def static_check(self, text, target=None, N=None, literals=(), input_prefix=False):
        self.calls.append(("static", literals))
        return {"ok": not self.static_items, "items": list(self.static_items),
                "plan": {"check": LP.declared_t(text), "fit": [1, 2, 3], "t_lo": 1}}

    def trace_inputs(self, target, N, extra=()):
        return [b"poc"] + list(extra)

    def native_check(self, target, harness_c, N, plan, inputs, work, **kw):
        self.calls.append(("native", plan["check"], len(inputs)))
        return {"ok": not self.native_items, "items": list(self.native_items)}


FB = FakeBounds()
LP._b = lambda: (FB, None)
st_b = LP.LoopState(None, 1, TMP)
st_b.facts = {"slice": {"lines": [19]}, "patches": []}
f1, t1, _ = LP.bound_rules(BTEXT, HP, st_b, None, 1, TMP)
f3, t3, rec3 = LP.bound_rules(BTEXT + "/* vp_bound_t: 64 */\n", HP, st_b, None, 1, TMP)
FB.static_items = ["BOUND: B1: the slice compares len with 4096 at line 7; the lowest admissible t is 4096"]
f4, t4, _ = LP.bound_rules(BTEXT + "/* vp_bound_t: 64 */\n", HP, st_b, None, 1, TMP)
FB.static_items, FB.native_items = [], ["B2: len * 16 wraps at t=64"]
f5, t5, _ = LP.bound_rules(BTEXT + "/* vp_bound_t: 64 */\n", HP, st_b, None, 1, TMP)
FB.native_items = []
LP._b = _b_real
check("BOUND through the bound checks: no declared t refused; a passing harness explores at the check value (64); "
      "the static item and native item come back as BOUND items",
      f1 and t1 is None and not f3 and t3 == 64 and rec3["plan"]["check"] == 64
      and f4 == ["BOUND: B1: the slice compares len with 4096 at line 7; the lowest admissible t is 4096"] and t4 is None
      and f5 == ["BOUND: B2: len * 16 wraps at t=64"] and t5 is None, (f1, t1, f3, t3, f4, f5))
check("BOUND: the literal table is built once per task and passed to the static check",
      st_b.literals == [("vul", 7, 4096)] and ("static", [("vul", 7, 4096)]) in FB.calls, FB.calls)
RES = {"domain": {"widened": 8, "widened_at": ["(1, 16)"], "agent_at": ["(1, 0)", "(1, 16)"]},
       "additions": [{"region": 1, "off": 16, "kind": "frontier word", "symbolic": True, "value": "00"}]}
AGENT0 = DRAFT0.replace('"helper"', '""') + "long probe(long x) { long v; klee_make_symbolic(&v, 8, \"p\"); return v; }\n"
kinds = [e["kind"] for e in LP.classify(RES, DRAFT0, AGENT0 + BTEXT, None, ["(1, 0)", "(1, 16)", "(1, 17)"], 64)]
check("edit kinds: widen, concretize, stub, replay drop, bound, addition",
      kinds == ["widen", "concretize", "stub", "replay drop", "bound", "addition"], kinds)

class FakeCarve:
    def region_bytes(self, r):
        return bytes(range(r * 16, r * 16 + 16))


got = LP.carved_poc(FakeCarve(), {"parts": None, "decide_region": 1, "decide_off": 4, "decide_len": 2}, 2)
check("the PoC from the carve: an object read as the input gives its carved bytes at the plan's offset",
      got == bytes([20, 21]), got)
got = LP.carved_poc(FakeCarve(), {"parts": [{"kind": "region", "region": 0, "off": 3}, {"kind": "region", "region": 1, "off": 0}]}, 3)
check("the PoC from the carve: region parts in order, padded to the input's length", got == bytes([3, 16, 0]), got)
check("the PoC from the carve: a leaf that is a call's return has no carved byte",
      LP.carved_poc(FakeCarve(), {"parts": [{"kind": "ret", "callee": "f"}]}, 1) is None)

kp = LP.kept_at_poc({0: 8, 1: 24}, ["(1, 0)", "(1, 16)", "('ret', 0, 0)"], {})
check("E's listing without the census: every byte kept at its PoC value counts as ON",
      kp == [{"region": 0, "bytes": 8, "symbolic": 0, "kept_at_poc_values": 8, "on": "unknown, counted ON",
              "kept_on": [[0, 8]]},
             {"region": 1, "bytes": 24, "symbolic": 2, "kept_at_poc_values": 22, "on": "unknown, counted ON",
              "kept_on": [[1, 16], [17, 24]]}], kp)
kp = LP.kept_at_poc({1: 24, 2: 4}, ["(1, 0)"], {"objects": [
    {"region": 1, "on": {"slice": True, "patches": {"p": False}, "ranges": {"slice": [[0, 16]]}}},
    {"region": 2, "on": False}]})
check("E's listing with the census: the ON byte ranges kept at their PoC values; a region off both is not ON",
      kp[0]["kept_on"] == [[1, 16]] and kp[0]["on"] == {"slice": True, "patches": {"p": False}}
      and kp[1]["on"] is False and kp[1]["kept_on"] == [], kp)

print("[host: a round whose derive enumerated its domain (the hook in contract._derive_sink, the one place)]")


class TStub:
    function, vulnerable = "F", "vul.c"
    report = {"kind": "heap-buffer-overflow", "frame": [0, "F", "vul.c", LINE]}


# the round's feedback as klee_feedback.feedback gives it from the marker enumerate_native.spec_hook leaves
ENUM_FB = {"run": {"stopped_by": "enumerated", "exhaustive": True, "completed": 256, "partial": 0},
           "violations": [{"ktest": "input:0900", "input": "0900", "kind": "M", "site": "vul.c:19", "line": 19,
                           "function": "F", "at_reported_access": True, "confirmed": True, "asan_agreed": False}],
           "violations_total": 1,
           "coverage": {"slice": {"covered": 1, "total": 1, "missing": []},
                        "impacted": {"patched": {"covered": 4, "total": 4, "missing": []}}},
           "enumeration": {"domain": 256, "admitted": 256, "excluded": 0, "live_bytes": [0], "dead_bytes": []}}
ev = LP.enumerated_val(TStub(), ENUM_FB)
check("an enumerated round: VAL from each violation's confirmed (M's own check), no KLEE test to replay",
      ev is not None and ev["replayed"] == 1 and ev["confirmed"] == 1 and ev["inputs"][0]["ok"], ev)
cr = LP.criteria(ENUM_FB, {"slice": {"in": [19]}, "impacted": {"patched": {"in": [7, 18, 19]}}}, ev,
                 {"exploration_completed": True})
check("the criteria from the enumeration: V, VAL 1 of 1, COV complete, exhaustive",
      cr["V"] and cr["VAL"] and cr["COV"] and cr["label"] == "exhaustive", cr)
cr2 = LP.criteria(dict(ENUM_FB, violations_total=300, violations_at_access=300),
                  {"slice": {"in": [19]}, "impacted": {"patched": {"in": [7, 18, 19]}}}, ev, {"exploration_completed": True})
check("an enumeration's count at the reported access is its whole count, not the listed violations'",
      cr2["at_access"] == 300 and LP.criteria_line(cr2).startswith("V yes, 300 of 300"), LP.criteria_line(cr2))
check("a round KLEE explored keeps its own VAL; the loop enumerates nothing itself",
      LP.enumerated_val(TStub(), {"run": {"stopped_by": "max-time"}}) is None
      and LP.enumerated_val(TStub(), None) is None and not hasattr(LP, "enumeration"))

print("[host: UNDECIDED's cause, the PROVENANCE suffix, stopping]")
st = LP.LoopState(None, 1, TMP)
st.rounds = [{"round": 1, "agent": False, "signal": "POC_NOT_REPRODUCED", "detail": "d", "c4": False, "derived": True},
             {"round": 2, "agent": True, "signal": "HARNESS_CHECK_FAILED", "detail": "C1", "c4": False}]
cz = st.cause("HARNESS_CHECK_FAILED")
check("no round met C4: the cause is C4 with the last derived round's signal, not a refused edit's",
      cz["criterion"] == "C4" and cz["signal"] == "POC_NOT_REPRODUCED", cz)
st2 = LP.LoopState(None, 1, TMP)
st2.rounds = [{"round": 1, "agent": False, "signal": "DOMAIN_ALL_CRASHING", "detail": "d", "c4": False, "derived": True}]
check("a refusal that is the derivation's own condition is named as such, not C4",
      st2.cause(None)["criterion"] == "derive", st2.cause(None))
st.rounds.append({"round": 3, "agent": True, "signal": LP.SIG_VAL, "detail": "t1: SEGV", "c4": True})
check("a round met C4 but VAL failed: the cause is VAL", st.cause(LP.SIG_VAL)["criterion"] == "VAL", st.cause(None))
REC = {"label": "exhaustive", "coverage": {"slice_missing": [], "impacted_missing": {"patched": [7]}}}
check("PROVENANCE suffix: patched partial with line 7, gpt full",
      LP.provenance_suffix(REC, "patched") == " loop=exhaustive coverage=partial (COVERAGE_INCOMPLETE: impacted 7)"
      and LP.provenance_suffix(REC, "gpt") == " loop=exhaustive coverage=full",
      (LP.provenance_suffix(REC, "patched"), LP.provenance_suffix(REC, "gpt")))


class P:
    edit = True


os.environ["VP_L_COST_CAP"] = "5"
check("the cost cap ends the loop", "cost cap" in (synthesize.loop_stop(st, P(), LP.SIG_COV, [{"cost_usd": 5.5}]) or {}).get("stopped_loop", ""))
os.environ.pop("VP_L_COST_CAP")
P.edit = False
check("a loop criterion with no agent ends the loop", synthesize.loop_stop(st, P(), LP.SIG_COV, []) is not None)
check("another signal with no agent does not", synthesize.loop_stop(st, P(), "DOMAIN_ALL_CRASHING", []) is None)

print("[host: the agent's klee instrument, the canned agent]")
sys.path.insert(0, os.path.join(SRC, "agent"))
import phase1_tools as PT                                              # noqa: E402
from agent import claude_cli as CC                                     # noqa: E402
check("without the loop: no klee tool listed or allowed",
      "klee" not in [x["name"] for x in PT.tools_list()] and "klee" not in CC.vp_tools())
os.environ["VP_L_LOOP"] = "1"
check("under the loop: klee listed and allowed",
      "klee" in [x["name"] for x in PT.tools_list()] and CC.vp_tools().endswith(",mcp__vp__klee"))
inst = PT.Instruments.__new__(PT.Instruments)
inst.root, inst.calls = os.path.join(TMP, "tools"), 0
os.makedirs(inst.root)
import time as _time                                                   # noqa: E402
inst.deadline = _time.time() + 100
inst._n = lambda: 1
inst.target = None
seen = []
_ak = LP.agent_klee
LP.agent_klee = lambda target, hp, n, work, max_time, bound_t=None, closure=None: seen.append(max_time) or "RUN: report"
os.environ["VP_L_AGENT_KLEE"] = "300"
out = inst.klee("int x;\n", max_time=500)
check("a klee call is clipped to the tool budget left (100 s of 300 s asked)", seen and 95 <= seen[-1] <= 100, seen)
check("the call's report comes back with the budget left", out.startswith("RUN: report") and "tool budget left" in out, out)
check("each call is logged", os.path.exists(os.path.join(inst.root, "klee_calls.jsonl")))
inst.deadline = _time.time() - 1
try:
    inst.klee("int x;\n")
    spent_refused = False
except RuntimeError as e:
    spent_refused = "budget" in str(e)
check("a spent budget refuses the call", spent_refused)
LP.agent_klee = _ak
os.environ.pop("VP_L_LOOP")
CAN = os.path.join(TMP, "canned_t")
os.makedirs(CAN)
open(os.path.join(CAN, "reply_1.txt"), "w").write("one")
open(os.path.join(CAN, "reply_2.txt"), "w").write("two")
outs = [subprocess.run([sys.executable, os.path.join(HERE, "fixtures", "canned_agent.py"), CAN], input=f"p{k}",
                       capture_output=True, text=True).stdout for k in (1, 2, 3)]
check("the canned agent answers reply k on call k, the last one after that, and keeps each prompt",
      outs == ["one", "two", "two"] and open(os.path.join(CAN, "prompt_3.txt")).read() == "p3", outs)

print("[host: a draft over the prompt's limit, shown elided by named markers and restored byte for byte]")
ARR = "static const unsigned char vp_rr_b1_0[] = {" + ", ".join(["0x01"] * 300) + "};"
SMALL = "static const unsigned char vp_r0_bytes[4] = {0x00, 0x01, 0x02, 0x03};"
RUN = "\n".join(f"    *(void **)((char *)vp_r1 + {8 * k}) = (char *)vp_r2 + {k};" for k in range(10))
CHAIN = "\n".join(["    t[1] = (unsigned char *)vp_n0;"] + [
    f"    t[{k + 2}] = t[1] ? (unsigned char *)vp_rr_part(vp_rr_b1_0, 8) : 0;\n"
    f"    if (t[1] && t[{k + 2}]) {{ void *q = t[{k + 2}] + 0; memcpy(t[1] + {8 * k}, &q, sizeof q); }}" for k in range(5)])
HEAD = '#include "vp_harness.h"\nint F(struct S * a_s);\n'
BODY = ("void vp_harness_setup(void)\n{\n" + RUN + "\n    unsigned char **t = vp_rr_b1_0_t;\n" + CHAIN
        + "\n}\nint vp_harness_call(void)\n{\n    return F(vp_a0);\n}\n")
SYN = HEAD + ARR + "\n" + SMALL + "\n" + BODY
v_s, k_s, m_s = LP.elide(SYN)
check("elide: a long recorded array and a run of pointer words and recorded results are one named marker each; a "
      "short array and the code stay", "/* vp_elided A1: the recorded array vp_rr_b1_0, 300 bytes */" in v_s
      and any(k.startswith("R") for k in k_s) and SMALL in v_s and "int vp_harness_call(void)" in v_s
      and len(v_s) < len(SYN), v_s)
check("restore gives the text back byte for byte", LP.restore(v_s, k_s) == SYN)
v_f, k_f, m_f, n_f = LP.draft_view(SYN)
check("a draft that fits the limit is shown with its long array by a marker and its run as it is; the note says so, "
      "and restore gives it back byte for byte",
      "/* vp_elided A1: the recorded array vp_rr_b1_0, 300 bytes */" in v_f and "0x01, 0x01" not in v_f
      and list(k_f) == ["A1"] and RUN in v_f and SMALL in v_f and "vp_elided A<k>" in n_f and "byte for byte" in n_f
      and LP.restore(v_f, k_f) == SYN, (n_f, v_f[:300]))
NOARR = HEAD + SMALL + "\n" + BODY
check("a draft that fits the limit and holds no long array is shown as it is, with no marker and no note",
      LP.draft_view(NOARR) == (NOARR, {}, {}, ""))
LAST_F = SYN.replace("    return F(vp_a0);", "    vp_extra();\n    return F(vp_a0);", 1)
lv_f = LP.last_view(LAST_F, k_f, m_f)
check("the agent's last harness within its limit shows the array it kept unchanged by the draft's marker",
      len(LAST_F) <= LP.LAST_LIMIT and "/* vp_elided A1:" in lv_f and "0x01, 0x01" not in lv_f
      and "vp_extra();" in lv_f and LP.restore(lv_f, k_f) == LAST_F, lv_f[:300])
LAST_C = LAST_F.replace("0x01, 0x01", "0x02, 0x01", 1)
check("an array the agent changed is shown as the agent wrote it", LP.last_view(LAST_C, k_f, m_f) == LAST_C)
BIGSYN = HEAD + "".join(ARR.replace("vp_rr_b1_0", f"vp_rr_b{k}_9") + "\n" for k in range(40)) + SMALL + "\n" + BODY
v_b, k_b, m_b, n_b = LP.draft_view(BIGSYN)
check("a draft over the limit is shown elided (the 40 arrays in a row are one run marker), the note says so, and "
      "restore gives it back byte for byte",
      len(BIGSYN) > LP.DRAFT_LIMIT and len(v_b) <= LP.DRAFT_LIMIT and "/* vp_elided R" in v_b
      and "0x01, 0x01, 0x01" not in v_b and "is elided" in n_b and "byte for byte" in n_b
      and LP.restore(v_b, k_b) == BIGSYN, (n_b, v_b[:400]))
EDIT_AT = "    unsigned char **t = vp_rr_b1_0_t;"
REPLY_B = v_b.replace(EDIT_AT, "    vp_extra();\n" + EDIT_AT, 1)
check("a reply that keeps the markers and edits the code is the draft with that edit, byte for byte",
      LP.restore(REPLY_B, k_b) == BIGSYN.replace(EDIT_AT, "    vp_extra();\n" + EDIT_AT, 1))
HUGE = HEAD + "".join(f"int vp_x{k} = {k};\n" for k in range(6000)) + BODY
v_h, k_h, m_h, n_h = LP.draft_view(HUGE)
check("still over the limit after the elision: the lines up to the limit and one marker for the rest, said so",
      len(v_h) <= LP.DRAFT_LIMIT and v_h.endswith("not shown here */") and "S1" in k_h and "not shown here" in n_h
      and LP.restore(v_h, k_h) == HUGE, n_h)
LAST = BIGSYN.replace(EDIT_AT, "    vp_extra();\n" + EDIT_AT, 1)
lv = LP.last_view(LAST, k_b, m_b)
check("the agent's last harness over its limit is shown with the draft's markers for the data it kept unchanged",
      len(lv) <= LP.LAST_LIMIT and "/* vp_elided R" in lv and "0x01, 0x01, 0x01" not in lv and "vp_extra();" in lv
      and LP.restore(lv, k_b) == LAST, lv[:300])
lv2 = LP.last_view("x" * (LP.LAST_LIMIT + 50), {}, {})
check("one without the draft's data is cut, said so", lv2.endswith("is not shown here */") and "50 characters" in lv2, lv2[-80:])
check("cut: text within the limit unchanged; over it, cut and said so",
      LP.cut("abc", 5, "x") == "abc" and LP.cut("abcdefgh", 5, "the detail") == "abcde\n... (the detail cut here: 3 more characters)")
import json as _json                                                   # noqa: E402
_ep = os.path.join(TMP, "elided.json")
_json.dump(k_b, open(_ep, "w"))
os.environ["VP_L_ELIDED"] = _ep
os.makedirs(os.path.join(TMP, "place"))
_hp = PT.Instruments._place(None, os.path.join(TMP, "place"), REPLY_B, "")
os.environ.pop("VP_L_ELIDED")
check("the agent's tools build the draft's text from a harness that keeps the markers (VP_L_ELIDED)",
      open(_hp).read() == LP.restore(REPLY_B, k_b))
import targetspec as _ts                                               # noqa: E402
_tg = _ts.TARGETS["ltoy"]
_st = LP.LoopState(_tg, 1, TMP)
_pr = LP.prompt(_tg, _st, NOARR, None, None, "/* closure.h */\n", None, "", [])
check("a draft that fits and holds no long array gives the prompt as before: the draft verbatim in its block, no "
      "marker, no note",
      "THE DRAFT HARNESS (the analysis's; every edit is checked against it)\n```c\n" + NOARR + "\n```" in _pr
      and "vp_elided" not in _pr and _st.elided == {}, _pr[:300])
_pr = LP.prompt(_tg, _st, SYN, None, None, "/* closure.h */\n", None, "", [])
check("a draft that fits and holds a long array: the prompt shows the array by its marker and the note, and keeps "
      "the marker for the reply", v_f in _pr and n_f in _pr and _st.elided == k_f and "0x01, 0x01" not in _pr, _pr[:300])
_pr = LP.prompt(_tg, _st, SYN, LAST_F, "round 1: admitted", "/* closure.h */\n", None, "", [])
check("and the last harness in that prompt shows the array by the same marker", lv_f in _pr and "0x01, 0x01" not in _pr)
_pr = LP.prompt(_tg, _st, BIGSYN, None, None, "/* closure.h */\n", None, "", [])
check("a draft over the limit: the prompt shows the elided draft and the note, and keeps the markers for the reply",
      v_b in _pr and n_b in _pr and _st.elided == k_b and "0x01, 0x01, 0x01, 0x01, 0x01" not in _pr)

import engine                                                          # noqa: E402
gate = lambda cmd: subprocess.run([sys.executable, os.path.join(SRC, "contract_synthesis", "loop.py")], capture_output=True,
                                   text=True, env=dict(os.environ, VP_AGENT=cmd))
g1, g2 = gate("/nonexistent/agent"), gate("cat")
check("the runner's gate: an agent command that is not there is AGENT_UNAVAILABLE (exit 1), one that is, AGENT_READY",
      g1.returncode == 1 and g1.stdout.startswith("AGENT_UNAVAILABLE") and g2.returncode == 0
      and g2.stdout.startswith("AGENT_READY"), (g1.stdout, g2.stdout))

if not shutil.which("clang-14") or not os.path.exists(os.path.join(engine.KINC, "klee", "klee.h")):
    print("\nSKIPPED the image part: no clang-14 or no KLEE headers (run it in the image)"
          + ("" if not fails else f"\n{len(fails)} FAILED: {fails}"))
    sys.exit(1 if fails else 0)

print("[image: the toy loop end to end]")
import targetspec, materialize                                         # noqa: E402
PLAN = {"layout": "OWN", "n": 1, "assume": None, "rz": 8, "callee_returns": {},
        "parts": [{"kind": "region", "region": 1, "off": 0}], "poc": [8], "leaves": [], "determined_leaves": [],
        "unresolved_leaves": [], "decide_region": 1, "decide_off": 0, "decide_len": 0, "reason": "toy: len decides"}
SIG_ = {"ret": "int", "params": [["struct S *", "a_s"]], "tags": [], "headers": []}
DRAFT = materialize.emit_harness(materialize.Carve.load(T8), PLAN, "", SIG_)
MARK = "    /* the arguments the call reads */"
check("the toy draft has the setup marker the canned edits use", MARK in DRAFT, DRAFT[-900:])


def edit(text, add):
    return text.replace(MARK, add + MARK, 1)


WIDEN = edit(DRAFT, "    { static long vp_lmode; klee_make_symbolic(&vp_lmode, sizeof vp_lmode, \"mode\");\n"
                    "      *(long *)((char *)vp_r1 + 16) = vp_lmode; }\n").replace(
    "#include \"vp_harness.h\"\n", "#include \"vp_harness.h\"\n/* vp_poc: 080000000000000000 */\n", 1)
STAND_IN = DRAFT.replace("int F(struct S * a_s);\n", "int F(struct S * a_s);\nlong adjust(struct S *s, long k) { (void)s; return k; }\n", 1)
C1_FAIL = edit(DRAFT, "    ((unsigned char *)vp_obj)[1] = 0x55;\n")


class ToyDraft(synthesize.CarveProposer):
    """The draft rounds give the fixed toy draft (no slice analysis in the toy), recorded as CarveProposer records
    its drafts and through the same repeat rule; later rounds are the proposer's."""
    poc, draft, repeat_check = 8, None, True

    def propose(self, rnd, signal, detail, workdir):
        if self.g_drafts and self.g_drafts[-1][3] is None:
            self.g_drafts[-1][3] = signal or ""
        if rnd >= self.draft_rounds or self.g_on:
            return super().propose(rnd, signal, detail, workdir)
        text = self.draft or DRAFT
        if self.repeat_check and self.loop_repeat(text, signal):
            return self.agent_edit(rnd, signal, detail, workdir, materialize.Carve.load(self.carve_dir),
                                   "/* closure.h */\n", 1)
        dst = os.path.join(workdir, "harness_agent.c")
        open(dst, "w").write(text)
        synthesize.place_closure(self.target, workdir, "/* closure.h */\n")
        self.last, self.last_plan = text, dict(PLAN, poc=[self.poc])
        self.target.poc[1] = bytes([self.poc])
        self.g_drafts.append([text, dict(PLAN, poc=[self.poc]), bytes([self.poc]), None])
        return dst


def run(tag, tname, replies=None, loop_on=True, rounds=3, g_rounds=8, poc=8, draft=None, draft_rounds=1,
        repeat_check=True):
    os.environ["VP_TARGET"] = tname
    os.environ["VP_DRAFT_ROUNDS"] = str(draft_rounds)
    os.environ["VP_G_ROUNDS"] = str(g_rounds)
    for v in ("VP_L_LOOP", "VP_G_EDIT", "VP_AGENT"):
        os.environ.pop(v, None)
    if loop_on:
        os.environ["VP_L_LOOP"] = "1"
    t = targetspec.TARGETS[tname]
    t.poc.clear()
    agent = None
    if replies is not None:
        cdir = os.path.join(TMP, "canned_" + tag)
        os.makedirs(cdir)
        for k, r in enumerate(replies, 1):
            open(os.path.join(cdir, f"reply_{k}.txt"), "w").write("Here it is.\n```c\n" + r + "```\n")
        os.environ["VP_AGENT"] = f"{sys.executable} {os.path.join(HERE, 'fixtures', 'canned_agent.py')} {cdir}"
        os.environ["VP_G_EDIT"] = "1"
        agent = synthesize.agent_proposer(t, 1, "toy report")
    prop = ToyDraft(t, 1, os.path.join(TD, tname), agent=agent)
    prop.poc, prop.draft, prop.repeat_check = poc, draft, repeat_check
    if agent is not None:
        prop.agent.ready = lambda: (True, "canned")
    root = os.path.join(L.WORK, f"synth_{tag}")
    c, hist = synthesize.synthesize(t, 1, prop, rounds, root, max_time=60)
    return c, hist, prop, root


# 1. loop off
c, hist, prop, root = run("off", "ltoy", loop_on=False)
check("(1) loop off: the draft is admitted in round 1, no loop record, provenance analysis",
      c is not None and len(hist) == 1 and "loop" not in c and c["provenance"]["kind"] == "analysis",
      [h["signal"] for h in hist])

# 2. loop on, no agent: V, VAL, C4 hold in round 1, COV misses line 7; admitted at the stop, partial
c, hist, prop, root = run("noagent", "ltoy")
lp = (c or {}).get("loop") or {}
check("(2) loop on, no agent: round 1 is COVERAGE_INCOMPLETE and the loop stops after it",
      [h["signal"] for h in hist] == [LP.SIG_COV], [(h["signal"], h["detail"]) for h in hist])
check("(2) its contract is admitted: V, VAL and C4 hold", c is not None and lp.get("criteria", {}).get("V")
      and lp["criteria"]["VAL"]["replayed"] >= 1 and lp["criteria"]["VAL"]["replayed"] == lp["criteria"]["VAL"]["confirmed"],
      lp.get("criteria"))
check("(2) patched's line 7 is labelled partial; line 12 is listed outside F's call tree",
      7 in (lp.get("coverage", {}).get("impacted_missing") or {}).get("patched", [])
      and 12 in (lp.get("scope", {}).get("out_of_scope", {}).get("patched") or []), (lp.get("coverage"), lp.get("scope")))
check("(2) the facts are from facts.py, the feedback from klee_feedback.py",
      lp.get("facts") == "facts.py" and lp.get("feedback") == "klee_feedback.py", (lp.get("facts"), lp.get("feedback")))
check("(2) the feedback of round 1 is kept", os.path.exists(os.path.join(root, "round1", "loop_feedback.json")))

# 3. loop on, canned agent: mode made symbolic; COV holds in round 2
c, hist, prop, root = run("agent", "ltoy", replies=[WIDEN])
lp = (c or {}).get("loop") or {}
pv = (c or {}).get("provenance") or {}
check("(3) round 1 COVERAGE_INCOMPLETE, round 2 (the agent's widen) admitted",
      [h["signal"] for h in hist] == [LP.SIG_COV, None], [(h["signal"], h["detail"]) for h in hist])
check("(3) provenance agent-edited (patch-blind), one call, label exhaustive, coverage complete",
      pv.get("kind") == "agent-edited (patch-blind)" and pv.get("agent_calls") == 1 and lp.get("label") == "exhaustive"
      and not lp.get("coverage", {}).get("impacted_missing"), (pv, lp.get("coverage")))
ed = (pv.get("loop") or {}).get("edits") or []
check("(3) the edit is recorded as a widen of region 1 offset 16, with the feedback it answered",
      ed and any(k["kind"] == "widen" and any("(1, 16)" in a for a in k["at"]) for k in ed[0]["kinds"]), ed)
pr = open(os.path.join(TMP, "canned_agent", "prompt_1.txt")).read()
check("(3) the prompt quotes the locked text verbatim: F's prototype and the draft's vp_harness_call",
      "THE LOCKED TEXT" in pr and "int F(struct S * a_s);" in pr
      and hc.function_text(DRAFT, "vp_harness_call") in pr.split("THE LOCKED TEXT", 1)[1][:2000]
      and "place the input there, never in vp_harness_call" in pr, pr[pr.find("THE LOCKED TEXT"):][:600])
check("(3) the prompt holds the facts, the last KLEE feedback with its criteria line, the rules and the round",
      "# Facts: ltoy" in pr and "COVERAGE OF patched's IMPACTED LINES" in pr and "CRITERIA:" in pr and "NO-TOUCH" in pr
      and "round 1 (draft): " in pr, pr[:500])
kp = ((pv.get("loop") or {}).get("E") or {}).get("kept_at_poc") or []
r1 = next((e for e in kp if e.get("region") == 1), {})
check("(3) E lists region 1: len's byte and mode's 8 bytes symbolic, 15 kept at their PoC values, of which the "
      "census's ON bytes 1-15 (buf's pointer and len's high bytes)",
      r1.get("symbolic") == 9 and r1.get("kept_at_poc_values") == 15 and r1.get("kept_on") == [[1, 16]]
      and (r1.get("on") or {}).get("slice") is True, kp)
check("(3) the PoC the agent declared (input and mode) is the contract's",
      bytes((c or {}).get("poc", {}).get("bytes") or []) == bytes.fromhex("080000000000000000"), (c or {}).get("poc"))

# 4. the cap: the agent's edit stands in for adjust; one agent round; round 1 admitted, partial
c, hist, prop, root = run("cap", "ltoy", replies=[STAND_IN], g_rounds=1)
lp = (c or {}).get("loop") or {}
check("(4) the stand-in for adjust is refused (NO-TOUCH)",
      len(hist) >= 2 and hist[1]["signal"] == "HARNESS_CHECK_FAILED" and "NO-TOUCH" in hist[1]["detail"],
      [(h["signal"], h["detail"][:200]) for h in hist])
check("(4) at the cap the best round (1) is admitted, line 7 partial, provenance analysis",
      c is not None and (c.get("provenance") or {}).get("loop", {}).get("admitted_round") == 1
      and 7 in (lp.get("coverage", {}).get("impacted_missing") or {}).get("patched", [])
      and c["provenance"]["kind"] == "analysis", (c or {}).get("provenance"))

# 6. a violation inside a larger allocation: the object's extent is 8 of its 16 bytes (vp_sink_extent), so an
#    access at offsets 8-15 stays inside the allocation; VAL confirms it with M's own check, natively
DRAFTX = materialize.emit_harness(materialize.Carve.load(TX), PLAN, "", SIG_)
XMARK = "    unsigned char *vp_in = (unsigned char *)vp_input();\n"
check("(6) setup: the toy draft takes the extent after vp_input", XMARK in DRAFTX, DRAFTX[-900:])
DRAFTX = DRAFTX.replace(XMARK, XMARK + "    vp_sink_extent(8);\n", 1)
c, hist, prop, root = run("extent", "ltoyx", draft=DRAFTX)
val = json.load(open(os.path.join(root, "round1", "loop_val.json"))) if os.path.exists(
    os.path.join(root, "round1", "loop_val.json")) else {}
inside = [x for x in val.get("inputs") or [] if 8 <= ((x.get("got") or {}).get("first_off") or -1) < 16]
check("(6) VAL is M's own check, natively, and every violating input is confirmed",
      val.get("by") == "native M" and val.get("replayed", 0) >= 1 and val.get("confirmed") == val.get("replayed"), val)
check("(6) a violating input whose access stays inside the 16-byte allocation is confirmed at the reported line",
      any(x["ok"] and x["got"].get("line") == LINE for x in inside), val.get("inputs"))
check("(6) the contract is admitted (V, VAL and C4)", c is not None and (c.get("loop") or {}).get("criteria", {}).get("V"),
      [(h["signal"], h["detail"][:160]) for h in hist])

# 5. UNDECIDED: the PoC (len 6) does not reproduce; no search in the loop; the edit fails C1
c0, hist0, _p0, _r0 = run("off6", "ltoy6", loop_on=False, poc=6)
check("(5) loop off: the search finds another crashing input and a contract is admitted", c0 is not None,
      [h["signal"] for h in hist0])
c, hist, prop, root = run("undecided", "ltoy6", replies=[C1_FAIL], g_rounds=1, poc=6)
und = json.load(open(os.path.join(root, "synthesis.json"))).get("undecided") or {}
check("(5) loop on: no contract, round 1 POC_NOT_REPRODUCED (no search), round 2 C1",
      c is None and hist[0]["signal"] == "POC_NOT_REPRODUCED" and hist[1]["signal"] == "HARNESS_CHECK_FAILED"
      and "C1" in hist[1]["detail"], [(h["signal"], h["detail"][:160]) for h in hist])
check("(5) UNDECIDED, cause C4 (POC_NOT_REPRODUCED), recorded in synthesis.json",
      und.get("criterion") == "C4" and und.get("signal") == "POC_NOT_REPRODUCED"
      and (prop.loop.undecided or {}).get("criterion") == "C4", und)

# 7. three draft rounds of the same failing draft: the repeat goes to the agent at once (loop mode)
c, hist, prop, root = run("repeat", "ltoy6", replies=[C1_FAIL, C1_FAIL], rounds=6, g_rounds=2, poc=6, draft_rounds=3)
sigs = [h["signal"] for h in hist]
check("(7) the second draft round would repeat the failed draft: the agent edits at once, both its rounds run",
      sigs == ["POC_NOT_REPRODUCED", "HARNESS_CHECK_FAILED", "HARNESS_CHECK_FAILED", "SYNTHESIS_BUDGET_EXHAUSTED"]
      and len(prop.usage) == 2, sigs)

# 8. the analysis's identical drafts are not the agent repeating itself: the cycling guard counts agent rounds only
c, hist, prop, root = run("cycle", "ltoy6", replies=[C1_FAIL, C1_FAIL], rounds=6, g_rounds=2, poc=6, draft_rounds=3,
                          repeat_check=False)
sigs = [h["signal"] for h in hist]
rec = json.load(open(os.path.join(root, "synthesis.json")))
check("(8) three identical drafts, then the agent: both agent rounds run, the loop is not stopped as cycling",
      sigs[:3] == ["POC_NOT_REPRODUCED"] * 3 and sigs.count("HARNESS_CHECK_FAILED") == 2 and len(prop.usage) == 2
      and not rec.get("stopped_cycling"), (sigs, rec.get("stopped_cycling")))
check("(8) the rounds carry who made them (agent_round), in the loop only",
      [h.get("agent_round") for h in hist][:5] == [False, False, False, True, True], [h.get("agent_round") for h in hist])

# 9. in the loop no round takes the time or memory rerun: a run its limit stopped goes to the agent as it is
_esc = engine.escalation
engine.escalation = lambda facts, max_time, signal: 99 if signal else None       # every refused round "at its limit"
c, hist, prop, root = run("noesc", "ltoy6", rounds=1, poc=6)
engine.escalation = _esc
check("(9) the loop on: a round its limit stopped is not run again at the escalated budget",
      hist and hist[0]["signal"] == "POC_NOT_REPRODUCED" and not (hist[0].get("budget") or {}).get("escalated")
      and not os.path.exists(os.path.join(root, "round1_60s")), [(h["signal"], h.get("budget")) for h in hist])

# 10. one enumeration point: under VP_ENUM_NATIVE=1 a round whose KLEE run stopped at its limit is enumerated in
#     derive (contract._derive_sink); the loop reads the round from it (the marker) and enumerates nothing itself
_rk = engine.run_klee


def _halted(*a, **k):
    f, p, nn = _rk(*a, **k)
    return dict(f, exploration_completed=False, halted=True), p, nn


engine.run_klee, os.environ["VP_ENUM_NATIVE"] = _halted, "1"
try:
    c, hist, prop, root = run("enum", "ltoy")
finally:
    engine.run_klee = _rk
    os.environ.pop("VP_ENUM_NATIVE", None)
try:
    fb10 = json.load(open(os.path.join(root, "round1", "loop_feedback.json")))
except (OSError, ValueError):
    fb10 = {}
lp10 = (c or {}).get("loop") or {}
try:
    val10 = json.load(open(os.path.join(root, "round1", "loop_val.json")))
except (OSError, ValueError):
    val10 = {}
check("(10) a round its limit stopped: derive enumerated it, and the loop's feedback is that enumeration",
      (fb10.get("run") or {}).get("stopped_by") == "enumerated"
      and os.path.exists(os.path.join(root, "round1", "spec", "kleeout", "enumerated.json")), fb10.get("run"))
check("(10) the round as case 2's, VAL from the enumeration's own check, every violation confirmed",
      [h["signal"] for h in hist] == [LP.SIG_COV] and str(val10.get("by", "")).startswith("enumeration")
      and val10.get("replayed", 0) >= 1 and val10.get("replayed") == val10.get("confirmed"),
      ([(h["signal"], h["detail"]) for h in hist], lp10.get("criteria")))

# 11. a draft over the prompt's limit: the prompt shows it elided by named markers; the agent's reply keeps them,
#     the loop restores them byte for byte before the checks, and the round passes as case 3's
PAD = "const unsigned char vp_pad_bytes[] = {" + ", ".join(["0x5a"] * 13000) + "};\n"
BIG = DRAFT.replace("#include \"vp_harness.h\"\n", "#include \"vp_harness.h\"\n" + PAD, 1)
v11, k11, m11, n11 = LP.draft_view(BIG)
WIDEN11 = edit(v11, "    { static long vp_lmode; klee_make_symbolic(&vp_lmode, sizeof vp_lmode, \"mode\");\n"
                    "      *(long *)((char *)vp_r1 + 16) = vp_lmode; }\n").replace(
    "#include \"vp_harness.h\"\n", "#include \"vp_harness.h\"\n/* vp_poc: 080000000000000000 */\n", 1)
c, hist, prop, root = run("big", "ltoy", replies=[WIDEN11], draft=BIG)
lp = (c or {}).get("loop") or {}
pv = (c or {}).get("provenance") or {}
pr11 = open(os.path.join(TMP, "canned_big", "prompt_1.txt")).read()
check("(11) the prompt shows the draft elided by a named marker and says so; the recorded bytes are not in it",
      len(BIG) > LP.DRAFT_LIMIT and "vp_elided A1" in pr11 and "is elided" in pr11 and "0x5a, 0x5a, 0x5a" not in pr11,
      pr11[pr11.find("THE DRAFT HARNESS"):][:400])
try:
    h11 = open(os.path.join(root, "agent_edit", "round2", "harness.c")).read()
except OSError:
    h11 = ""
check("(11) the harness checked is the draft with the agent's edit, byte for byte (the marker restored)",
      h11 == LP.restore(WIDEN11, k11) and PAD in h11, h11[:200])
check("(11) it passes as case 3's: round 2 admitted, agent-edited, exhaustive, the widen of region 1 offset 16",
      [h["signal"] for h in hist] == [LP.SIG_COV, None] and pv.get("kind") == "agent-edited (patch-blind)"
      and lp.get("label") == "exhaustive" and any(k["kind"] == "widen" and any("(1, 16)" in a for a in k["at"])
                                                  for k in ((pv.get("loop") or {}).get("edits") or [{}])[0].get("kinds", [])),
      ([(h["signal"], h["detail"]) for h in hist], pv.get("kind"), lp.get("label")))

print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
