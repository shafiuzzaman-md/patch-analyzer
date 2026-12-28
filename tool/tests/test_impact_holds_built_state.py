"""test_impact_holds_built_state.py -- the impact extension holds a location C_vul's harness has already built state from.

C's impact lines widen a candidate-read location at the end of vp_harness_setup. Where the harness built an object
from that location earlier in setup (an sds object whose header and bytes follow the length argument vp_a1), widening
it would give F lengths the object was not built for. Such a location stays as C_vul's harness sets it, under its own
kind, which no reach plan may widen. Ends with ALL TESTS PASSED."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import extend                                                                     # noqa: E402
import own_edit                                                                   # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


def harness(setup_extra, replay=""):
    return ("static void *vp_a0;\nstatic void *vp_a1;\n" + replay +
            "void vp_harness_setup(void)\n{\n    unsigned char *vp_obj = 0;\n"
            "    { uint64_t vp_v = 4; vp_a1 = (void *)(uintptr_t)vp_v; }\n" + setup_extra + "}\n\n"
            "int vp_harness_call(void)\n{\n    return f((char *)vp_a0, (unsigned long)(uintptr_t)vp_a1);\n}\n")


ARG = {"index": 1, "width": 8, "captured": 4, "by": "patched", "rule": extend.RULE_VALUE, "kind": "bounded", "bound": 51}
VAL = {"region": 0, "off": 8, "width": 8, "captured": 4, "by": "patched", "rule": extend.RULE_VALUE, "kind": "bounded"}

fill = harness("    { unsigned long L = (unsigned long)(uintptr_t)vp_a1; memcpy(vp_obj, &L, 8); }\n")
v, a, p, held = extend.hold_dependent([], [dict(ARG)], [], fill, 0)
check("an argument the setup fills an object from is held", not a and len(held) == 1 and held[0]["index"] == 1, held)
check("under its own kind, with the line that reads it",
      held and held[0]["kind"] == extend.DEPENDENT and "vp_a1" in held[0]["read"], held)

assume = harness("    klee_assume((uint64_t)(uintptr_t)vp_a1 >= 1);\n")
v, a, p, held = extend.hold_dependent([], [dict(ARG)], [], assume, 0)
check("a klee_assume on it is a bound the delta would leave behind: held under its own rule",
      not a and len(held) == 1 and held[0]["kind"] == extend.DEPENDENT and held[0]["why"] == extend.ASSUMED_RULE, held)

comment = harness("    /* the fill below would use vp_a1, but there is none */\n")
check("a comment naming it is not a read", len(extend.hold_dependent([], [dict(ARG)], [], comment, 0)[1]) == 1)

replay = harness("", replay="unsigned long long vp_rr_ret(int c) { return c == 0 ? (unsigned long long)(uintptr_t)vp_a1 : 0; }\n")
check("an argument the replay reads is held", not extend.hold_dependent([], [dict(ARG)], [], replay, 0)[1])

check("the call to F is not a read of it", len(extend.hold_dependent([], [dict(ARG)], [], harness(""), 0)[1]) == 1)
one_line = harness("").replace("static void *vp_a0;\nstatic void *vp_a1;\n", "static void *vp_a0; static void *vp_a1;\n")
check("declarations sharing a line are not a read", len(extend.hold_dependent([], [dict(ARG)], [], one_line, 0)[1]) == 1)

hdr = harness("    { unsigned long n; memcpy(&n, vp_obj + 8, 8); vp_obj[16 + n] = 0; }\n")
v, a, p, held = extend.hold_dependent([dict(VAL)], [], [], hdr, 0)
check("a captured length the setup reads at its offset is held", not v and held and held[0]["off"] == 8, held)
v, a, p, held = extend.hold_dependent([dict(VAL, off=24)], [], [], hdr, 0)
check("a captured value at another offset is not", len(v) == 1 and not held, held)

ptr = {"arg": 0, "to_region": 1, "to_off": 0, "extent": 7, "width": 1, "kind": "offset", "rule": extend.RULE_POINTER}
src = harness("    vp_a0 = (void *)((char *)vp_r1 + 0);\n    { const unsigned char *s = (const unsigned char *)vp_a0; vp_obj[16] = s[0]; }\n")
v, a, p, held = extend.hold_dependent([], [], [dict(ptr)], src, 0)
check("a pointer argument the setup copies from keeps its value", not p and held and held[0]["index"] == 0, held)

contract = {"impact_extension": {"impact": {"determined": extend.hold_dependent([], [dict(ARG)], [], fill, 0)[3]
                                            + [{"index": 2, "width": 8, "captured": 0, "kind": "held",
                                                "rule": extend.RULE_VALUE, "why": extend.HELD_RULE}]}}}
names = [d.get("index") for d in own_edit.held_records(contract)]
check("a reach plan may widen a held location but not a dependent one", names == [2], names)

print("ALL TESTS PASSED" if not fails else f"FAILED: {fails}")
sys.exit(1 if fails else 0)
