#!/usr/bin/env python3
"""A replayed callee's own `default:` arm in vp_rr_ret models its calls past the recording, and the no-way-back rule
reads it before the common fallback; an arm that gives those calls one fixed value is refused by name. Host only."""
import inspect, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis")]
import harness_check as HC                                                       # noqa: E402

FAILS = []
N = [0]


def check(name, cond, note=""):
    N[0] += 1
    print(("  ok:   " if cond else "  FAIL: ") + name + (("   " + str(note)[:300]) if (note and not cond) else ""))
    if not cond:
        FAILS.append(name)


HEAD = '''int loadProjection(void *p);
__attribute__((weak)) void vp_rr_past(void);
__attribute__((weak)) void vp_rr_past_c(int);
const char vp_rr_names[] = "msStrdup,msyylex";
static unsigned vp_rr_seq[2];
static unsigned char *vp_rr_reg[2];
void vp_harness_call(void) { loadProjection(0); }
'''
TABLE = '''
unsigned long long vp_rr_ret(int c)
{
    unsigned k = vp_rr_seq[c]++;
    switch (c) {
    case 0: switch (k) {  /* msStrdup */
        case 0: return (unsigned long long)(unsigned long)vp_rr_reg[0];
        case 1: return (unsigned long long)(unsigned long)vp_rr_reg[1];
        } break;
    case 1: switch (k) {  /* msyylex */
        case 0: return 0x7d2ULL;
        case 1: return 0x7d2ULL;
%s
        } break;
    }
    if (vp_rr_past_c) vp_rr_past_c(c); else if (vp_rr_past) vp_rr_past();   /* counted and named (engine: past_recording) */
    return 0;   /* past the recording: a stub's zero */
}
'''
NOARM = HEAD + TABLE % ""                                                          # the stub's zero past the recording
FIXED = HEAD + TABLE % "        default: return (unsigned long long)(unsigned int)(-1); /* summary past the recording: EOF, maplexer.c:4480 */"
BREAK = HEAD + TABLE % "        default: break;"                                  # falls to the common fallback
SYM = HEAD + TABLE % '''        default: {
#ifdef VP_UNDER_KLEE
            unsigned long long vp_tok; klee_make_symbolic(&vp_tok, sizeof vp_tok, "vp_sum_msyylex");
            klee_assume(vp_tok == (unsigned int)(-1) || vp_tok == 0x7d2ULL);
            return vp_tok;
#else
            return (unsigned long long)(unsigned int)(-1);
#endif
        }'''
FUNC = HEAD + "static unsigned long long vp_sum_msyylex(void) { return 1; }\n" + TABLE % "        default: return vp_sum_msyylex();"
CLOSURE_FUNC = HEAD + TABLE % "        default: return vp_lex_summary();"
CLOSURE = "unsigned long long vp_lex_summary(void) { return 2; }\n"
INPUT = HEAD + "extern unsigned char vp_in[];\n" + TABLE % "        default: return (unsigned long long)vp_in[0];"
FIRST = HEAD + TABLE.replace("        case 0: return 0x7d2ULL;\n        case 1: return 0x7d2ULL;\n%s",
                             "%s\n        case 0: return 0x7d2ULL;\n        case 1: return 0x7d2ULL;") % "        default: return 0ULL;"
REC = {"msyylex": {"round": 1, "by": "CALL_PAST_RECORDING"}}
C2 = {"msyylex": 1}

print("[the callee's own arm]")
check("no default arm: None", HC.callee_past_arm(NOARM, "msyylex") is None)
arm = HC.callee_past_arm(FIXED, "msyylex")
check("the EOF arm is read, one return", arm is not None and len(arm[0]) == 1 and "-1" in arm[0][0], arm)
check("a default that only breaks is no arm", HC.callee_past_arm(BREAK, "msyylex") is None)
check("an arm placed before the cases is read too", HC.callee_past_arm(FIRST, "msyylex") is not None and HC.callee_past_arm(FIRST, "msyylex")[0] == ["0ULL"], HC.callee_past_arm(FIRST, "msyylex"))
check("another callee's case has no arm", HC.callee_past_arm(FIXED, "msStrdup") is None)
check("a name not replayed: None", HC.callee_past_arm(FIXED, "msFree") is None)

print("[fixed or modelled]")
check("EOF alone is a fixed value", HC.past_arm_fixed(HC.callee_past_arm(FIXED, "msyylex"), FIXED) is True)
check("a symbolic token under klee_assume is modelled", HC.past_arm_fixed(HC.callee_past_arm(SYM, "msyylex"), SYM) is False)
check("a summary function of the harness is modelled", HC.past_arm_fixed(HC.callee_past_arm(FUNC, "msyylex"), FUNC) is False)
check("a summary function of the closure is modelled", HC.past_arm_fixed(HC.callee_past_arm(CLOSURE_FUNC, "msyylex"), CLOSURE_FUNC, CLOSURE) is False)
check("a call to a function nothing defines is not a fixed value either", HC.past_arm_fixed(HC.callee_past_arm(CLOSURE_FUNC, "msyylex"), CLOSURE_FUNC, "") is False)
check("a value read from the input is not fixed", HC.past_arm_fixed(HC.callee_past_arm(INPUT, "msyylex"), INPUT) is False)
check("the common fallback is still the stub's zero in every shape", all(HC.past_fallback_zero(t) for t in (NOARM, FIXED, SYM, FUNC)))

print("[the no-way-back rule]")
check("no arm, zero fallback: a way back, past", HC.ways_back(NOARM, REC) == [("msyylex", "past")], HC.ways_back(NOARM, REC))
check("a default that breaks: the same", HC.ways_back(BREAK, REC) == [("msyylex", "past")], HC.ways_back(BREAK, REC))
check("the EOF arm: a way back, fixed", HC.ways_back(FIXED, REC) == [("msyylex", "fixed")], HC.ways_back(FIXED, REC))
check("a symbolic arm: no way back", HC.ways_back(SYM, REC) == [], HC.ways_back(SYM, REC))
check("a summary function reached from the arm: no way back", HC.ways_back(FUNC, REC) == [], HC.ways_back(FUNC, REC))
check("a closure summary function: no way back", HC.ways_back(CLOSURE_FUNC, REC, CLOSURE) == [], HC.ways_back(CLOSURE_FUNC, REC, CLOSURE))
check("a C2-named callee replayed at its recorded values is still refused", HC.ways_back(FIXED, C2) == [("msyylex", "recorded")], HC.ways_back(FIXED, C2))
check("replays_named keeps the meaning: a fixed arm is not a replay at a recorded value", HC.replays_named(FIXED, REC) == [] and HC.replays_named(FIXED, C2) == ["msyylex"])
wb = HC.ways_back(FIXED, {"msStrdup": {"round": 1, "by": "CALL_PAST_RECORDING"}})
check("a name applies to its own callee: msStrdup named with no arm is past, the unnamed msyylex is not listed", wb == [("msStrdup", "past")], wb)

print("[the refusal's words]")
ck = inspect.getsource(HC.check)
check("the check refuses by kind, past and fixed", 'how == "past"' in ck and 'how == "fixed"' in ck
      and "still returns the stub's zero past the recording" in ck and "returns the fixed value" in ck)
check("the fixed message asks for a symbolic value under the cited definition or its own code",
      "symbolic over" in ck and "klee_make_symbolic" in ck and "run_callee" in ck and "the recorded calls stay replayed" in ck)

print()
if FAILS:
    print("FAILURES: " + "; ".join(FAILS))
    sys.exit(1)
print(f"ALL TESTS PASSED ({N[0]} checks)")
