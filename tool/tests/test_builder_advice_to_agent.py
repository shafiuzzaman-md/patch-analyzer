#!/usr/bin/env python3
"""The builder advice reaches the agent.

1. stub_builder_check drops a name the harness or the closure defines or renames, and keeps the others.
2. A name only a comment mentions is still the stub's.
3. The loop's feedback carries the advice at its head, where the cut at FEEDBACK_BUDGET keeps it.
4. check() passes the texts, synthesize keeps the round's advice, check_harness prints it.

Ends with ALL TESTS PASSED.
"""
import os, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
TMP = tempfile.mkdtemp(prefix="vp_test_builder_advice_to_agent_")
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
import harness_check as H, loop as LOOP                                 # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:900]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


STUBS = ["gf_log", "gf_strdup", "gf_list_get", "gf_mpd_resolve_url", "gf_dynstrcat"]
HARNESS = "int main(void) {\n    return 0;\n}\n"
RENAMED = ("#undef gf_strdup\n#define gf_strdup closure_gf_strdup\n"
           "static char *closure_gf_strdup(const char *s)\n{\n    char *r = malloc(strlen(s) + 1);\n"
           "    strcpy(r, s);\n    return r;\n}\n")
DEFINED = ("char *gf_dynstrcat(char **str, const char *to_append, const char *sep)\n{\n"
           "    return *str;\n}\n")
COMMENT = "/* gf_strdup and gf_dynstrcat stay stubs:\n#define gf_strdup nothing\n*/\n"

print("1. a name the harness or the closure stands in for is dropped")
m = "".join(H.stub_builder_check(STUBS))
check("with no text both builders are named", "gf_strdup" in m and "gf_dynstrcat" in m, m)
m = "".join(H.stub_builder_check(STUBS, texts=(HARNESS, RENAMED)))
check("a renamed builder is dropped", "gf_strdup" not in m and "gf_dynstrcat" in m, m)
m = "".join(H.stub_builder_check(STUBS, texts=(HARNESS, DEFINED)))
check("a defined builder is dropped", "gf_dynstrcat" not in m and "gf_strdup" in m, m)
check("a builder the harness defines is dropped too",
      "gf_dynstrcat" not in "".join(H.stub_builder_check(STUBS, texts=(HARNESS + DEFINED, ""))))
check("both stood in for: no advice", H.stub_builder_check(STUBS, texts=(HARNESS, RENAMED + DEFINED)) == [])
check("a missing closure is read as empty", len(H.stub_builder_check(STUBS, texts=(HARNESS, None))) == 1)
check("it is still advice", H.stub_builder_check(STUBS, texts=(HARNESS, RENAMED))[0].startswith("ADVICE: "))
check("no pointer return, no advice", H.stub_builder_check(STUBS, ret_is_pointer=False, texts=(HARNESS, "")) == [])

print("2. a comment stands in for nothing")
m = "".join(H.stub_builder_check(STUBS, texts=(HARNESS, COMMENT)))
check("both builders are still named", "gf_strdup" in m and "gf_dynstrcat" in m, m)

print("3. the loop's feedback carries the advice")
st = LOOP.LoopState(None, 2, TMP)
plain = st.feedback_text()
check("no advice, the feedback as before", plain == "  (no KLEE run yet)", plain)
st.advice = H.stub_builder_check(STUBS, texts=(HARNESS, ""))
fb = st.feedback_text()
check("the advice heads the feedback", fb.startswith("ADVICE: ") and fb.endswith(plain), fb[:200])
st.last_text = "RUN: " + "x" * (LOOP.FEEDBACK_BUDGET * 2)
shown = LOOP.cut(st.feedback_text(), LOOP.FEEDBACK_BUDGET, "the feedback")
check("the cut keeps it", "gf_strdup" in shown and "gf_dynstrcat" in shown, shown[:200])

print("4. the wiring")
hc = open(os.path.join(SRC, "contract_synthesis", "harness_check.py")).read()
sy = open(os.path.join(SRC, "contract_synthesis", "synthesize.py")).read()
pt = open(os.path.join(SRC, "agent", "phase1_tools.py")).read()
check("check() passes the harness and the closure",
      "texts=(agent_text, agent_closure if agent_closure is not None else draft_closure))" in hc)
check("it is not a static failure", "static += stub_builder_check(" not in hc)
i, j = sy.find('self.loop.advice = list(res.get("advice") or [])'), sy.find("res = self.loop_checks(res, code")
check("synthesize keeps the round's advice before the loop's checks", 0 < i < j, (i, j))
i, j = pt.find('lines.append("C1-C3, STUB PLAN, DOMAIN: "'), pt.find('lines.extend(r.get("advice") or [])')
check("check_harness prints it after its C1-C3 line", 0 < i < j, (i, j))

print("FAILURES: %d" % len(fails) if fails else "ALL TESTS PASSED")
sys.exit(1 if fails else 0)
