#!/usr/bin/env python3
"""A shim.h routine named for a summary is answered by its own code. The definition lookup reads shim.h,
the CALL SUMMARY request says to leave the routine out of vp_rr_names so it runs as written, and C2 admits
that drop. Host only. Ends with ALL TESTS PASSED."""
import os, sys, tempfile, types

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import harness_check as HC                                                      # noqa: E402
import loop as LOOP                                                             # noqa: E402
import from_task                                                                # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:700]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


tmp = tempfile.mkdtemp()
SHIM = "#undef strncmp\n#define strncmp shim_strncmp\n\n" + from_task.LIBC["strncmp"] + "\n" + from_task.LIBC["memchr"]
open(os.path.join(tmp, "shim.h"), "w").write(SHIM)
T = types.SimpleNamespace(directory=tmp, source_file="kex.c", source_tree=lambda: "")
NOSHIM = types.SimpleNamespace(directory=os.path.join(tmp, "none"), source_file="kex.c", source_tree=lambda: "")
CARVE = types.SimpleNamespace(d={"function": "f", "calls": {"ids": {"shim_strncmp": 0}, "records": {"shim_strncmp": [
    {"seq": 0, "line": 3339, "ret": "ffffffff", "writes": [], "args": {"0": "a5", "1": "00", "2": "1c"}}]}}})

print("the lookup")
d = HC.shim_definition(T, "shim_strncmp")
check("shim.h's definition is found", bool(d) and os.path.basename(d[0]) == "shim.h" and d[3].startswith("static int shim_strncmp"), d)
check("its lines are the definition's", bool(d) and d[1] == 4 and d[2] > d[1] and d[3].rstrip().endswith("}"), d and d[1:3])
check("the body ends at its own closing brace", bool(d) and "shim_memchr" not in d[3])
check("without a shim.h on disk the routine's text comes from from_task.LIBC", bool(HC.shim_definition(NOSHIM, "shim_strncmp")))
check("a name that is no shim is not looked up", HC.shim_definition(T, "strncmp") is None and HC.shim_definition(T, "sc_read") is None)
check("an unknown shim has no definition", HC.shim_definition(NOSHIM, "shim_nosuch") is None)
check("definition_lines reads the shim", (HC.definition_lines(T, "shim_strncmp") or [""])[0].endswith("shim.h"))

print("the request")
why = "CALL SUMMARY (shim_strncmp): f's call to shim_strncmp is replayed, and the run called it past its recording."
r = HC.summary_request(T, CARVE, "f", "shim_strncmp", None, "", why=why)
t = r["text"]
check("the request quotes shim.h's lines", "shim.h:4-" in t and "static int shim_strncmp" in t, t)
check("it no longer says the definition is missing", "not in the program's tree" not in t)
check("it does not steer to constraint=type", "constraint=type" not in t and "constraint=recorded" not in t)
check("the one answer is its own code by a drop from vp_rr_names", "Remove shim_strncmp from vp_rr_names" in t and "runs as" in t)
check("it warns against a redefinition and a free result", "Do not define shim_strncmp again" in t and "symbolic result" in t)
check("no summary stub is offered", "(b) a summary stub" not in t and "klee_make_symbolic" not in t)
check("the recorded calls are still shown", "line 3339" in t, t)
r2 = HC.summary_request(T, CARVE, "f", "other_callee", None, "", why="CALL SUMMARY (other_callee): x")
check("another callee keeps the two answers", "(a) its own code" in r2["text"] and "(b) a summary stub" in r2["text"])

print("the drop")
got = None
c = HC.compare_calls(CARVE, got, [""], checked=["shim_strncmp"])
check("C2 admits a shim dropped from vp_rr_names", c["ok"], c)
CARVE2 = types.SimpleNamespace(d={"function": "f", "calls": {"records": {"sc_read": [{"seq": 0, "ret": "00", "writes": [], "args": {}}]}}})
c2 = HC.compare_calls(CARVE2, None, [""], checked=["sc_read"])
check("another recorded callee's drop is still refused", not c2["ok"] and "no longer replayed" in c2["failures"][0], c2)
idx = types.SimpleNamespace(defined=set())
dr = 'const char vp_rr_names[] = "shim_strncmp,sc_read";\n'
names = HC.replay_names(dr)
check("replay_checked leaves shim routines out", LOOP.replay_checked(dr, idx) == ["sc_read"] and names == ["shim_strncmp", "sc_read"],
      (names, LOOP.replay_checked(dr, idx)))

print("\n" + ("ALL TESTS PASSED" if not fails else f"{len(fails)} FAILED: {fails}"))
sys.exit(1 if fails else 0)
