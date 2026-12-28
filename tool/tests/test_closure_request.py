#!/usr/bin/env python3
"""A stand-in closure.h defines, named for a summary, is answered by its own code. Where the draft replays a
closure.h stand-in (a file reader, rcfg_fgets) and paths call it past its recorded calls, the lookup reads
closure.h, the request gives the one answer (leave the stand-in and the replayed stand-ins sharing its state out
of vp_rr_names) and C2 admits the drop. Host only. Ends with ALL TESTS PASSED."""
import os, sys, tempfile, types

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import harness_check as HC                                                      # noqa: E402
import loop as LOOP                                                             # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:700]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


CLOSURE = '''/* closure.h */
struct xf { const char *a; unsigned alen, pos; int open; };
static struct xf x_files[4];
static int x_errno;
static const char x_top[] = "line\\n";

static FILE *x_fopen(const char *name, const char *mode)
{
	for (int i = 0; i < 4; i++)
		if (!x_files[i].open) { x_files[i].a = x_top; x_files[i].open = 1; return (FILE *)&x_files[i]; }
	x_errno = 24;
	return 0;
}

static struct xf *x_own(FILE *f)
{
	struct xf *r = (struct xf *)f;
	return (r >= x_files && r < x_files + 4) ? r : 0;
}

static char *x_fgets(char *s, int n, FILE *fp)
{
	struct xf *f = x_own(fp);
	if (!f || f->pos >= f->alen)
		return 0;
	s[0] = f->a[f->pos++]; s[1] = 0;
	return s;
}

static void *x_realloc(void *p, unsigned long n) { return realloc(p, n); }

static int x_byte(void *r) { return (int)vp_rr_ret(8); }

#define fgets(s, n, f) x_fgets(s, n, f)
'''
tmp = tempfile.mkdtemp()
open(os.path.join(tmp, "closure.h"), "w").write(CLOSURE)
T = types.SimpleNamespace(directory=tmp, source_file="rc.c", source_tree=lambda: "")
NONE = types.SimpleNamespace(directory=os.path.join(tmp, "none"), source_file="rc.c", source_tree=lambda: "")
REC = lambda *nms: {nm: [{"seq": 0, "line": 814, "ret": "40", "writes": [], "args": {"0": "40"}}] for nm in nms}
CARVE = types.SimpleNamespace(d={"function": "f", "calls": {"records": REC("x_fgets", "x_fopen", "x_realloc")}})

print("the lookup")
own = HC.closure_own_code(CLOSURE)
check("the own-code stand-ins are found", set(own) == {"x_fopen", "x_own", "x_fgets", "x_realloc"}, sorted(own))
check("a stand-in answering through a replay accessor is not own code", "x_byte" not in own)
d = HC.closure_definition(T, "x_fgets")
check("closure.h's definition is found", bool(d) and d[0] == "closure.h" and d[3].startswith("static char *x_fgets"), d)
check("the body ends at its own closing brace", bool(d) and d[3].rstrip().endswith("}") and "x_realloc" not in d[3])
check("its lines are the definition's", bool(d) and CLOSURE.split("\n")[d[1] - 1].startswith("static char *x_fgets") and d[2] > d[1], d and d[1:3])
check("without a closure.h there is none", HC.closure_definition(NONE, "x_fgets") is None)
check("a name closure.h does not define has none", HC.closure_definition(T, "sc_read") is None)
check("definition_lines reads the stand-in", (HC.definition_lines(T, "x_fgets") or [""])[0] == "closure.h")
check("own_code_names reads the given texts before the file", HC.own_code_names(NONE, CLOSURE) == frozenset(own)
      and HC.own_code_names(NONE) == frozenset() and HC.own_code_names(T) == frozenset(own))

print("the family")
fam = HC.closure_family(CLOSURE, "x_fgets")
check("the stand-ins sharing its state, through the helper it calls", fam == ["x_fopen", "x_own"], fam)
check("a stand-in with no shared state has no family", HC.closure_family(CLOSURE, "x_realloc") == [])
check("a name that is no stand-in has none", HC.closure_family(CLOSURE, "sc_read") == [])

print("the request")
why = "CALL SUMMARY (x_fgets): f's call to x_fgets is replayed, and the run called it past its recording."
r = HC.summary_request(T, CARVE, "f", "x_fgets", None, "", why=why)
t = r["text"]
check("the request quotes closure.h's lines", "its definition, closure.h:" in t and "static char *x_fgets" in t, t)
check("it no longer says the definition is missing", "not in the program's tree" not in t)
check("it does not steer to constraint=type or recorded", "constraint=type" not in t and "constraint=recorded" not in t)
check("the one answer is its own code by a drop from vp_rr_names", "Remove x_fgets from vp_rr_names" in t and "runs as written" in t, t)
check("the replayed stand-in sharing its state is named with it", "Remove x_fopen with it" in t and r.get("with") == ["x_fopen"], t)
check("a helper that is not replayed is not named", "x_own" not in t.split("answer:")[1])
check("it warns against a redefinition, a copy and an assumed result", "Do not define x_fgets again" in t and "do not copy it" in t and "assumed" in t)
check("no summary stub is offered", "(b) a summary stub" not in t and "(a) its own code" not in t)
check("the recorded calls are still shown", "line 814" in t, t)
r1 = HC.summary_request(T, CARVE, "f", "x_realloc", None, "", why="CALL SUMMARY (x_realloc): x")
check("a stand-in with no family is answered alone", "Remove x_realloc from vp_rr_names" in r1["text"] and "with it" not in r1["text"])
r2 = HC.summary_request(T, CARVE, "f", "other_callee", None, "", why="CALL SUMMARY (other_callee): x")
check("another callee keeps the two answers", "(a) its own code" in r2["text"] and "(b) a summary stub" in r2["text"])

print("the drop")
c = HC.compare_calls(CARVE, None, ["", "", "x_realloc"], checked=["x_fgets", "x_fopen", "x_realloc"], own_code=frozenset(own))
check("C2 admits own-code stand-ins dropped from vp_rr_names", c["ok"], c)
c0 = HC.compare_calls(CARVE, None, ["", "", "x_realloc"], checked=["x_fgets", "x_fopen", "x_realloc"])
check("without the names the drop is refused as before", not c0["ok"] and "no longer replayed" in c0["failures"][0], c0)
CARVE2 = types.SimpleNamespace(d={"function": "f", "calls": {"records": REC("sc_read")}})
c2 = HC.compare_calls(CARVE2, None, [""], checked=["sc_read"], own_code=frozenset(own))
check("another recorded callee's drop is still refused", not c2["ok"] and "no longer replayed" in c2["failures"][0], c2)
idx = types.SimpleNamespace(defined=set())
dr = 'const char vp_rr_names[] = "x_fgets,x_fopen,sc_read";\n'
check("replay_checked leaves own-code stand-ins out", LOOP.replay_checked(dr, idx, frozenset(own)) == ["sc_read"],
      LOOP.replay_checked(dr, idx, frozenset(own)))
check("replay_checked without them is as before", LOOP.replay_checked(dr, idx) == ["x_fgets", "x_fopen", "sc_read"])

print("\n" + ("ALL TESTS PASSED" if not fails else f"{len(fails)} FAILED: {fails}"))
sys.exit(1 if fails else 0)
