"""Test the analysis boundary (boundary.py) over the functions the carved pre-state points to:
each is a callee F reaches through that pointer, so its definition in the program's source is
appended to the module, also where only the preprocessor spells it out (a function a macro
defines), with the reported line at the macro's use."""
import json, os, shutil, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis")]
import boundary                                                       # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

if not shutil.which("clang-14"):
    print("SKIPPED: no clang-14"); sys.exit(0)

tmp = tempfile.mkdtemp(prefix="vp_test_analysis_boundary_")
tree = os.path.join(tmp, "tree")
proj = os.path.join(tree, "src-vul", "proj")
os.makedirs(os.path.join(proj, "src"))
open(os.path.join(proj, "src", "session.c"), "w").write("""#include <stdlib.h>
#define ALLOC_FUNC(name) void *name(size_t count, void **abstract)

static ALLOC_FUNC(proj_default_alloc)
{
    (void)abstract;
    return malloc(count);
}

int proj_tick(int x)
{
    return x + 1;
}
""")
F = """#include <stddef.h>
struct session { void *(*alloc)(size_t, void **); int (*tick)(int); };
int F(struct session *s, int n)
{
    char *p = s->alloc((size_t)n, 0);
    return p ? s->tick(n) : -1;
}
"""
tdir = os.path.join(tmp, "target")
os.makedirs(tdir)
open(os.path.join(tdir, "vul.c"), "w").write(F)
json.dump({"regions": [{"id": 0, "functions": [
    {"off": 0, "addr": "1", "function": "proj_default_alloc"},
    {"off": 8, "addr": "2", "function": "proj_tick"}]}]}, open(os.path.join(tdir, "carve.json"), "w"))


class Target:
    function, vulnerable, report, params, cflags = "F", "vul.c", {}, [("struct session *", "s"), ("int", "n")], []
    directory, source_file = tdir, "proj/src/f.c"
    def path(self, f): return os.path.join(tdir, f)
    def source_tree(self): return os.path.join(tree, "src-vul")


t = Target()
check("the carved pointer words name the boundary's callees",
      boundary.carved_functions(t) == ["proj_default_alloc", "proj_tick"], str(boundary.carved_functions(t)))
text, appended, missing = boundary.closure_text(t)
check("both are appended, the macro-defined one from the expanded text",
      sorted(appended) == ["proj_default_alloc", "proj_tick"], f"{appended} missing={missing}")
check("the macro-defined one reports the line of the macro's use in its file",
      '#line 4 "proj/src/session.c"' in text, text[:400])
check("the expanded definition is the function's own",
      "void *proj_default_alloc(size_t count, void **abstract)" in text, text[:400])

# Closing a file twice leaves it as the first close wrote it, so a contract derived
# after the first close is not stale at the judge's close
import types, hashlib
d2 = os.path.join(tmp, "idem"); os.makedirs(d2)
open(os.path.join(d2, "vul.c"), "w").write("int f(void) { return g(); }\n\n\n\n")
t2 = types.SimpleNamespace(vulnerable="vul.c", directory=d2, path=lambda f: os.path.join(d2, f))
_ct = boundary.closure_text
boundary.closure_text = lambda t: ("\n" + boundary.MARK + "\nint g(void) { return 1; }\n", ["g"], [])
dig = lambda: hashlib.sha256(open(os.path.join(d2, "vul.c"), "rb").read()).hexdigest()
boundary.close(t2, candidates=[]); first = dig()
boundary.close(t2, candidates=[]); second = dig()
boundary.closure_text = _ct
check("a second close leaves the file as the first wrote it (trailing blank lines)", first == second)

shutil.rmtree(tmp, ignore_errors=True)
print("ALL TESTS PASSED" if not fails else f"{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
