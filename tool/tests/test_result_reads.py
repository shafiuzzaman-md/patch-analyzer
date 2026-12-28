"""What the recorder keeps of a result's tree is what F reads of it (an allocator's nested blocks F
only hands on, or a large window F reads none of, would make a harness too large to build).
carvecrit.result_reads walks F's SSA form
from each recorded call's result; the probe follows a result's pointer words only along those
paths (so a cap is not spent off them), and capture.bound_records drops the copies off them and keeps each copy's
bytes up to the last one F reads. A pointer stored where the walk does not look leaves the result
as recorded."""
import os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis")]
import capture, materialize, stubs                                    # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

if not shutil.which("clang-14"):
    print("SKIPPED: no clang-14"); sys.exit(0)

F = """#include <stdlib.h>
struct node { struct node *l, *r; char pad[48]; };
struct item { long tag; char *name; struct item *next; };
struct box { struct node *junk; struct item *first; };
struct box *mk(int n);
void use(void *p);
int F(int n) {
    struct box *b = mk(n);
    use(b->junk);
    return (int)b->first->next->tag + b->first->name[1];
}
"""
FL = """#include <stdlib.h>
#include <string.h>
struct node { struct node *l, *r; char pad[48]; };
struct item { long tag; char *name; struct item *next; };
struct box { struct node *junk; struct item *first; };
static struct node *tree(int d) {
    struct node *t = calloc(1, sizeof *t);
    if (d) { t->l = tree(d - 1); t->r = tree(d - 1); }
    return t;
}
struct box *mk(int n) {
    struct box *b = malloc(sizeof *b);
    struct item *a = calloc(1, sizeof *a), *c = calloc(1, sizeof *c);
    b->junk = tree(8);
    a->name = calloc(1, 4); a->name[0] = 'a'; a->name[1] = 2;
    a->next = c; a->tag = 1; c->tag = 40 + n - 3;
    b->first = a;
    return b;
}
void use(void *p) { (void)p; }
int F(int n);
int main(void) { return F(3) == 42 ? 0 : 1; }
"""
G = """#include <stdlib.h>
struct item { long tag; struct item *next; };
struct item *mk2(void);
struct item *held;
int G(void) {
    struct item *a = mk2();
    held = a;
    return (int)held->next->tag;
}
"""

tmp = tempfile.mkdtemp(prefix="vp_test_result_reads_")
def path(n): return os.path.join(tmp, n)
def run(*a): return subprocess.run(list(a), capture_output=True, text=True)
open(path("f.c"), "w").write(F)
open(path("flib.c"), "w").write(FL)
fl = run("clang-14", "-S", "-emit-llvm", "-g", "-O0", path("f.c"), "-o", "-").stdout
sites = capture.call_sites(fl, "F")
reads = (sites.get("mk") or {}).get("reads") or {}
ret = [tuple(a[:2]) for a in reads.get("ret") or []]
check("F's reads through mk's result: first (8), its next (16) and name (8), next's tag, name[1]",
      ("read", [8]) in [(k, h) for k, h in ret] and ("read", [8, 16]) in ret and ("read", [8, 8]) in ret
      and "ret" not in (reads.get("loose") or []), str(reads))
check("the junk tree F only hands to use is a block that must exist, not a path into it",
      ("exist", [0]) in ret and not any(h[:1] == [0] and len(h) > 1 for _k, h in ret), str(reads))
gl = subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-O0", "-x", "c", "-", "-o", "-"], input=G,
                    capture_output=True, text=True).stdout
gsites = capture.call_sites(gl, "G")
check("a result stored into a global is loose: recorded as before",
      "ret" in (((gsites.get("mk2") or {}).get("reads") or {}).get("loose") or []), str(gsites.get("mk2")))

fprobed, _a, _b = capture.instrument(F, "F", [("int", "n")], [], calls=sites)
fid = capture.instrument.ids
open(path("fprobed.c"), "w").write(fprobed.replace("%%", "%"))
r = run("clang-14", "-fsanitize=address", "-g", "-w", path("fprobed.c"), path("flib.c"), "-o", path("fx"))
recs = {}
if r.returncode == 0:
    # no setarch: a container may not change the personality, and the probe needs no fixed addresses
    out = subprocess.run([path("fx")], capture_output=True, text=True,
                         env=dict(os.environ, VPC_MODE="carve", VPC_K="1",
                                  ASAN_OPTIONS="detect_leaks=0")).stderr
    recs = capture.parse_calls(out, fid)
else:
    check("the probed file builds under the sanitizer", False, r.stderr[:300])
blk = ((recs.get("mk") or [{}])[0].get("block") or {})
nested = blk.get("nested") or []
by = {(n["parent"], n["off"]): n for n in nested}
check("the probe follows the read paths past the junk tree: first, next, name (and junk's root)",
      len(nested) == 4 and (0, 8) in by and (by[(0, 8)]["idx"], 16) in by and (by[(0, 8)]["idx"], 8) in by,
      str([(n["idx"], n["parent"], n["off"], n["size"]) for n in nested]))
try:
    bounded, bound = capture.bound_records(recs, sites)
except AttributeError as e:
    bounded, bound = recs, {"recorded": 0, "kept": 0}
    check("capture.bound_records exists", False, str(e))
bb = ((bounded.get("mk") or [{}])[0].get("block") or {})
junk = next((n for n in bb.get("nested") or [] if n["parent"] == 0 and n["off"] == 0), {})
check("the bound keeps the junk tree's root at its first word, nothing below it",
      len(junk.get("hex", "")) == 16 and not any(n["parent"] == junk.get("idx") for n in bb.get("nested") or []),
      str(junk)[:200])
check("the bound keeps few bytes: the box, two items to their last read word, two name bytes",
      0 < bound["kept"] <= 16 + 16 + 24 + 8 + 2 + 8, str(bound))

class Carve: pass
c = Carve(); c.target_region = 0; c.regions = {0: {"base_addr": "4096", "size": 64}}
c.d = {"calls": {"records": bounded}}
defs, regs, _names = materialize.replay_runtime(c)
main = ["#include <string.h>", "#include <stdlib.h>", "int F(int n);"] + defs + [
        "static void vp_track(void *p, unsigned long n) { (void)p; (void)n; }",
        "int main(void) { unsigned char *vp_obj = malloc(64);"] + regs + ["  return F(3); }"]
open(path("h.c"), "w").write("\n".join(main) + "\n")
for f in ("f", "h"):
    run("clang-14", "-O0", "-c", "-emit-llvm", path(f + ".c"), "-o", path(f + ".bc"))
run("llvm-link-14", path("f.bc"), path("h.bc"), "-o", path("linked.bc"))
lt = run("llvm-dis-14", path("linked.bc"), "-o", "-").stdout
open(path("s.ll"), "w").write(stubs.ir_stubs_replay(lt, stubs.undefined_functions(lt), stubs.replay_names_in_ll(lt)))
run("llvm-as-14", path("s.ll"), "-o", path("s.bc"))
run("llvm-link-14", path("linked.bc"), path("s.bc"), "-o", path("all.bc"))
r = run("clang-14", "-fsanitize=address", path("all.bc"), "-o", path("h"))
rc = subprocess.run([path("h")], capture_output=True, text=True) if r.returncode == 0 else None
check("F replays from the bounded records as on the PoC run (42)",
      rc is not None and rc.returncode == 42, (r.stderr[:300] if rc is None else
                                               str(rc.returncode) + rc.stderr[:300]))
shutil.rmtree(tmp, ignore_errors=True)
print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
