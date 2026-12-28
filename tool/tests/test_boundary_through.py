"""The analysis boundary appends what F calls through a carved function pointer before the rest
of a carved table (so the 40-function cap does not leave out the one F calls), and of several files defining such a function (a static function a header
gives each includer) takes the one that defines the functions carved beside its word."""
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

tmp = tempfile.mkdtemp(prefix="vp_test_boundary_through_")
tree = os.path.join(tmp, "tree")
proj = os.path.join(tree, "src-vul", "proj")
os.makedirs(os.path.join(proj, "src"))
SWAP = "static int swap_in(int x)\n{\n    return x ^ %d;\n}\n"
open(os.path.join(proj, "src", "swap.h"), "w").write("")
open(os.path.join(proj, "src", "one.c"), "w").write(SWAP % 1 + "int one_hook(int x) { return x; }\n"
                                                    "void *one_tab[] = { (void *)swap_in };\n")
open(os.path.join(proj, "src", "two.c"), "w").write(SWAP % 2 + "int two_hook(int x) { return x; }\n"
                                                    "void *two_tab[] = { (void *)swap_in };\n")
F = """struct ops { int (*aaa_unused)(int); int (*swap)(int); };
struct sess { long pad; struct ops *ops; };
int F(struct sess *s, int n)
{
    int (*const sw)(int) = s->ops->swap;
    return (*sw)(n);
}
void keep(const void *p);
int G(struct sess *s, int n)
{
    struct ops *const o = s->ops;
    int (*const sw)(int) = o->swap;
    keep(&o); keep(&sw);                 /* both stay in F's own stack slots */
    return (*sw)(n);
}
"""
tdir = os.path.join(tmp, "target")
os.makedirs(tdir)
open(os.path.join(tdir, "vul.c"), "w").write(F)
carve = {"target_region": 0, "args": [{"index": 0, "name": "s", "kind": "ptr", "to_region": 0, "to_off": 0}],
         "regions": [{"id": 0, "base_addr": "4096", "size": 16, "role": "target",
                      "pointers": [{"off": 8, "to_region": 1, "to_off": 0}]},
                     {"id": 1, "base_addr": "8192", "size": 16, "role": "path", "pointers": [],
                      "functions": [{"off": 0, "addr": "1", "function": "aaa_unused"},
                                    {"off": 8, "addr": "2", "function": "swap_in"},
                                    {"off": 16, "addr": "3", "function": "one_hook"}]}]}
json.dump(carve, open(os.path.join(tdir, "carve.json"), "w"))


class Target:
    function, vulnerable, report, params, cflags = "F", "vul.c", {}, [("struct sess *", "s"), ("int", "n")], []
    directory, source_file = tdir, "proj/src/f.c"
    def path(self, f): return os.path.join(tdir, f)
    def source_tree(self): return os.path.join(tree, "src-vul")


t = Target()
import subprocess                                                      # noqa: E402
ll = subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-O0", "-w", os.path.join(tdir, "vul.c"), "-o", "-"],
                    capture_output=True, text=True).stdout
check("the function F calls through the carved word is named", boundary.called_through(ll, t) == ["swap_in"],
      str(boundary.called_through(ll, t)))
t.function = "G"
check("also through F's own locals holding the table and the word",
      boundary.called_through(ll, t) == ["swap_in"], str(boundary.called_through(ll, t)))
t.function = "F"
order = boundary.slice_callees(ll, t, [])
check("and comes first among the boundary's callees", order[:1] == ["swap_in"], str(order))
files = boundary._project_files(t)
hit = boundary._find(files, "swap_in", "f.c", boundary.neighbours(t).get("swap_in") or ())
check("of the two files defining it, the one defining the function carved beside it",
      hit is not None and os.path.basename(hit[0]) == "one.c", str(hit and hit[0]))
check("without that company it is ambiguous, as before", boundary._find(files, "swap_in", "f.c") is None)
shutil.rmtree(tmp, ignore_errors=True)
print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
