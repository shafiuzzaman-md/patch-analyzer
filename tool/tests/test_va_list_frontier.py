#!/usr/bin/env python3
"""The diff's frontier arm saves F's parameters for the vulnerable version's later call. A va_list parameter
(an array type on x86-64) cannot be assigned (vp__fa_n = n), so it is saved with __builtin_va_copy and released
with __builtin_va_end after the call. Checked: the generated wrapper for an F with a
va_list parameter compiles; other parameters keep the assignment. Ends with ALL TESTS PASSED."""
import json, os, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
sys.path[:0] = [L.CONTRACT_SYNTHESIS]
import wrapper, targetspec                                              # noqa: E402
RT = os.path.join(SRC, "runtime")

fails = []
def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name + (f"   {str(detail)[:600]}" if detail and not ok else ""))
    if not ok:
        fails.append(name)

d = tempfile.mkdtemp(prefix="vp_test_va_list_frontier_")
os.makedirs(os.path.join(d, "t"))
json.dump({"name": "va", "function": "f", "ret": "int", "sink_arg": 0, "dir": "t",
           "params": [["char *", "fmt"], ["__builtin_va_list", "ap"]], "headers": []},
          open(os.path.join(d, "va.json"), "w"))
t = targetspec.load_targets(d, root=d)["va"]
t.frontier = True
os.environ.pop("VP_SINK_OBJECT", None)
w = wrapper.generate(t, "diff")
check("the va_list parameter is saved with __builtin_va_copy", "__builtin_va_copy(vp__fa_ap, ap);" in w)
check("and released after the vulnerable version's call", "__builtin_va_end(vp__fa_ap);" in w)
check("the other parameter keeps the assignment", "vp__fa_fmt = fmt;" in w)
check("no assignment of the va_list", "vp__fa_ap = ap;" not in w)
src = os.path.join(d, "w_diff.c")
open(src, "w").write(w)
r = subprocess.run(["clang-14", "-fsyntax-only", "-DVP_N=4", "-DVP_RZ=8", "-DVP_COV_BYTES=16", "-w",
                    f"-I{RT}", f"-I{L.klee_include()}", src], capture_output=True, text=True)
check("the wrapper compiles", r.returncode == 0, r.stderr[-500:])
check("the predicate takes the spellings of va_list", all(wrapper._is_va_list(x) for x in
      ("va_list", "__builtin_va_list", "__gnuc_va_list", "const va_list")) and not wrapper._is_va_list("va_list *")
      and not wrapper._is_va_list("int"))

print("ALL TESTS PASSED" if not fails else "FAILED: %d" % len(fails))
sys.exit(1 if fails else 0)
