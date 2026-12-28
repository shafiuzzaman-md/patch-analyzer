import sys, subprocess, os, shutil
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "common"))
import regiondiff as rd

CLANG = next((c for c in (os.environ.get("CC"), "clang-14", "clang") if c and shutil.which(c)), None)
if CLANG is None:
    sys.exit("no clang on PATH; set CC")
here = os.path.dirname(os.path.abspath(__file__))
def ll(v):
    src = os.path.join(here, f"real_{v}.c")
    open(src,"w").write('#include "shim.h"\n' + open(os.path.join(here,f"strntol64_{v}.inc")).read())
    out = src + ".ll"
    subprocess.run([CLANG,"-O0","-g","-emit-llvm","-S","-w","-I",here,src,"-o",out], check=True)
    return open(out).read()
vul, pat = ll("vul"), ll("patched")
d = rd.region(vul, pat, "git__strntol64")
vul_shapes = {b.norm for b in rd.blocks_of_ll(vul, "git__strntol64")}
dropped = sum(1 for b in d.R_p if b.norm in vul_shapes)   # same-shape additions set-diff misses
print(f"matched={len(d.matched)}  R_v={len(d.R_v)}  R_p(added)={len(d.R_p)}  set_diff_added={d.set_diff_added}")
print(f"same-shape added blocks set-difference would drop: {dropped}")
ok = (len(d.R_p) > d.set_diff_added and dropped >= 1)
print("RESULT:", "PASS -- positional catches same-shape additions the set-difference drops" if ok else "FAIL")
sys.exit(0 if ok else 1)
