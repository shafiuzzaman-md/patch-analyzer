# A change visible only in which local a block reads must be reported.
import sys, os, subprocess, shutil
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "common"))
import regiondiff as rd
here = os.path.dirname(os.path.abspath(__file__))

CLANG = next((c for c in (os.environ.get("CC"), "clang-14", "clang") if c and shutil.which(c)), None)
if CLANG is None:
    sys.exit("no clang on PATH; set CC")

# Compile one source to IR. regiondiff takes IR text; compiling is the caller's job.
def ll(name):
    src, out = os.path.join(here, name), os.path.join(here, name + ".ll")
    subprocess.run([CLANG, "-O0", "-g", "-emit-llvm", "-S", "-w", src, "-o", out], check=True)
    return open(out).read()

d = rd.region(ll("swapargs_vul.c"), ll("swapargs_patched.c"), "f")
ok = len(d.R_v) == 1 and len(d.R_p) == 1
print(f"swapped call arguments: R_v={len(d.R_v)} R_p={len(d.R_p)}")
print("RESULT:", "PASS -- a change of which local is read is reported" if ok
      else "FAIL -- reported as unchanged")
sys.exit(0 if ok else 1)
