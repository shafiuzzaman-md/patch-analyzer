import sys, os, subprocess, shutil
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "common"))
import regiondiff as rd

CLANG = next((c for c in (os.environ.get("CC"), "clang-14", "clang") if c and shutil.which(c)), None)
if CLANG is None:
    sys.exit("no clang on PATH; set CC")
here = os.path.dirname(os.path.abspath(__file__))

# Compile one source to IR. regiondiff takes IR text; compiling is the caller's job.
def ll(name):
    src, out = os.path.join(here, name), os.path.join(here, name + ".ll")
    subprocess.run([CLANG, "-O0", "-g", "-emit-llvm", "-S", "-w", src, "-o", out], check=True)
    return open(out).read()

vul_ll, var_ll = ll("vul.c"), ll("patched.c")
vb = rd.blocks_of_ll(vul_ll, "f")
d  = rd.region(vul_ll, var_ll, "f")

# a standalone guard block: short block (<=3 insns) with an icmp and a conditional branch, no alloca
def is_guard(b):
    return (len(b.norm) <= 3 and any('icmp' in i for i in b.norm)
            and any(i.startswith('br i1') for i in b.norm)
            and not any('alloca' in i for i in b.norm))
guards_vul = [b for b in vb if is_guard(b)]
# Branch order is part of a shape (an inverted condition differs), so the added
# guard matches whichever of vul's guards it duplicates.
gs = {b.norm for b in guards_vul}
pos_added = sum(1 for b in d.R_p if b.norm in gs)
setdiff_added = d.set_diff_added        # the module's own count, not a restatement

for g in gs:
    print("standalone guard shape:", ' | '.join(g))
print(f"vul has {len(guards_vul)} guard block(s); patched adds a duplicate of one")
print(f"positional (LCS): R_p contains {pos_added} guard-shape block(s)")
print(f"set difference:   reports {setdiff_added} (shape already in vul -> dropped)")
ok = (pos_added >= 1 and setdiff_added == 0)
print("\nRESULT:", "PASS -- positional keeps the same-shape added guard; set-difference drops it"
      if ok else "FAIL")
sys.exit(0 if ok else 1)
