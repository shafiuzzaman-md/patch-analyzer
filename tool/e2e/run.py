#!/usr/bin/env python3
"""End-to-end: region diff -> probe splicing -> measured predicates -> verdict."""
import os, re, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__)); VP = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(VP, "common"))
import regiondiff as rd, probes, classify as C
from classify import Path

def sh(*a): subprocess.run(list(a), check=True, capture_output=True, text=True)

# Compile one source to IR. regiondiff takes IR text; compiling is the caller's job.
def ll(name):
    src, out = os.path.join(HERE, name), os.path.join(HERE, name + ".ll")
    sh("clang-14", "-O0", "-g", "-emit-llvm", "-S", "-w", src, "-o", out)
    return open(out).read()

vul_ll = ll("vul.c")
CAND = sys.argv[1] if len(sys.argv) > 1 else "patched.c"
EXPECT = sys.argv[2] if len(sys.argv) > 2 else "PATCH_VERIFIED"
print(f"candidate: {CAND}")
pat_ll = ll(CAND)

d = rd.region(vul_ll, pat_ll, "f")
print(f"1. region diff: {len(d.matched)} blocks aligned, "
      f"{len(d.R_v)} removed, {len(d.R_p)} added")

# 2. splice hit probes into the changed blocks, and bound checks on arg 0 (the sink pointer)
vul_i = probes.splice_region_hits(vul_ll, "f", [b.label for b in d.R_v], variant=0)
vul_i = probes.splice_bound_checks(vul_i, "f", arg_index=0, variant=0)
pat_i = probes.splice_region_hits(pat_ll, "f", [b.label for b in d.R_p], variant=1)
pat_i = probes.splice_bound_checks(pat_i, "f", arg_index=0, variant=1)
print(f"2. spliced: {vul_i.count('vp_region_hit(')-1} hit + "
      f"{vul_i.count('vp_bound_check(')-1} bound probes into the vulnerable version; "
      f"{pat_i.count('vp_region_hit(')-1} hit + {pat_i.count('vp_bound_check(')-1} into the candidate")

# 3. rename the variants so both link into one product program
vul_i = re.sub(r'@f\b', '@f_vul', vul_i)
pat_i = re.sub(r'@f\b', '@f_pat', pat_i)
open(f"{HERE}/v.ll", "w").write(vul_i); open(f"{HERE}/p.ll", "w").write(pat_i)

# 4. build the product program and run it
sh("clang-14", "-O0", "-c", f"{HERE}/v.ll", "-o", f"{HERE}/v.o")
sh("clang-14", "-O0", "-c", f"{HERE}/p.ll", "-o", f"{HERE}/p.o")
sh("clang-14", "-O0", "-c", f"{VP}/runtime/vp_probes.c", "-o", f"{HERE}/probes.o")
sh("clang-14", "-O0", "-c", f"{HERE}/driver.c", "-o", f"{HERE}/driver.o")
sh("clang-14", f"{HERE}/v.o", f"{HERE}/p.o", f"{HERE}/probes.o", f"{HERE}/driver.o",
   "-o", f"{HERE}/product")
out = subprocess.run([f"{HERE}/product"], capture_output=True, text=True, check=True).stdout
print("3. ran the product program; measured predicates per path:")

paths = []
for line in out.strip().split('\n'):
    ln, hit, vv, vp_, eq = (int(x) for x in line.split())
    # The native driver runs both versions on every input, so v_ran always holds.
    p = Path(hit=bool(hit), viol_v=bool(vv), viol_p=bool(vp_), eq=bool(eq),
             v_ran=True, ktest=f"len={ln}")
    paths.append(p)
    print(f"   len={ln}: hit={hit} viol_v={vv} viol_p={vp_} eq={eq}"
          f"  -> {C.CLASS_NAME[C.classify(p)]}")

v = C.decide(paths, violation_present=any(p.viol_v for p in paths), exploration_completed=True)
print(f"4. verdict: {v.label}  [{v.completeness}]  counts={{crash_removed:{v.counts['crash_removed']}, "
      f"effects_agree:{v.counts['effects_agree']}, effects_differ:{v.counts['effects_differ']}, "
      f"violates:{v.counts['candidate_violates_bound']}}}")
expected = {"PATCH_VERIFIED": C.PATCH_VERIFIED,
            "FIXES_BUT_CHANGES": C.FIXES_BUT_CHANGES,
            "STILL_CRASHES": C.STILL_CRASHES}[EXPECT]
ok = v.label == expected and v.completeness == C.EXHAUSTIVE
print("\nRESULT:", f"PASS -- got the expected {EXPECT}" if ok else f"FAIL -- expected {expected}, got {v.label}")
sys.exit(0 if ok else 1)
