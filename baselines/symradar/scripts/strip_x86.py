# Lists defined functions whose bodies SymRadar's KLEE cannot load or lower: calls to llvm.x86.* (aborts at load), calls to
# vector-typed llvm.* intrinsics such as llvm.sadd.sat.v16i8 (its IntrinsicCleaner assumes scalars), and any instruction on
# vector types (its operand-type check rejects the module). F and its copies are never listed.
import re, sys
ll, name = sys.argv[1], sys.argv[2]
bad_call = re.compile(r"call [^@]*@(llvm\.x86\.[A-Za-z0-9_.]+|llvm\.[A-Za-z0-9_.]*\.v[0-9]+[if][0-9]+[A-Za-z0-9_.]*)\(")
vec = re.compile(r"<\s*[0-9]+\s+x\s+")
cur, bad = None, set()
for line in open(ll, errors="replace"):
    m = re.match(r"define .*@([A-Za-z0-9_.$]+)\(", line)
    if m:
        cur = m.group(1); continue
    if line.startswith("}"):
        cur = None; continue
    if not cur or not line.startswith("  "):
        continue
    c = bad_call.search(line)
    if c and not c.group(1).startswith(("llvm.memcpy", "llvm.memmove", "llvm.memset")):
        bad.add(cur)
    elif vec.search(line.split(", !dbg")[0]):
        bad.add(cur)
bad = sorted(f for f in bad if f != name and not f.startswith(name + "__uk"))
print(" ".join(bad))
