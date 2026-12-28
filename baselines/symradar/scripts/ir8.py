# Environment rewrites on the program's textual IR, applied alike to the vulnerable, joint and control modules.
#  1. Calls of the socket functions below go to the models in env8.c (uclibc's versions are inline system calls).
#  2. Inline assembly the engine cannot run, with a fixed meaning: cpuid reports level 1 and no optional processor feature,
#     Valgrind's client request returns 1 (glib then serves its slices by malloc, as G_SLICE=always-malloc asks; its
#     constructor runs before the environment is readable), FD_ZERO's stosq becomes a memset.
#  3. A program function with external linkage and the name of a system call wrapper gets its own name, because the engine's
#     C library defines that name too; natively the C library does not call the program's function either.
import re, sys
p = sys.argv[1]
NAMES = ("socketpair", "send", "recv", "shutdown", "getsockopt", "setsockopt", "poll")
lines = open(p, errors="replace").readlines()
defined = {m.group(1) for l in lines if l.startswith("define ") for m in [re.search(r"@([\w.$]+)\(", l)] if m}
declared = {m.group(1) for l in lines if l.startswith("declare ") for m in [re.search(r"@([\w.$]+)\(", l)] if m}
if len(sys.argv) > 2 and sys.argv[2] == "fill": NAMES += ("malloc",)   # AddressSanitizer's heap fill, see env8.c
ren = [n for n in NAMES if n in declared and n not in defined]
rx = re.compile(r"@(%s)\b(?![.\w$])" % "|".join(ren)) if ren else None
OWN = ("read", "write", "open", "close", "stat", "fstat", "lstat", "lseek", "select", "access", "unlink", "ioctl", "fcntl", "dup", "pipe", "sleep")
own = [m.group(1) for l in lines if l.startswith("define ") and not re.match(r"define (internal|private|linkonce|weak|available)", l)
       for m in [re.search(r"@([\w.$]+)\(", l)] if m and m.group(1) in OWN]
ox = re.compile(r"@(%s)\b(?![.\w$])" % "|".join(own)) if own else None
cnt = dict(cpuid=0, valgrind=0, fdzero=0); defs = {}; out = []
call = re.compile(r'(\s+(?:%[\w.$-]+ = )?)(?:tail )?call (.+?) asm (?:sideeffect )?(?:inteldialect )?"([^"]*)", "[^"]*"\((.*)$')
def dbg(l):
    d = re.search(r", !dbg !\d+", l); return d.group(0) if d else ""
for l in lines:
    if ox and "@" in l and not l.startswith("!"): l = ox.sub(r"@uk_own_\1", l)
    if rx and "@" in l and not l.startswith("!"): l = rx.sub(r"@uk_\1", l)
    if " asm " in l:
        m = call.match(l)
        if m:
            pre, ty, asm, rest = m.groups()
            if "cpuid" in asm and ty.startswith("{"):
                k = defs.setdefault(("cpuid", ty), "uk_cpuid_%d" % len(defs)); cnt["cpuid"] += 1
                l = "%scall %s @%s()%s\n" % (pre, ty, k, dbg(l))
            elif "rolq $$61, %rdi" in asm and ty == "i64":
                k = re.search(r", i64 ([^,()]+)\)", rest)
                if k:
                    cnt["valgrind"] += 1; l = "%sadd i64 0, 1%s\n" % (pre, dbg(l))
            elif "stosq" in asm:
                a = re.match(r"i32 0, i64 (\d+), i64\* ([^)]+)\)", rest)
                if a:
                    k = defs.setdefault(("fdzero", ty), "uk_fdzero_%d" % len(defs)); cnt["fdzero"] += 1
                    l = "%scall %s @%s(i64 %s, i64* %s)%s\n" % (pre, ty, k, a.group(1), a.group(2), dbg(l))
    out.append(l)
if defs:
    new = []
    for (kind, ty), k in defs.items():
        if kind == "cpuid":
            f = [x.strip() for x in ty.strip("{} ").split(",")]   # the first output is EAX
            v = "{ %s }" % ", ".join("%s %d" % (x, i == 0) for i, x in enumerate(f))
            new.append("define internal %s @%s() {\n  ret %s %s\n}\n\n" % (ty, k, ty, v))
        else:
            new.append("define internal %s @%s(i64 %%n, i64* %%p) {\n  %%b = bitcast i64* %%p to i8*\n  %%c = shl i64 %%n, 3\n"
                       "  call void @llvm.memset.p0i8.i64(i8* %%b, i8 0, i64 %%c, i1 false)\n  ret %s zeroinitializer\n}\n\n" % (ty, k, ty))
    if any(k[0] == "fdzero" for k in defs) and not any(l.startswith("declare ") and "@llvm.memset.p0i8.i64(" in l for l in out):
        new.append("declare void @llvm.memset.p0i8.i64(i8* nocapture writeonly, i8, i64, i1 immarg)\n\n")
    i = next(j for j, l in enumerate(out) if l.startswith("define ")); out[i:i] = new
if ren or own or any(cnt.values()): open(p, "w").writelines(out)
left = sum(" asm " in l and "call" in l for l in out)
print("ir8 renamed=%s own=%s %s asm_left=%d" % (",".join(ren) or "-", ",".join(own) or "-", " ".join("%s=%d" % x for x in cnt.items()), left))
