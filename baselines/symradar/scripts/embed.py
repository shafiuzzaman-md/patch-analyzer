# Files embedded with "ld -r -b binary" have no bitcode. Emits their bytes, read from the linked binary, as LLVM constants.
# usage: embed.py binary module.ll out.ll ; prints the number of embedded files
import re, struct, sys
need = set()
for l in open(sys.argv[2], errors="replace"):
    if l.startswith("@_binary_") and " external " in l: need.add(l[1:l.index(" ")])
bases = sorted({re.sub(r"_(start|end)$", "", n) for n in need if re.search(r"_(start|end)$", n)})
if not bases: print(0); sys.exit()
b = open(sys.argv[1], "rb").read()
shoff = struct.unpack_from("<Q", b, 40)[0]; n = struct.unpack_from("<H", b, 60)[0]
S = [struct.unpack_from("<IIQQQQIIQQ", b, shoff + 64 * i) for i in range(n)]
sym = {}
for s in S:
    if s[1] != 2: continue
    st = S[s[6]][4]
    for o in range(s[4], s[4] + s[5], 24):
        nm, _, _, sh, val, _ = struct.unpack_from("<IBBHQQ", b, o)
        if b[st + nm:st + nm + 8] == b"_binary_": sym[b[st + nm:b.index(b"\0", st + nm)].decode()] = (val, sh)
out = []
for k in bases:
    (a, sh), (e, _) = sym[k + "_start"], sym[k + "_end"]
    o = S[sh][4] + a - S[sh][3]; d = b[o:o + e - a]; assert len(d) == e - a > 0
    t = "[%d x i8]" % len(d)
    out.append('@%s_uk = internal constant %s c"%s", align 16\n' % (k, t, "".join("\\%02X" % c for c in d)))
    for suf, i in (("_start", 0), ("_end", len(d))):
        out.append("@%s%s = alias i8, getelementptr inbounds (%s, %s* @%s_uk, i64 0, i64 %d)\n" % (k, suf, t, t, k, i))
open(sys.argv[3], "w").writelines(out); print(len(bases))
