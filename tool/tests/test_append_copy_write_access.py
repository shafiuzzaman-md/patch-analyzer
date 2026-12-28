#!/usr/bin/env python3
"""test_append_copy_write_access.py -- a write the string-append or bounded-copy family makes is the access, and the engine runs it.

For example, strlcat(fname, ..., size) can write past a 4096-byte local fname. strcat, strncat, strlcat and strlcpy
are bulk writes into their first argument (slice.crash_access), and the shim table defines them (from_task.LIBC;
strlcat and strlcpy step as OpenBSD's). Needs clang-14 for the slice part (the image).
Ends with ALL TESTS PASSED."""
import os, re, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import slice as S                                                          # noqa: E402
import from_task                                                           # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:700]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


d = tempfile.mkdtemp(prefix="vp_test_append_copy_write_access_", dir=os.environ.get("TMPDIR"))
print("[the call is the access the report's line names]")
cc14 = shutil.which("clang-14")
if cc14:
    C = """#include <string.h>
size_t strlcat(char *, const char *, size_t);
size_t strlcpy(char *, const char *, size_t);
void f(const char *s, unsigned n)
{
    char a[16], b[16], c[16], e[16];
    strlcpy(a, s, n);
    strlcat(a, s, n);
    strcpy(b, s);
    strcat(b, s);
    strcpy(c, s);
    strncat(c, s, n);
    e[0] = a[0] + b[0] + c[0];
    (void)e;
}
"""
    open(os.path.join(d, "m.c"), "w").write(C)
    subprocess.run([cc14, "-O0", "-g", "-S", "-emit-llvm", os.path.join(d, "m.c"), "-o", os.path.join(d, "m.ll")],
                   check=True)
    ssa = S.ssa_form(open(os.path.join(d, "m.ll")).read())
    params, lines, _t = S._function(ssa, "f")
    srcl = S._line_of(lines, {m.group(1): int(m.group(2))
                              for m in re.finditer(r"^(![0-9]+) = !DILocation\(line: (\d+)", ssa, re.M)})
    for ln, name, sized in ((7, "strlcpy", True), (8, "strlcat", True), (10, "strcat", False), (12, "strncat", True)):
        got = S.crash_access(lines, srcl, ln, True)
        check(f"line {ln}: {name} writes its first argument" + (" with its size" if sized else ""),
              got is not None and got[1] == "bulk:" + name and (got[3] != "") == sized, got)
else:
    print("  skip: no clang-14 here (the image has it)")

print("[the table's routines step as OpenBSD's]")
REF = r"""
static size_t ref_strlcat(char *dst, const char *src, size_t siz)
{
	char *d = dst; const char *s = src; size_t n = siz, dlen;
	while (n-- != 0 && *d != '\0') d++;
	dlen = d - dst; n = siz - dlen;
	if (n == 0) return dlen + strlen(s);
	while (*s != '\0') { if (n != 1) { *d++ = *s; n--; } s++; }
	*d = '\0';
	return dlen + (s - src);
}
static size_t ref_strlcpy(char *dst, const char *src, size_t siz)
{
	char *d = dst; const char *s = src; size_t n = siz;
	if (n != 0) while (--n != 0) if ((*d++ = *s++) == '\0') break;
	if (n == 0) { if (siz != 0) *d = '\0'; while (*s++) ; }
	return s - src - 1;
}
"""
DRIVER = r"""
static const char *DST[] = {"", "ab", "abcdefg", "abcdefghijklmno"};
static const char *SRC[] = {"", "x", "hello", "0123456789abcdefghij"};
int main(void)
{
	int bad = 0;
	for (unsigned i = 0; i < 4; i++) for (unsigned j = 0; j < 4; j++) for (size_t siz = 0; siz <= 24; siz++) {
		char a[64], b[64]; size_t ra, rb;
		memset(a, 'Z', sizeof a); memset(b, 'Z', sizeof b);
		strcpy(a, DST[i]); strcpy(b, DST[i]);
		ra = shim_strlcat(a, SRC[j], siz); rb = ref_strlcat(b, SRC[j], siz);
		if (ra != rb || memcmp(a, b, sizeof a)) { printf("strlcat %u %u %zu\n", i, j, siz); bad++; }
		memset(a, 'Z', sizeof a); memset(b, 'Z', sizeof b);
		ra = shim_strlcpy(a, SRC[j], siz); rb = ref_strlcpy(b, SRC[j], siz);
		if (ra != rb || memcmp(a, b, sizeof a)) { printf("strlcpy %u %zu\n", j, siz); bad++; }
		memset(a, 'Z', sizeof a); memset(b, 'Z', sizeof b);
		strcpy(a, DST[i]); strcpy(b, DST[i]);
		shim_strncat(a, SRC[j], siz); strncat(b, SRC[j], siz);
		if (memcmp(a, b, sizeof a)) { printf("strncat %u %u %zu\n", i, j, siz); bad++; }
		memset(a, 'Z', sizeof a); memset(b, 'Z', sizeof b);
		strcpy(a, DST[i]); strcpy(b, DST[i]);
		shim_strcat(a, SRC[j]); strcat(b, SRC[j]);
		if (memcmp(a, b, sizeof a)) { printf("strcat %u %u\n", i, j); bad++; }
	}
	printf("BAD=%d\n", bad);
	return bad != 0;
}
"""
cc = shutil.which("clang-14") or shutil.which("clang") or shutil.which("gcc")
missing = [n for n in ("strcat", "strncat", "strlcat", "strlcpy") if n not in from_task.LIBC]
check("the table defines strcat, strncat, strlcat and strlcpy", not missing, missing)
body = "#include <stdio.h>\n#include <string.h>\n" + "".join(from_task.LIBC.get(n, "") for n in ("strcat", "strncat", "strlcat", "strlcpy")) \
    + REF + DRIVER
open(os.path.join(d, "t.c"), "w").write(body)
r = subprocess.run([cc, "-O0", "-Wall", "-Werror", "-o", os.path.join(d, "t"), os.path.join(d, "t.c")],
                   capture_output=True, text=True)
check("the four routines compile under -Wall -Werror", r.returncode == 0, r.stderr)
if r.returncode == 0:
    r = subprocess.run([os.path.join(d, "t")], capture_output=True, text=True)
    check("same results and same bytes as the references, 1,600 cases", r.returncode == 0 and "BAD=0" in r.stdout,
          r.stdout[-500:])
shutil.rmtree(d, ignore_errors=True)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
