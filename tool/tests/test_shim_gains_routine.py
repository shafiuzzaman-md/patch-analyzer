#!/usr/bin/env python3
"""A shim.h written before a routine joined from_task's table gains it.

A shim.h without strtoll leaves a call strtoll(cbuf, &endp, 10) running as a zero-returning stub that
leaves endp unset.

1. a stale shim gains the table's missing routines ahead of closure.h, and the module then runs shim_strtoll.
2. a second call changes nothing.
3. a routine the program defines itself is left out; one it carries under vp__own_ stays as it is.
4. a shim with no redirect, a complete shim and a target without a source are left alone.
5. synthesize() tops the shim up before anything else reads it.

Ends with ALL TESTS PASSED.
"""
import os, re, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, d) for d in ("common", "contract_synthesis")] + [SRC]
import from_task as FT                                                  # noqa: E402
import synthesize as SYN                                                # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name + ("" if ok else "\n        " + str(detail)[:400]))
    if not ok:
        fails.append(name)


LATER = ("strcat", "strlcat", "strlcpy", "strncat", "strtoll", "strtoul", "strtoull")
OLD = [n for n in sorted(FT.LIBC) if n not in LATER]
CLOSURE = '#include "closure.h"\n'


def shim(names, own=()):
    return (FT.shim_head() + "".join(f"#undef {n}\n#define {n} shim_{n}\n" for n in names) + "\n"
            + "".join(FT.LIBC[n] + "\n" for n in names)
            + "".join(f"#undef {n}\n#define {n} vp__own_{n}\n" for n in own) + CLOSURE + FT.SHIM_TAIL)


class Target:
    source = "task/repo-vul.tar.gz"

    def __init__(self, d):
        self.directory = d

    def path(self, f):
        return os.path.join(self.directory, f)

    @property
    def cflags(self):
        return [f"-I{self.directory}"]


MODULE = ('#include "shim.h"\n#line 1 "src/num.c"\n#include <stdlib.h>\n#include <string.h>\n%s'
          'long f(const char *s, long *used)\n{\n\tchar *endp = 0;\n\tlong long v = strtoll(s, &endp, 10);\n'
          '\t*used = endp - s;\n\treturn (long)v;\n}\n')
MAIN = ('#include <stdio.h>\nlong f(const char *s, long *used);\n'
        'int main(void) { long u = -1; long v = f("-123x", &u); printf("%ld %ld\\n", v, u); return 0; }\n')


def make(text, own_def=""):
    d = tempfile.mkdtemp(prefix="shim_gains_routine_")
    for name, body in (("shim.h", text), ("closure.h", "/* closure.h */\n"), ("vul.c", MODULE % own_def),
                       ("patched.c", MODULE % own_def), ("harness_reference.c", "int strtoll;\n")):
        with open(os.path.join(d, name), "w") as fh:
            fh.write(body)
    return Target(d)


def redirects(t):
    return set(re.findall(r"^#define (\w+) shim_\1$", open(t.path("shim.h")).read(), re.M))


def syntax(t):
    return subprocess.run(["clang-14", "-fsyntax-only", "-w", *t.cflags, t.path("vul.c")], capture_output=True, text=True)


# 1. the stale shim
t = make(shim(OLD))
got = SYN.top_up_shim(t)
text = open(t.path("shim.h")).read()
check("1a every missing routine is added", got == sorted(LATER) and redirects(t) == set(FT.LIBC), got)
check("1b the additions come before closure.h, inside the guard",
      text.count(CLOSURE) == 1 and text.index("#define strtoll shim_strtoll") < text.index(FT.LIBC["strtoll"])
      < text.index(CLOSURE) < text.index(FT.SHIM_TAIL) and text.endswith(FT.SHIM_TAIL))
check("1c the text before the additions is unchanged", text.startswith(shim(OLD).split(CLOSURE)[0]))
check("1d the module compiles", syntax(t).returncode == 0, syntax(t).stderr)
ll = subprocess.run(["clang-14", "-O0", "-S", "-emit-llvm", "-w", *t.cflags, t.path("vul.c"), "-o", "-"],
                    capture_output=True, text=True).stdout
check("1e the module calls shim_strtoll, not strtoll", "@shim_strtoll(" in ll and "@strtoll(" not in ll)
with open(t.path("main.c"), "w") as fh:
    fh.write(MAIN)
exe = t.path("run")
r = subprocess.run(["clang-14", "-O0", "-w", *t.cflags, t.path("vul.c"), t.path("main.c"), "-o", exe], capture_output=True, text=True)
out = subprocess.run([exe], capture_output=True, text=True).stdout.strip() if r.returncode == 0 else r.stderr
check("1f strtoll returns the value and sets endp", out == "-123 4", out)

# 2. idempotent
check("2 a second call changes nothing", SYN.top_up_shim(t) == [] and open(t.path("shim.h")).read() == text)

# 3. the program's own copies
own = "size_t strlcpy(char *d, const char *s, size_t n)\n{\n\t(void)s;\n\tif (n)\n\t\td[0] = 0;\n\treturn 0;\n}\n"
t = make(shim(OLD), own)
got = SYN.top_up_shim(t)
check("3a a routine the module defines itself is left out", got == sorted(set(LATER) - {"strlcpy"})
      and "strlcpy" not in redirects(t), got)
check("3b the module still compiles", syntax(t).returncode == 0, syntax(t).stderr)
t = make(shim(OLD, own=("strlcat",)))
got = SYN.top_up_shim(t)
text = open(t.path("shim.h")).read()
check("3c a routine carried under vp__own_ keeps its redirect", "strlcat" not in got and "strtoll" in got
      and "#define strlcat vp__own_strlcat\n" in text and "shim_strlcat" not in text, got)
t = make(shim([n for n in OLD if n != "strtol"], own=("strtol",)))
got = SYN.top_up_shim(t)
check("3d without shim_digit the routines that call it are not added",
      not set(got) & {"strtol", "strtoll", "strtoul", "strtoull"} and "strcat" in got, got)

# 4. left alone
for name, body in (("no redirect", FT.shim_head() + CLOSURE + FT.SHIM_TAIL), ("complete", shim(sorted(FT.LIBC))),
                   ("no closure line", shim(OLD).replace(CLOSURE, ""))):
    t = make(body)
    check(f"4 a shim with {name} is left alone", SYN.top_up_shim(t) == [] and open(t.path("shim.h")).read() == body)
t = make(shim(OLD))
t.source = ""
check("4 a target without a source is left alone", SYN.top_up_shim(t) == [] and redirects(t) == set(OLD))
t = make(shim(OLD))
os.remove(t.path("closure.h"))                     # the module does not compile before or after
before = open(t.path("shim.h")).read()
got = SYN.top_up_shim(t)
check("4 errors the module had before do not block the additions", got == sorted(LATER), got)

# 5. the call site
src = open(os.path.join(SRC, "contract_synthesis", "synthesize.py")).read()
body = src[src.index("\ndef synthesize(target, N, proposer"):]
check("5 synthesize() tops the shim up right after the guard",
      re.search(r"\n    guard_shim\(target\)\n    top_up_shim\(target\)\n    adir = agent_workdir", body) is not None)

print()
print("ALL TESTS PASSED" if not fails else f"{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
