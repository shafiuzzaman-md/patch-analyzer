"""test_replayed_leaf_redirect.py -- a replayed leaf keeps its reach: the redirect follows the call wherever it is.

Every replayed leaf is moved under stubs.RR_DEFINED so the harness stops redeclaring a name the program's headers
declare. Rewriting F's body alone would concretize two routine shapes: a leaf whose call site is one frame below F,
and a call through a bitcast. Both are built here from
real clang-14 output rather than hand-written IR, so a regression has to break the rewriter.

Pinned too: a callee the module DEFINES is redirected
in F alone, because every other caller must keep the real definition.
"""
import os
import re
import subprocess
import sys
import tempfile

SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(SRC, "common"))
import vp_layout as L                                                        # noqa: E402
os.environ.setdefault("VP_TARGET", "t")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import materialize, stubs                                                    # noqa: E402
import slice as vp_slice                                                     # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name + ("" if ok else "\n        " + str(detail)[:400]))
    if not ok:
        fails.append(name)


MOD = """
struct s { int i; int j; int len; char buf[16]; char t[4][4]; };
extern int undefined_offset(struct s *s);
extern int unproto();
int defined_cb(struct s *s) { return s->i; }
static int mid(struct s *s) { return undefined_offset(s) + s->j; }
static int other_def(struct s *s) { return defined_cb(s) + 1; }
char f_deep(struct s *s) { return s->buf[mid(s)]; }
char f_undef(struct s *s) { return s->buf[undefined_offset(s)]; }
char f_unproto(struct s *s) { return s->buf[unproto(s)]; }
char f_def(struct s *s) { return s->buf[defined_cb(s) + other_def(s)]; }
"""

d = tempfile.mkdtemp(prefix="vp_replayed_leaf_redirect_")
c = os.path.join(d, "m.c")
open(c, "w").write(MOD)
subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-O0", c, "-o", c[:-2] + ".ll"], check=True)
LL = open(c[:-2] + ".ll").read()


def calls_in(ll, fn):
    m = re.search(r"^define[^\n]*@" + re.escape(fn) + r"\(.*?^\}", ll, re.M | re.S)
    return [l.strip() for l in m.group(0).splitlines() if re.search(r"\b(?:call|invoke)\b", l)] if m else []


def names_called(ll, fn):
    out = set()
    for l in calls_in(ll, fn):
        out |= set(stubs._CALLEE.findall(l))
    return out


print("\n[0.] the fixture really does put a leaf one frame below F")

fns = materialize._functions(vp_slice.ssa_form(LL))
check("the module defines mid, so access_leaves recurses into it", "mid" in fns)
check("and does not define undefined_offset", "undefined_offset" not in fns)
check("mid, not f_deep, is what calls undefined_offset",
      "undefined_offset" in names_called(LL, "mid")
      and "undefined_offset" not in names_called(LL, "f_deep"),
      (names_called(LL, "mid"), names_called(LL, "f_deep")))

print("\n[1.] a leaf below F is redirected, which is the defect fixed here")

out = stubs.redirect_replayed(LL, "f_deep", ["undefined_offset"])
check("mid's call now goes to the redirect name",
      stubs.RR_DEFINED + "undefined_offset" in names_called(out, "mid"), calls_in(out, "mid"))
check("and no call anywhere still names the real symbol",
      not re.search(r"\b(?:call|invoke)\b[^@\n]*?@undefined_offset\b", out),
      [l for l in out.splitlines() if "@undefined_offset" in l and "call" in l])
check("the real name is not DEFINED by the rewrite either",
      not re.search(r"^define[^\n]*@undefined_offset\b", out, re.M))
check("its declaration is still there, untouched",
      re.search(r"^declare[^\n]*@undefined_offset\b", out, re.M) is not None)
check("a declare for the redirect name is emitted",
      re.search(r"^declare[^\n]*@" + stubs.RR_DEFINED + r"undefined_offset\b", out, re.M) is not None,
      [l for l in out.splitlines() if l.startswith("declare") and stubs.RR_DEFINED in l])

print("\n[2.] the call site in F's own body still works")

out1 = stubs.redirect_replayed(LL, "f_undef", ["undefined_offset"])
check("F's own call is redirected",
      stubs.RR_DEFINED + "undefined_offset" in names_called(out1, "f_undef"), calls_in(out1, "f_undef"))
check("and mid's is too, since nothing defines the callee",
      stubs.RR_DEFINED + "undefined_offset" in names_called(out1, "mid"), calls_in(out1, "mid"))

print("\n[3.] a call through a bitcast is reached")

check("clang emitted the unprototyped call through a bitcast, so the shape is real",
      any("bitcast" in l for l in calls_in(LL, "f_unproto")), calls_in(LL, "f_unproto"))
out2 = stubs.redirect_replayed(LL, "f_unproto", ["unproto"])
check("the bitcast call is redirected",
      stubs.RR_DEFINED + "unproto" in names_called(out2, "f_unproto"), calls_in(out2, "f_unproto"))
check("and no call still names the real symbol",
      not re.search(r"\b(?:call|invoke)\b[^@\n]*?@unproto\b", out2),
      [l for l in out2.splitlines() if "@unproto" in l and "call" in l])

print("\n[4.] the right narrowing is kept")

out3 = stubs.redirect_replayed(LL, "f_def", ["defined_cb"])
check("F's call to a callee the module DEFINES is redirected",
      stubs.RR_DEFINED + "defined_cb" in names_called(out3, "f_def"), calls_in(out3, "f_def"))
check("but another caller of it keeps the real definition, which is the point of the narrowing",
      "defined_cb" in names_called(out3, "other_def")
      and stubs.RR_DEFINED + "defined_cb" not in names_called(out3, "other_def"),
      calls_in(out3, "other_def"))
check("and the real definition is still in the module",
      re.search(r"^define[^\n]*@defined_cb\b", out3, re.M) is not None)

print("\n[5.] the rewritten module is still valid IR")

# the image ships the versioned names: opt-14, not opt
OPT = next((b for b in ("opt-14", "opt", "/usr/lib/llvm-14/bin/opt")
            if subprocess.run(["sh", "-c", "command -v " + b], capture_output=True).returncode == 0), None)
check("an llvm verifier is on PATH, so this section really runs", OPT is not None, OPT)
for tag, text in (("deep", out), ("F's own", out1), ("bitcast", out2), ("defined", out3)):
    pth = os.path.join(d, "o_%s.ll" % tag.replace("'", "").replace(" ", "_"))
    open(pth, "w").write(text)
    r = subprocess.run([OPT, "-passes=verify", "-disable-output", pth], capture_output=True, text=True)
    check("%s -verify accepts the %s rewrite" % (os.path.basename(OPT), tag),
          r.returncode == 0, r.stderr[:300])

print("\n[6.] it does not raise on the shapes it can be handed")

for name, args in (("no names", (LL, "f_deep", [])),
                   ("a name the module never mentions", (LL, "f_deep", ["nope_not_here"])),
                   ("a function that is not in the module", (LL, "no_such_fn", ["undefined_offset"])),
                   ("an empty module", ("", "f", ["x"]))):
    try:
        r = stubs.redirect_replayed(*args)
        ok, detail = isinstance(r, str), r[:80]
    except Exception as e:
        ok, detail = False, "%s: %s" % (type(e).__name__, e)
    check("redirect_replayed survives: " + name, ok, detail)
check("no names returns the module unchanged", stubs.redirect_replayed(LL, "f_deep", []) == LL)
# a function absent from the module must still redirect an undefined callee: the wide rewrite does not
# depend on finding F
r = stubs.redirect_replayed(LL, "no_such_fn", ["undefined_offset"])
check("an absent F still gets the module-wide redirect",
      stubs.RR_DEFINED + "undefined_offset" in names_called(r, "mid"), calls_in(r, "mid"))

print()
if fails:
    print("%d FAILURE(S): %s" % (len(fails), ", ".join(fails)))
    sys.exit(1)
print("ALL TESTS PASSED")
