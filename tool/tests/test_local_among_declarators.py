#!/usr/bin/env python3
"""A local declared among other declarators takes the engine's object, the
rewrite is undone exactly, and a version that declares it with other dimensions keeps them."""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import local_rewrite as R                                                         # noqa: E402
import blind                                                                      # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


def refused(text, fn="create_lengths", name="blcount", **kw):
    try:
        R.rewrite(text, fn, name, **kw)
    except R.Refused as e:
        return str(e)
    return None


# excerpt of upng-gzip.c, its shape kept
PRE = """#define MAX_SYMBOLS 288
#define MAX_BIT_LENGTH 15
#define NUM_DEFLATE_CODE_SYMBOLS 288
#include <string.h>
int
create_lengths(unsigned numcodes, const unsigned *bitlen)
{
"""
POST = """
	memset(blcount, 0, sizeof(blcount));
	memset(nextcode, 0, sizeof(nextcode));
	/* blcount counts the lengths */
	for (bits = 0; bits < numcodes; bits++)
		blcount[bitlen[bits]]++;
	tree1d[0] = nextcode[0] + blcount[0];
	return (int)tree1d[0];
}
"""
VUL = PRE + """	unsigned int tree1d[MAX_SYMBOLS], blcount[MAX_BIT_LENGTH],
		     nextcode[MAX_BIT_LENGTH + 1];
	unsigned int bits;
""" + POST
PATCHED = PRE + """	unsigned int tree1d[NUM_DEFLATE_CODE_SYMBOLS], /* sized to worst */
		     blcount[NUM_DEFLATE_CODE_SYMBOLS], /* sized to worst */
		     nextcode[MAX_BIT_LENGTH + 1], bits;
""" + POST
GEMINI = VUL.replace("blcount[MAX_BIT_LENGTH],", "blcount[MAX_BIT_LENGTH + 1],")

print("[the declarator among others is rewritten in place]")
new, rec = R.rewrite(VUL, "create_lengths", "blcount")
lines = new.split("\n")
check("the declarator takes the engine's object, the prototype before the type",
      lines[7] == "\tvoid *vp_sink_local(void); unsigned int tree1d[MAX_SYMBOLS], (*const ext_local_blcount)"
                  "[MAX_BIT_LENGTH] = (unsigned int (*)[MAX_BIT_LENGTH])vp_sink_local(),", lines[7])
check("each use reads it there", lines[11] == "\tmemset((*ext_local_blcount), 0, sizeof((*ext_local_blcount)));"
      and lines[15] == "\t\t(*ext_local_blcount)[bitlen[bits]]++;" and "(*ext_local_blcount)[0]" in lines[16], "\n".join(lines[11:17]))
check("comments are left alone", lines[13] == "\t/* blcount counts the lengths */")
check("no line moves, and the others are as they were", new.count("\n") == VUL.count("\n")
      and [l for i, l in enumerate(lines) if i not in (7, 11, 15, 16)]
      == [l for i, l in enumerate(VUL.split("\n")) if i not in (7, 11, 15, 16)])
check("the record names the line, the declaration and the uses",
      rec == {"line": 8, "declaration": "unsigned int blcount[MAX_BIT_LENGTH];", "uses": 3}, str(rec))
check("undo restores the program's text exactly", R.undo(new) == (VUL, ["blcount"]), repr(R.undo(new)[0][:400]))
check("and blind's reading of the module does", blind._unrewrite(new) == VUL)
again, rec2 = R.rewrite(new, "create_lengths", "blcount")
check("rewritten before, it is read back as it stands", again == new and rec2 == dict(rec, uses=0), str(rec2))

print("\n[the type on an earlier line, comments between the declarators]")
pnew, prec = R.rewrite(PATCHED, "create_lengths", "blcount")
pl = pnew.split("\n")
check("the prototype goes before the type, the declarator stays on its line",
      pl[7].startswith("\tvoid *vp_sink_local(void); unsigned int tree1d[NUM_DEFLATE_CODE_SYMBOLS], /* sized")
      and pl[8] == "\t\t     (*const ext_local_blcount)[NUM_DEFLATE_CODE_SYMBOLS] = (unsigned int (*)"
                   "[NUM_DEFLATE_CODE_SYMBOLS])vp_sink_local(), /* sized to worst */", "\n".join(pl[7:9]))
check("the record names the declarator's line", prec and prec["line"] == 9
      and prec["declaration"] == "unsigned int blcount[NUM_DEFLATE_CODE_SYMBOLS];", str(prec))
check("and undo is exact", R.undo(pnew)[0] == PATCHED)

print("\n[first, last, and named by a later declarator]")
first = VUL.replace("tree1d[MAX_SYMBOLS], blcount[MAX_BIT_LENGTH],", "blcount[MAX_BIT_LENGTH], tree1d[MAX_SYMBOLS],")
fnew = R.rewrite(first, "create_lengths", "blcount")[0]
check("declared first", "\tvoid *vp_sink_local(void); unsigned int (*const ext_local_blcount)[MAX_BIT_LENGTH] = "
      "(unsigned int (*)[MAX_BIT_LENGTH])vp_sink_local(), tree1d[MAX_SYMBOLS]," in fnew and R.undo(fnew)[0] == first)
last = VUL.replace("blcount[MAX_BIT_LENGTH],\n\t\t     nextcode[MAX_BIT_LENGTH + 1];",
                   "nextcode[MAX_BIT_LENGTH + 1],\n\t\t     blcount[MAX_BIT_LENGTH];")
lnew = R.rewrite(last, "create_lengths", "blcount")[0]
check("declared last", "\t\t     (*const ext_local_blcount)[MAX_BIT_LENGTH] = (unsigned int (*)[MAX_BIT_LENGTH])"
      "vp_sink_local();" in lnew and R.undo(lnew)[0] == last)
later = VUL.replace("nextcode[MAX_BIT_LENGTH + 1];", "nextcode[MAX_BIT_LENGTH + 1], *p = blcount;")
tnew, trec = R.rewrite(later, "create_lengths", "blcount")
check("a later declarator's initializer reads it there", "*p = (*ext_local_blcount);" in tnew and trec["uses"] == 4
      and R.undo(tnew)[0] == later, str(trec))

print("\n[what the rewrite cannot keep exact is refused]")
why = refused(VUL.replace("blcount[MAX_BIT_LENGTH],", "blcount[MAX_BIT_LENGTH] = {0},"))
check("an initializer, naming the line and the form taken", why and "line 8" in why and "`blcount[N]`" in why, str(why))
check("a pointer declarator", refused(VUL.replace("blcount[MAX_BIT_LENGTH],", "*blcount[MAX_BIT_LENGTH],")))
check("a static local", "not an automatic local" in str(refused(VUL.replace("\tunsigned int tree1d", "\tstatic int tree1d"))))
check("a second declaration of the name", refused(VUL.replace("\tunsigned int bits;", "\tunsigned int bits; { char blcount[3]; }")))
check("declared alone, an initializer is refused as before", refused(VUL.replace(
    "\tunsigned int tree1d[MAX_SYMBOLS], blcount[MAX_BIT_LENGTH],\n\t\t     nextcode", "\tunsigned int blcount[4] = {0};\n\tunsigned int tree1d[2], nextcode")))
check("a use that is no declaration is not read as one",
      R.rewrite(VUL.replace("blcount", "other"), "create_lengths", "blcount") == (VUL.replace("blcount", "other"), None))

print("\n[each version with its own dimensions]")
tmp = tempfile.mkdtemp(prefix="vp_test_local_among_declarators_")
for n, t in (("vul.c", VUL), ("patched.c", PATCHED), ("gemini.c", GEMINI), ("noop.c", VUL)):
    with open(os.path.join(tmp, n), "w") as fh:
        fh.write(t)
got = R.rewrite_versions(tmp, "create_lengths", "blcount", only=())
check("the vulnerable module first, and the local read back", list(got) == ["vul.c"] and R.taken(tmp, "create_lengths") == "blcount", str(got))
got = R.rewrite_versions(tmp, "create_lengths", "blcount", only=["patched.c", "gemini.c", "noop.c"])
rd = lambda n: open(os.path.join(tmp, n)).read()
check("a version with other dimensions keeps them", got["patched.c"] and rd("patched.c") == pnew
      and "(*const ext_local_blcount)[MAX_BIT_LENGTH + 1]" in rd("gemini.c"), str(got))
check("the no-op is rewritten as the vulnerable module was", rd("noop.c") == rd("vul.c") == new)
check("the resize is found", R.resized(rd("vul.c"), rd("gemini.c")) == ("blcount", "[MAX_BIT_LENGTH]", "[MAX_BIT_LENGTH + 1]")
      and R.resized(rd("vul.c"), rd("noop.c")) is None, str(R.resized(rd("vul.c"), rd("gemini.c"))))
with open(os.path.join(tmp, "other.c"), "w") as fh:
    fh.write(VUL.replace("unsigned int tree1d", "unsigned long tree1d"))
try:
    R.rewrite_versions(tmp, "create_lengths", "blcount", only=["other.c"]); why = None
except R.Refused as e:
    why = str(e)
check("another element type is refused, naming both declarations",
      why and "'unsigned long blcount[MAX_BIT_LENGTH];'" in why and "'unsigned int blcount[MAX_BIT_LENGTH];'" in why, str(why))

cc = shutil.which("clang") or shutil.which("cc")
if cc:
    print("\n[the rewritten text is C]")
    for n, t in (("vul", new), ("patched", pnew), ("first", fnew), ("last", lnew), ("later", tnew)):
        p = os.path.join(tmp, f"syntax_{n}.c")
        with open(p, "w") as fh:
            fh.write(t)
        r = subprocess.run([cc, "-fsyntax-only", "-Wall", "-Werror=implicit-function-declaration", p],
                           capture_output=True, text=True)
        check(f"{n} compiles", r.returncode == 0, r.stderr[:300])
shutil.rmtree(tmp, ignore_errors=True)

print(f"\n{len(fails)} FAIL" + ("" if fails else ", ALL TESTS PASSED"))
sys.exit(1 if fails else 0)
