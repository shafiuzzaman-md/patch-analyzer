#!/usr/bin/env python3
"""The report's column is read on the module's line as local_rewrite left it (`blcount[bitlen
[bits]]++` at column 24, written `(*ext_local_blcount)[bitlen[bits]]++`), so the slice takes the access to the
local and not the load of its index. The slice part needs clang-14 and opt-14. Ends with ALL TESTS PASSED."""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import local_rewrite as R                                                         # noqa: E402
import slice as SL                                                                # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


# The local declared among other declarators, the faulting statement indexed by an argument
PROGRAM = """#define MAX_BIT_LENGTH 15
int
create_lengths(unsigned numcodes, const unsigned *bitlen)
{
	unsigned int tree1d[4], blcount[MAX_BIT_LENGTH], nextcode[MAX_BIT_LENGTH + 1];
	unsigned bits;

	for (bits = 0; bits < numcodes; bits++)
		blcount[bitlen[bits]]++;
	nextcode[0] = blcount[0] + blcount[bitlen[0]];
	return (int)(nextcode[0] + tree1d[0]);
}
"""
HEAD = '/* vulnerable */\n#line 1 "lib/misc/upng-gzip.c"\n'
new, rec = R.rewrite(PROGRAM, "create_lengths", "blcount")
tmp = tempfile.mkdtemp(prefix="vp_report_column_after_rewrite_")
plain, taken = os.path.join(tmp, "plain.c"), os.path.join(tmp, "vul.c")
for p, t in ((plain, PROGRAM), (taken, new)):
    with open(p, "w") as fh:
        fh.write(HEAD + t)
STMT = "\t\tblcount[bitlen[bits]]++;"
col = STMT.index("++") + 1

print("[the column on the rewritten line]")
check("the rewrite wrote the faulting statement", "\t\t(*ext_local_blcount)[bitlen[bits]]++;" in new, new)
got = R.module_column(taken, 9, col)
check("the report's column of `++` is the column of `++` on the module's line",
      got == "\t\t(*ext_local_blcount)[bitlen[bits]]++;".index("++") + 1 == col + 13, (col, got))
check("a column before the use does not move", R.module_column(taken, 9, 2) == 2)
check("the use's own column is the name's inside the parentheses", R.module_column(taken, 9, 3) == 3 + 12,
      R.module_column(taken, 9, 3))
L10 = "\tnextcode[0] = blcount[0] + blcount[bitlen[0]];"
c2 = L10.rindex("bitlen") + 1
check("a column after two uses moves by both", R.module_column(taken, 10, c2) == c2 + 26, R.module_column(taken, 10, c2))
check("a line the rewrite left alone keeps its column", R.module_column(taken, 11, 9) == 9)
check("a module never rewritten keeps its column", R.module_column(plain, 9, col) == col)
check("no column, no line, no module", R.module_column(taken, 9, None) is None and R.module_column(taken, None, 5) == 5
      and R.module_column(os.path.join(tmp, "absent.c"), 9, col) == col)

print("\n[the access the slice takes]")
if not (shutil.which("clang-14") and shutil.which("opt-14")):
    print("  skipped: no clang-14/opt-14 here")
else:
    ll = os.path.join(tmp, "vul.ll")
    r = subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-Wno-everything", taken, "-o", ll],
                       capture_output=True, text=True)
    check("the rewritten module compiles", r.returncode == 0, r.stderr[-300:])
    text = open(ll).read()
    report = f"READ of size 4 at 0x7ffd thread T0\n    #0 0x4f1a2b in create_lengths /src/lib/misc/upng-gzip.c:9:{col}\n"
    rc = SL.report_column(report, "create_lengths", 9)
    check("the report gives the program's column", rc == col, rc)
    names = ["numcodes", "bitlen"]
    org = lambda sl: ((sl or {}).get("sink") or {}).get("origin") or {}
    was = SL.analyse(text, "create_lengths", SL.at(9, rc, 4), False, names)
    now = SL.analyse(text, "create_lengths", SL.at(9, R.module_column(taken, 9, rc), 4), False, names)
    check("at the program's column the slice reads the index (the defect)",
          org(was).get("kind") == "param", str(org(was)))
    check("at the module's column it reads the local, taken from vp_sink_local()",
          org(now) == {"kind": "call", "callee": "vp_sink_local"}, str(org(now)))

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
