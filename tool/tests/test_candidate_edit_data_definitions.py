"""test_candidate_edit_data_definitions.py -- the candidate-side edit takes the recorded data definitions from the draft.

C1 refuses a reply that does not reproduce a recorded
array's initializer exactly. restore_recorded puts the draft's text back, by name, for each file-scope static data
definition with a brace initializer that both texts define; nothing else of the reply changes, so an edit outside
the candidate's own part still fails. Ends with ALL TESTS PASSED."""
import os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
import own_edit                                                                   # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


DRAFT = '''/* vp_own_extent 7 */
#include <string.h>
#define VP_ROW(x) \\
    { x, 0 }
static const unsigned char vp_r1_bytes[8] = {
    0x01, 0x02, 0x03, 0x04,   /* a ; and a } in a comment */
    0x05, 0x06, 0x07, 0x08};
static const unsigned char vp_rr_b3_0[] = {0x04, 0x00, 0x00, 0x00, 0xbe, 0xbe, 0xbe, 0xbe};
static const unsigned short vp_ro_dr[4] = {1, 2, 3, 4};
static union { struct _ROWS v; unsigned char b[8]; } vp_u4 = {.b = {0x00, 0x01, 0x02, 0x03}};
static unsigned char vp_ro_x7[4] __attribute__((aligned(16))) = {0x63, 0x00, 0x00, 0x7f};
static const char *vp_names[2] = {"a;{", "b}"};
static int vp_ro_on = 1;
static unsigned char vp_imp[5];
static int vp_ro_differs(int c, unsigned k)
{
    int t[2] = {1, 2};
    return t[c & 1] != (int)k;
}
void vp_harness_setup(void)
{
    memcpy(vp_obj, vp_r1_bytes, 7);
}
'''
SHORT = (DRAFT.replace("0x05, 0x06, 0x07, 0x08}", "0x05, 0x06, 0x08}")
         .replace("{0x04, 0x00, 0x00, 0x00, 0xbe, 0xbe, 0xbe, 0xbe}", "{0}")
         .replace("{1, 2, 3, 4}", "{1, 2,\n    3, 4}")
         .replace("{.b = {0x00, 0x01, 0x02, 0x03}}", "{.b = {0x00, 0x01, 0x03}}")
         .replace("{0x63, 0x00, 0x00, 0x7f}", "{0x63 /* ... */}")
         .replace('{"a;{", "b}"}', '{"a;{"}'))


def locked(draft, agent):
    return own_edit.static_check(draft, agent, [], {}, False, tempfile.mkdtemp())[0]


print("the definitions found")
d = own_edit.data_defs(DRAFT)
check("the six brace-initialized static definitions, by name",
      sorted(d) == ["vp_names", "vp_r1_bytes", "vp_ro_dr", "vp_ro_x7", "vp_rr_b3_0", "vp_u4"], sorted(d))
check("a definition spans its lines to the closing semicolon",
      DRAFT[slice(*d["vp_r1_bytes"])].startswith("static const unsigned char vp_r1_bytes[8]")
      and DRAFT[slice(*d["vp_r1_bytes"])].endswith("0x08};"))
check("no scalar, no uninitialized array, no function's local array",
      not {"vp_ro_on", "vp_imp", "t", "vp_ro_differs"} & set(d))

print("a reply that shortens or re-wraps recorded arrays")
check("the unrestored reply fails the lock (the defect's input)", any("differs from the draft" in f for f in locked(DRAFT, SHORT)))
r, names = own_edit.restore_recorded(DRAFT, SHORT)
check("every changed definition is put back", names == sorted(d), names)
check("the restored reply is the draft", r == DRAFT)
check("and passes the lock", locked(DRAFT, r) == [], locked(DRAFT, r))
check("restoring again changes nothing", own_edit.restore_recorded(DRAFT, r) == (r, []))
check("the draft itself is untouched", own_edit.restore_recorded(DRAFT, DRAFT) == (DRAFT, []))

print("the lock is unchanged")
e = SHORT.replace("memcpy(vp_obj, vp_r1_bytes, 7);", "memcpy(vp_obj, vp_r1_bytes, 6);")
r, _ = own_edit.restore_recorded(DRAFT, e)
check("an edit of vp_harness_setup still fails", any("differs from the draft" in f for f in locked(DRAFT, r)))
e = DRAFT.replace("static int vp_ro_on = 1;", "static int vp_ro_on = 0;")
r, names = own_edit.restore_recorded(DRAFT, e)
check("a scalar is not restored, and its edit fails", names == [] and any("differs from the draft" in f for f in locked(DRAFT, r)))
e = DRAFT.replace("static const unsigned short vp_ro_dr[4] = {1, 2, 3, 4};\n", "")
r, names = own_edit.restore_recorded(DRAFT, e)
check("an omitted definition is not put back, and fails", names == [] and r == e and locked(DRAFT, r) != [])
e = DRAFT.replace("static int vp_ro_on = 1;", "static int vp_ro_on = 1;\nstatic const int vp_mine[2] = {7, 8};")
r, names = own_edit.restore_recorded(DRAFT, e)
check("a definition the reply adds is left, and fails", names == [] and "vp_mine[2] = {7, 8}" in r and locked(DRAFT, r) != [])
e = SHORT.replace("    return t[c & 1] != (int)k;", "    return 0;")
r, _ = own_edit.restore_recorded(DRAFT, e)
check("an edit of a locked function still fails", any("differs from the draft" in f for f in locked(DRAFT, r)))

print("the prompt says so")
src = open(os.path.join(SRC, "differential_analysis", "own_edit.py")).read()
check("the lock list names the restoring", "is put back from the draft, by its name" in src)
check("validate_edit restores before static_check",
      src.index("agent, restored = restore_recorded(d_alone, agent)") < src.index("fails, adds = static_check(d_alone, agent,"))

print("ALL TESTS PASSED" if not fails else f"FAILED: {fails}")
sys.exit(1 if fails else 0)
