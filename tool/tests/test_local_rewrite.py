#!/usr/bin/env python3
"""The stack-local rewrite: a local of the function under test takes the engine's object
from vp_sink_local(), in every version file alike, with no line moved. The expected text
is hand-written; anything the rewrite
cannot keep exact is refused, and then no file is written. A version rewritten before is
read back as it stands, so the vulnerable module can go first and each candidate as it comes.
"""
import os, shutil, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import local_rewrite as R                                                         # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


def refused(text, fn="coolkey_rsa_op", name="buf", **kw):
    try:
        R.rewrite(text, fn, name, **kw)
    except R.Refused as e:
        return str(e)
    return None


# excerpt of card-coolkey.c, its shape kept
COOLKEY = """#define MAX_COMPUTE_BUF 200
static int
coolkey_rsa_op(sc_card_t *card, const u8 * data, size_t datalen, u8 * out, size_t max_out_len)
{
	int r;
	u8 buf[MAX_COMPUTE_BUF + 2];
	u8 *buf_out;
	/* buf is the card's answer */
	params.buf = "buf";
	memcpy(buf, data, datalen);
	buf_out = &buf[0];
	r = card->ops->buf(sizeof(buf));
	return r;
}
"""
HAND = ("\tvoid *vp_sink_local(void); u8 (*const ext_local_buf)[MAX_COMPUTE_BUF + 2] = "
        "(u8 (*)[MAX_COMPUTE_BUF + 2])vp_sink_local();")

print("[the rewrite, as written by hand]")
new, rec = R.rewrite(COOLKEY, "coolkey_rsa_op", "buf")
lines = new.split("\n")
check("the declaration line takes vp_sink_local(), as by hand", lines[5] == HAND, lines[5])
check("no line moves", len(lines) == len(COOLKEY.split("\n")))
check("bare uses read through the pointer", lines[9] == "\tmemcpy((*ext_local_buf), data, datalen);"
      and lines[10] == "\tbuf_out = &(*ext_local_buf)[0];" and lines[11].endswith("buf(sizeof((*ext_local_buf)));"),
      "\n".join(lines[9:12]))
check("members, comments and strings are left alone",
      lines[8] == '\tparams.buf = "buf";' and lines[7] == "\t/* buf is the card's answer */"
      and "->buf(" in lines[11], "\n".join(lines[7:12]))
check("and every other line is as it was",
      [l for i, l in enumerate(lines) if i not in (5, 9, 10, 11)]
      == [l for i, l in enumerate(COOLKEY.split("\n")) if i not in (5, 9, 10, 11)])
check("the record names the line and the uses", rec == {"line": 6, "declaration": "u8 buf[MAX_COMPUTE_BUF + 2];",
                                                        "uses": 3}, str(rec))
check("a function that declares no such local is left as it is",
      R.rewrite(COOLKEY, "coolkey_rsa_op", "other") == (COOLKEY, None))

print("\n[what the rewrite cannot keep exact is refused]")
check("an initializer", refused(COOLKEY.replace("u8 buf[MAX_COMPUTE_BUF + 2];", "u8 buf[4] = {0};")))
check("an initializer among other declarators",
      refused(COOLKEY.replace("u8 buf[MAX_COMPUTE_BUF + 2];", "u8 x[2], buf[4] = {0};")))
check("a static local", refused(COOLKEY.replace("\tu8 buf[", "\tstatic u8 buf[")))
check("a shadowing declaration in an inner block",
      refused(COOLKEY.replace("\tbuf_out = &buf[0];", "\t{ char buf[3]; buf_out = buf; }")))
check("a macro that names it", refused("#define FILL() memset(buf, 0, 4)\n" + COOLKEY))
check("a function that calls itself is taken with an object for each activation",
      "vp_sink_local_push()" in R.rewrite(COOLKEY.replace("\treturn r;", "\treturn coolkey_rsa_op(card, 0, 0, 0, 0);"),
                                          "coolkey_rsa_op", "buf")[0])
check("unless the harness keeps it from recursing",
      refused(COOLKEY.replace("\treturn r;", "\treturn coolkey_rsa_op(card, 0, 0, 0, 0);"), recursive=True) is None)
check("a use in a preprocessor line", refused(COOLKEY.replace("\treturn r;", "#if sizeof_buf\n\treturn r;")) is None
      and refused(COOLKEY.replace("\treturn r;", "#ifdef buf\n#endif\n\treturn r;")))
why = refused(COOLKEY.replace("u8 buf[MAX_COMPUTE_BUF + 2];", "struct sc_path\tbuf = {0};"))
check("a local that is not declared alone, naming its declaration and the forms taken", why and "line 6" in why
      and "'struct sc_path buf = {0};'" in why and "`T buf[N];` or `T buf;`" in why, str(why))

print("\n[a version rewritten before is read back as it stands]")
again, rec2 = R.rewrite(new, "coolkey_rsa_op", "buf")
check("the text is left as it is", again == new)
check("and the record names the same declaration", rec2 == dict(rec, uses=0), str(rec2))
rec_c = COOLKEY.replace("\treturn r;", "\treturn coolkey_rsa_op(card, 0, 0, 0, 0);")
took = R.rewrite(rec_c, "coolkey_rsa_op", "buf", recursive=True)[0]
check("its recursion was decided when it was rewritten, and is not refused again",
      R.rewrite(took, "coolkey_rsa_op", "buf")[0] == took)

print("\n[every version file alike, or none]")
tmp = tempfile.mkdtemp(prefix="vp_test_local_rewrite_")
def target(**files):
    d = tempfile.mkdtemp(dir=tmp)
    for n, t in files.items():
        with open(os.path.join(d, n), "w") as fh:
            fh.write(t)
    return d
removed = COOLKEY.replace("\tu8 buf[MAX_COMPUTE_BUF + 2];\n", "\tu8 *b2;\n").replace("buf,", "b2,") \
                 .replace("&buf[0]", "b2").replace("sizeof(buf)", "4")
d = target(**{"vul.c": COOLKEY, "patched.c": COOLKEY, "noop.c": COOLKEY, "cand.c": removed,
              "harness_reference.c": "int buf;\n"})
got = R.rewrite_versions(d, "coolkey_rsa_op", "buf")
check("each version that declares it is rewritten", all(got[f] for f in ("vul.c", "patched.c", "noop.c")), str(got))
check("a candidate that removed the local is left as it is",
      got["cand.c"] is None and open(os.path.join(d, "cand.c")).read() == removed)
check("and the harness is never touched", "harness_reference.c" not in got
      and open(os.path.join(d, "harness_reference.c")).read() == "int buf;\n")
check("the versions are the same text after it as before",
      open(os.path.join(d, "vul.c")).read() == open(os.path.join(d, "patched.c")).read() == R.rewrite(COOLKEY, "coolkey_rsa_op", "buf")[0])
grown = COOLKEY.replace("MAX_COMPUTE_BUF + 2]", "MAX_COMPUTE_BUF + 4]")
d = target(**{"vul.c": COOLKEY, "patched.c": grown})
try:
    R.rewrite_versions(d, "coolkey_rsa_op", "buf"); why = None
except R.Refused as e:
    why = str(e)
check("a version that declares it with other dimensions keeps them", why is None
      and "(*const ext_local_buf)[MAX_COMPUTE_BUF + 4]" in open(os.path.join(d, "patched.c")).read(), str(why))
d = target(**{"vul.c": COOLKEY, "patched.c": COOLKEY.replace("u8 buf[", "char buf[")})
try:
    R.rewrite_versions(d, "coolkey_rsa_op", "buf"); why = None
except R.Refused as e:
    why = str(e)
check("a version that declares it with another element type is refused", why and "patched.c" in why, str(why))
check("and nothing is written", open(os.path.join(d, "vul.c")).read() == COOLKEY)
d = target(**{"vul.c": COOLKEY.replace("u8 buf[", "u8 other["), "patched.c": COOLKEY})
try:
    R.rewrite_versions(d, "coolkey_rsa_op", "buf"); why = None
except R.Refused as e:
    why = str(e)
check("a vulnerable module without the local is refused", why and "vul.c" in why, str(why))

print("\n[the vulnerable module alone, then each candidate as it comes]")
d = target(**{"vul.c": COOLKEY, "noop.c": COOLKEY, "patched.c": grown})
check("no local is taken before the rewrite", R.taken(d, "coolkey_rsa_op") is None)
got = R.rewrite_versions(d, "coolkey_rsa_op", "buf", only=())
check("with nothing named, only the vulnerable module is rewritten", list(got) == ["vul.c"]
      and open(os.path.join(d, "noop.c")).read() == COOLKEY and open(os.path.join(d, "patched.c")).read() == grown,
      str(got))
check("and the local it takes is read back from it", R.taken(d, "coolkey_rsa_op") == "buf")
vul_m = os.path.getmtime(os.path.join(d, "vul.c"))
got = R.rewrite_versions(d, "coolkey_rsa_op", "buf", only=["noop.c"])
check("a candidate named is rewritten as the vulnerable module was",
      open(os.path.join(d, "noop.c")).read() == open(os.path.join(d, "vul.c")).read() and got["noop.c"], str(got))
check("and the vulnerable module, already rewritten, is not written again",
      os.path.getmtime(os.path.join(d, "vul.c")) == vul_m)
try:
    R.rewrite_versions(d, "coolkey_rsa_op", "buf", only=["patched.c"]); why = None
except R.Refused as e:
    why = str(e)
check("a candidate that declares it with other dimensions is taken with its own",
      why is None and open(os.path.join(d, "patched.c")).read() == R.rewrite(grown, "coolkey_rsa_op", "buf")[0], str(why))
check("and the resize is found", R.resized(open(os.path.join(d, "vul.c")).read(), open(os.path.join(d, "patched.c")).read())
      == ("buf", "[MAX_COMPUTE_BUF + 2]", "[MAX_COMPUTE_BUF + 4]"))
hand = R.rewrite(grown, "coolkey_rsa_op", "buf")[0]
with open(os.path.join(d, "hand.c"), "w") as fh:
    fh.write(hand)
got = R.rewrite_versions(d, "coolkey_rsa_op", "buf", only=["hand.c"])
check("one rewritten before, at a size of its own, stands as whoever rewrote it left it",
      got["hand.c"] and open(os.path.join(d, "hand.c")).read() == hand, str(got))
check("a target with no module takes no local", R.taken(os.path.join(tmp, "none"), "coolkey_rsa_op") is None)
d = target(**{"vul.c": "int oobw(unsigned char *p, size_t n) { return p[n - 1]; }\n"})
check("nor one whose function the rewrite cannot read (oobw's, on one line)", R.taken(d, "oobw") is None)
check("undo restores the program's local and its uses", R.undo(new) == (COOLKEY, ["buf"]),
      str(R.undo(new)[1]))
old_form = ("void *vp_sink_local(void); void h_local_size(unsigned long); double\nf(void)\n{\n"
            "  char (*const ext_local_buf)[8] = (char (*)[8])vp_sink_local(); h_local_size(sizeof *ext_local_buf);\n"
            "  return (*ext_local_buf)[0];\n}\n")
check("and the form an earlier rewrite left", R.undo(old_form)[0] ==
      "double\nf(void)\n{\n  char buf[8]; \n  return buf[0];\n}\n", repr(R.undo(old_form)[0]))
# a candidate that declares the engine's local with another size is found, in each rewritten form
# (DBL_DIG * 4 + 10 -> + 20, the earlier form with h_local_size; 64 -> 65)
v19 = "  char (*const ext_local_buf)[DBL_DIG * 4 + 10] = (char (*)[DBL_DIG * 4 + 10])vp_sink_local(); h_local_size(sizeof *ext_local_buf);\n"
c19 = v19.replace("+ 10", "+ 20")
check("a resized local is found", R.resized(v19, c19) == ("buf", "[DBL_DIG * 4 + 10]", "[DBL_DIG * 4 + 20]"),
      repr(R.resized(v19, c19)))
v56 = "    char (*const ext_local_buf)[64] = (ext_local_size(sizeof(char[64])), (char (*)[64])vp_sink_local());\n"
check("and in the ext_local_size form", R.resized(v56, v56.replace("64", "65")) == ("buf", "[64]", "[65]"))
check("the same declaration is no resize", R.resized(v19, v19) is None)
import classify as CL
vv = CL.Verdict(CL.STILL_CRASHES, CL.EXHAUSTIVE)
fb = CL.local_resized(vv, ("buf", "[64]", "[65]"))
check("a resized local turns the verdict into LOCAL_OBJECT_RESIZED",
      isinstance(fb, CL.Feedback) and fb.signal == "LOCAL_OBJECT_RESIZED", repr(fb))
check("no resize leaves the verdict", CL.local_resized(vv, None) is vv)
shutil.rmtree(tmp, ignore_errors=True)

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
