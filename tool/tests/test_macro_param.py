#!/usr/bin/env python3
"""A #define is refused only where its expansion would name the local. A function-like macro whose
parameter is the local's name names the parameter (IS_UTF8(str) beside the local str), so the
rewrite proceeds and a call IS_UTF8(str) in the function is rewritten at the call site like any use.
An object-like macro naming the local, a function-like one naming it outside its parameters, and one
that names it on a continuation line are still refused."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import local_rewrite as R                                                         # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


def refused(text, fn="coolkey_rsa_op", name="buf"):
    try:
        R.rewrite(text, fn, name)
    except R.Refused as e:
        return str(e)
    return None


# the shape of test_local_rewrite.py's excerpt, with a call of the macro on the local
COOLKEY = """static int
coolkey_rsa_op(sc_card_t *card, const u8 * data, size_t datalen, u8 * out, size_t max_out_len)
{
	int r;
	u8 buf[MAX_COMPUTE_BUF + 2];
	memcpy(buf, data, datalen);
	if (IS_UTF8(buf))
		return 1;
	return r;
}
"""
MSG = "a macro names buf, and its expansion would not be rewritten"

print("[a function-like macro whose parameter is the local's name]")
new, rec = R.rewrite('#define IS_UTF8(buf) (!strcmp((char *)(buf), "\\xef\\xbb\\xbf"))\n' + COOLKEY,
                     "coolkey_rsa_op", "buf")
plain, prec = R.rewrite(COOLKEY, "coolkey_rsa_op", "buf")
check("is not refused, and the function is rewritten as without the macro",
      new.split("\n")[1:] == plain.split("\n") and rec["uses"] == prec["uses"] == 2, new)
check("the macro line itself is left as it was", new.split("\n")[0].startswith("#define IS_UTF8(buf) "))
check("the call on the local is rewritten at the call site",
      "\tif (IS_UTF8((*ext_local_buf)))" in new.split("\n"), new)
check("the parameter may stand among others",
      refused("#define CHK(a, buf, c) ((a) + (buf) + (c))\n" + COOLKEY) is None)

print("\n[what would name the local in an expansion is still refused]")
check("an object-like macro", refused("#define LEN strlen(buf)\n" + COOLKEY) == f"line 1: {MSG}")
check("an object-like macro written with a space before its parenthesis",
      refused("#define LEN (strlen(buf))\n" + COOLKEY) == f"line 1: {MSG}")
check("a function-like macro that names it outside its parameters",
      refused("#define FILL(x) memset(buf, 0, x)\n" + COOLKEY) == f"line 1: {MSG}")
check("one that names it on a continuation line",
      refused("#define FILL(x) \\\n\tmemset(buf, 0, x)\n" + COOLKEY) == f"line 1: {MSG}")
check("a macro that names another object is no concern",
      refused("#define FILL(x) memset(out, 0, x)\n" + COOLKEY) is None)

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
