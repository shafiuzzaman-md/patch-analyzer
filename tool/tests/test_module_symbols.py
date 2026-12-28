"""The module's globals are registered per variant: writable ones as pre-state, constants
and string literals as identities only, keyed so each pairs with its copy in the other."""
import os, re, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, ".."), os.path.join(HERE, "..", "common")]
import probes

fails = 0
def check(what, ok):
    global fails
    print(("  ok:   " if ok else "  FAIL: ") + what)
    fails += not ok

def reg(ll, suffix, variant):
    out, n = probes.register_module_globals(ll, suffix, variant)
    body = out[out.index("define void @vp_module_globals_"):]
    calls = re.findall(r"call void @(vp_module_\w+)\(i8\* bitcast \([^)]*\* (@[\w.]+) to i8\*\).*?i32 (\d+), i32 \d\)", body)
    return n, {name: (callee, key) for callee, name, key in calls}

vul = '''@count_vul = internal global i32 0, align 4
@ops_vul = internal constant %struct.ops { i32 (i8*)* @f_vul }, align 8
@.str.3 = private unnamed_addr constant [4 x i8] c"abc\\00", align 1
@ext = external global i32
@vp_strdup_text = internal global [2 x i8] c"x\\00", align 1
@llvm.used = appending global [1 x i8*] [i8* bitcast (i32* @count_vul to i8*)], section "llvm.metadata"
'''
pat = '''@count_patched = internal global i32 0, align 4
@ops_patched = internal constant %struct.ops { i32 (i8*)* @f_patched }, align 8
@.str.7 = private unnamed_addr constant [4 x i8] c"abc\\00", align 1
@.str.8 = private unnamed_addr constant [4 x i8] c"xyz\\00", align 1
@vp_strdup_text = internal global [2 x i8] c"x\\00", align 1
'''
nv, v = reg(vul, "vul", 0)
np_, p = reg(pat, "patched", 1)
check("only the writable globals count as pre-state", nv == 2 and np_ == 2)
check("a writable global is registered as pre-state", v["@count_vul"][0] == "vp_module_global")
check("a constant is registered as an identity", v["@ops_vul"][0] == "vp_module_symbol")
check("a global pairs with its copy by name", v["@count_vul"][1] == p["@count_patched"][1])
check("a constant pairs with its copy by name", v["@ops_vul"][1] == p["@ops_patched"][1])
check("a literal pairs by its bytes, whatever its number", v["@.str.3"][1] == p["@.str.7"][1])
check("a literal with other bytes does not pair", v["@.str.3"][1] != p["@.str.8"][1])
own_v, own_p = v.get("@vp_strdup_text"), p.get("@vp_strdup_text")
check("a closure's static named vp_ is the module's own, and pairs with its copy (arvo:52066)",
      bool(own_v and own_p) and own_v[0] == "vp_module_global" and own_v[1] == own_p[1])
check("an external global and the compiler's metadata are left out",
      "@ext" not in v and "@llvm.used" not in v)
print("\n%s (%d failures)" % ("FAILURES" if fails else "ALL TESTS PASSED", fails))
sys.exit(1 if fails else 0)
