#!/usr/bin/env python3
"""test_returned_pointer_compare.py -- a returned pointer compares by the rule the memory words follow.

Pointers into a block each version allocated during the call do not match by identity or as registered pre-state
(each version returns its own replayed copy). vp_ret_pair pairs them by allocation order, size, offset and content, as
vp_obs_equal pairs memory words, before the vulnerable window's restore drops its blocks; what the pairing does not
cover and lies outside the pre-state is still not comparable. Ends with ALL TESTS PASSED."""
import json, os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402,F401
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
import targetspec, wrapper                                                       # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

RT = os.path.join(SRC, "runtime")
d = tempfile.mkdtemp(prefix="returned_pointer_compare_")
saved = os.environ.pop("VP_SINK_OBJECT", None)
try:
    print("[the composed callee]")
    os.makedirs(os.path.join(d, "t"))
    for nm, ret in (("rp", "char *"), ("rs", "int")):
        json.dump({"name": nm, "function": "f", "ret": ret, "sink_arg": 0, "dir": "t",
                   "params": [["int *", "p"]], "headers": []}, open(os.path.join(d, nm + ".json"), "w"))
    ts = targetspec.load_targets(d, root=d)
    for sink in ("", "1"):
        if sink:
            os.environ["VP_SINK_OBJECT"] = sink
        w = wrapper.generate(ts["rp"], "diff")
        tag = " (object-gated)" if sink else ""
        body = w[w.index("then the vulnerable version"):]
        restore = body.index("vp_restore();")
        check("a returned pointer is paired before the vulnerable window's restore" + tag,
              0 <= body.find("int vp__rpair = vp_ret_pair(rp, rv);") < restore, body[:600])
        check("the pairing decides first, the pre-state test only what it does not cover" + tag,
              "else if (vp__rpair >= 0) ret_eq = (uint8_t)vp__rpair; else if (vp__rptee >= 0) ret_eq = (uint8_t)vp__rptee; "
              "else if (!(vp_tracked(rp) && vp_tracked(rv))) "
              "ret_eq = 2;" in w)
        check("a scalar return is compared as before" + tag,
              "vp_ret_pair" not in wrapper.generate(ts["rs"], "diff").split("int  vp_ret_pair")[-1])
        check("the specification run has nothing to pair" + tag, "vp__rpair" not in wrapper.generate(ts["rp"], "spec"))
        cc, kinc = shutil.which("clang-14"), L.klee_include()
        if cc and os.path.exists(os.path.join(kinc, "klee", "klee.h")):
            open(os.path.join(d, "w.c"), "w").write(w)
            r = subprocess.run([cc, "-fsyntax-only", "-DVP_N=4", "-DVP_RZ=8", "-DVP_COV_BYTES=16", "-w", f"-I{RT}",
                                f"-I{kinc}", os.path.join(d, "w.c")], capture_output=True, text=True)
            check("it compiles" + tag, r.returncode == 0, r.stderr[-400:])
        os.environ.pop("VP_SINK_OBJECT", None)

    print("\n[the runtime pairs the two windows' return values]")
    cc = shutil.which("clang-14") or shutil.which("cc")
    if not cc:
        print("  skip: no C compiler")
    else:
        for f in ("vp_undolog.h",):
            shutil.copy(os.path.join(RT, f), d)
        exe = os.path.join(d, "retpair")
        r = subprocess.run([cc, "-O0", "-g", f"-I{d}", os.path.join(RT, "vp_undolog.c"),
                            os.path.join(RT, "test", "test_retpair.c"), "-o", exe], capture_output=True, text=True)
        check("the native driver builds", r.returncode == 0, r.stderr[-600:])
        if r.returncode == 0:
            r = subprocess.run([exe], capture_output=True, text=True, timeout=60)
            print("\n".join("  " + l for l in r.stdout.splitlines() if l.strip()))
            check("every pairing case holds", r.returncode == 0 and "ALL TESTS PASSED" in r.stdout, r.stdout[-600:])
finally:
    if saved is None:
        os.environ.pop("VP_SINK_OBJECT", None)
    else:
        os.environ["VP_SINK_OBJECT"] = saved
    shutil.rmtree(d, ignore_errors=True)

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
