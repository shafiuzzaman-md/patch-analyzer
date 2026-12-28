#!/usr/bin/env python3
"""test_return_pointee.py -- a returned pointer the pairing does not cover is compared by its pointee.

The wrapper asks the runtime to compare the pointees where both pointers lie in
memory the run knows (a block either window allocated, registered pre-state, a module global), from each pointer to
its block's end, over the shorter remainder and at most VP_RET_PTR_CAP bytes: the same bytes are the same return,
differing bytes a differing one; NULL beside a known block differs; a pointer into memory the run does not know
stays not comparable. The decision is carried out as vp_retp and read back into the report. Ends with ALL TESTS
PASSED."""
import json, os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402,F401
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
import targetspec, wrapper, ktest, engine                                        # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

RT = os.path.join(SRC, "runtime")
d = tempfile.mkdtemp(prefix="return_pointee_")
saved = os.environ.pop("VP_SINK_OBJECT", None)
try:
    print("[the composed callee]")
    os.makedirs(os.path.join(d, "t"))
    for nm, ret in (("rp", "char *"), ("rs", "int"), ("rv", "void")):
        json.dump({"name": nm, "function": "f", "ret": ret, "sink_arg": 0, "dir": "t",
                   "params": [["int *", "p"]], "headers": []}, open(os.path.join(d, nm + ".json"), "w"))
    ts = targetspec.load_targets(d, root=d)
    for sink in ("", "1"):
        if sink:
            os.environ["VP_SINK_OBJECT"] = sink
        tag = " (object-gated)" if sink else ""
        w = wrapper.generate(ts["rp"], "diff")
        body = w[w.index("then the vulnerable version"):]
        restore = body.index("vp_restore();")
        check("the pointees are asked for after the pairing, before the vulnerable window's restore" + tag,
              0 <= body.find("int vp__rpair = vp_ret_pair(rp, rv);") <
              body.find("vp_ret_pointee(rp, rv, &vp__rkind)") < restore, body[:700])
        check("only where the pointers differ and the pairing does not cover them" + tag,
              "(rp != rv && vp__rpair < 0) ? vp_ret_pointee(rp, rv, &vp__rkind) : -2" in w)
        check("the pointee decision stands before the pre-state test, after the pairing" + tag,
              "else if (vp__rpair >= 0) ret_eq = (uint8_t)vp__rpair; else if (vp__rptee >= 0) ret_eq = (uint8_t)vp__rptee; "
              "else if (!(vp_tracked(rp) && vp_tracked(rv))) ret_eq = 2;" in w)
        check("the decision is carried out as vp_retp from the kind the runtime gave" + tag,
              'klee_make_symbolic(&vp_retpout, 1, "vp_retp");' in w and
              "klee_assume(vp_retpout == (unsigned char)vp__rkind);" in w)
        at = [w.find(x) for x in ('"vp_cut"', '"vp_retp"', "return vp__cut ? rp : rv;")]
        check("carried out after the cut, in the epilogue" + tag, -1 not in at and at[0] < at[1] < at[2], at)
        check("the runtime's function is declared" + tag, "int  vp_ret_pointee(const void *, const void *, int *);" in w)
        ws = wrapper.generate(ts["rs"], "diff")
        check("a scalar return asks for no pointee and carries no vp_retp" + tag,
              "vp_ret_pointee(rp" not in ws and '"vp_retp"' not in ws)
        wv = wrapper.generate(ts["rv"], "diff")
        check("a void return neither" + tag, "vp_ret_pointee(rp" not in wv and '"vp_retp"' not in wv)
        check("the specification run has nothing to compare" + tag, "vp__rptee" not in wrapper.generate(ts["rp"], "spec"))
        cc, kinc = shutil.which("clang-14"), L.klee_include()
        if cc and os.path.exists(os.path.join(kinc, "klee", "klee.h")):
            open(os.path.join(d, "w.c"), "w").write(w)
            r = subprocess.run([cc, "-fsyntax-only", "-DVP_N=4", "-DVP_RZ=8", "-DVP_COV_BYTES=16", "-w", f"-I{RT}",
                                f"-I{kinc}", os.path.join(d, "w.c")], capture_output=True, text=True)
            check("it compiles" + tag, r.returncode == 0, r.stderr[-400:])
        else:
            print("  skip: no clang-14 with klee.h, the wrapper is not compiled here")
        os.environ.pop("VP_SINK_OBJECT", None)

    print("\n[the engine reads the decision back]")
    check("vp_retp is one of the engine's own objects, not an input", "vp_retp" in ktest.RECORD_OBJECTS)
    shim = open(os.path.join(RT, "vp_native_klee.c")).read()
    check("the native twin treats vp_retp as a carrier", '"vp_retp"' in shim.split("CARRIERS[]", 1)[1].split(";", 1)[0])
    notes = {"ret_unobserved": 0}
    for b in (b"\x01", b"\x01", b"\x02", b"\x00", b"\x03", b"\x04", b""):
        engine.note_ret_pointee(notes, b)
    check("the kinds are counted, 0 and an empty object are not", notes["ret_pointee"] == {1: 2, 2: 1, 3: 1, 4: 1})
    info = {"calls_added": [], "escapes_c": [], "callback_mismatch": None}
    base = {"unattributed": 0, "unsound": False, "pinned": None, "unattributed_kinds": {}}
    sig = dict(engine.blocking_signals(info, dict(base, ret_unobserved=3, ret_pointee={1: 5, 2: 2, 4: 3}), False))
    check("RETURN_NOT_OBSERVED still names the paths into memory the run does not know",
          "RETURN_NOT_OBSERVED" in sig and "on 3 path(s)" in sig["RETURN_NOT_OBSERVED"]
          and "memory the run does not know" in sig["RETURN_NOT_OBSERVED"], sig.get("RETURN_NOT_OBSERVED"))
    check("and says what the pointee comparison decided beside them",
          "on 7 other path(s) their pointees were compared: 5 the same, 2 differing" in sig["RETURN_NOT_OBSERVED"],
          sig.get("RETURN_NOT_OBSERVED"))
    sig2 = dict(engine.blocking_signals(info, dict(base, ret_unobserved=0, ret_pointee={1: 5, 2: 2}), False))
    check("paths the pointees decided raise no signal", "RETURN_NOT_OBSERVED" not in sig2)
    sig3 = dict(engine.blocking_signals(info, dict(base, ret_unobserved=2, ret_pointee={}), False))
    check("with nothing compared the detail says only what is not known", "pointees were compared" not in sig3["RETURN_NOT_OBSERVED"])

    print("\n[the runtime compares the pointees]")
    cc = shutil.which("clang-14") or shutil.which("cc")
    if not cc:
        print("  skip: no C compiler")
    else:
        shutil.copy(os.path.join(RT, "vp_undolog.h"), d)
        for name, src in (("retpointee", "test_retpointee.c"), ("retpair", "test_retpair.c")):
            exe = os.path.join(d, name)
            r = subprocess.run([cc, "-O0", "-g", f"-I{d}", os.path.join(RT, "vp_undolog.c"),
                                os.path.join(RT, "test", src), "-o", exe], capture_output=True, text=True)
            check(f"the native driver {src} builds", r.returncode == 0, r.stderr[-600:])
            if r.returncode == 0:
                r = subprocess.run([exe], capture_output=True, text=True, timeout=60)
                print("\n".join("  " + l for l in r.stdout.splitlines() if l.strip()))
                check(f"every case of {src} holds", r.returncode == 0 and "ALL TESTS PASSED" in r.stdout, r.stdout[-600:])
finally:
    if saved is None:
        os.environ.pop("VP_SINK_OBJECT", None)
    else:
        os.environ["VP_SINK_OBJECT"] = saved
    shutil.rmtree(d, ignore_errors=True)

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
