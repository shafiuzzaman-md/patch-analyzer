#!/usr/bin/env python3
"""The composed callee is generated for whatever the function under test returns.
`==` is right for a pointer or an integer, undefined for a struct, and not equality
for a floating type (a NaN differs from itself), and a void function has no value at
all. Each shape must compile in both modes and both runtimes.
"""
import json, os, subprocess, sys, tempfile, shutil
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")     # the target these checks are written against
os.environ.setdefault("VP_HARNESS", "reference")   # never spend agent rounds in a test
import targetspec, wrapper                                                        # noqa: E402
sys.path.insert(0, L.CONTRACT_SYNTHESIS); import contract as contract_mod, replaygen  # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

SHAPES = [("void", "void"), ("int", "scalar"), ("const char *", "pointer"), ("size_t", "scalar"),
          ("uint32_t", "scalar"), ("double", "bytes"), ("struct point", "bytes"), ("sc_status", "bytes")]
print("[the shape of a return type]")
for ret, shape in SHAPES:
    check(f"{ret!r} is {shape}", wrapper.return_shape(ret) == shape, wrapper.return_shape(ret))

print("\n[every shape compiles, in both modes and both runtimes]")
tmp = tempfile.mkdtemp(prefix="vp_ret_")
try:
    # one target file per shape, loaded the way every target is
    os.makedirs(os.path.join(tmp, "shape"))
    with open(os.path.join(tmp, "shape", "types.h"), "w") as fh:
        fh.write("#include <stddef.h>\n#include <stdint.h>\nstruct point { int x, y; };\ntypedef int sc_status;\n")
    for i, (ret, _) in enumerate(SHAPES):
        with open(os.path.join(tmp, f"shape{i}.json"), "w") as fh:
            json.dump({"name": f"shape{i}", "function": "f", "ret": ret, "sink_arg": 0, "dir": "shape",
                       "params": [["const char *", "p"], ["size_t", "n"]], "headers": ["types.h"]}, fh)
    shapes = targetspec.load_targets(tmp, root=tmp)
    for i, (ret, _) in enumerate(SHAPES):
        t = shapes[f"shape{i}"]
        for mode in ("spec", "diff"):
            for sink in ("", "1"):
                env = dict(os.environ)
                env.pop("VP_SINK_OBJECT", None)
                if sink:
                    env["VP_SINK_OBJECT"] = sink
                os.environ.clear(); os.environ.update(env)
                src = os.path.join(tmp, f"w_{mode}{sink}.c")
                with open(src, "w") as fh:
                    fh.write(wrapper.generate(t, mode))
                r = subprocess.run(["clang-14", "-fsyntax-only", "-DVP_N=2", "-DVP_RZ=8", "-DVP_COV_BYTES=16", "-w", f"-I{L.RUNTIME}",
                                    f"-I{L.klee_include()}", f"-I{L.CONTRACT_SYNTHESIS}", f"-I{t.directory}", src],
                                   capture_output=True, text=True)
                check(f"{ret!r} {mode}{' object-gated' if sink else ''}", r.returncode == 0, r.stderr[-400:])
                if mode == "diff" and wrapper.return_shape(ret) == "pointer":
                    src_text = open(src).read()
                    check(f"{ret!r} is compared only where both pointers are observed",
                          "vp_tracked(rp) && vp_tracked(rv)" in src_text and "ret_eq == 1 && meq" in src_text)
    print("\n[every stand-in for the function defines it, whatever it returns]")
    # a void function returning a value is an error, so the stubs are compiled with the check on
    for i, (ret, _) in enumerate(SHAPES):
        t = shapes[f"shape{i}"]
        for name, text, defs in (("probe stub", contract_mod.stub_source(t), []),
                                 ("admission unit", replaygen.generate_admit(t), []),
                                 ("sink unit", replaygen.generate_sink(t), ["-DVP_SINK_OBJECT=1"])):
            src = os.path.join(tmp, f"s_{i}_{name.split()[0]}.c")
            with open(src, "w") as fh:
                fh.write(text)
            r = subprocess.run(["clang-14", "-fsyntax-only", "-Werror=return-type", "-DVP_N=2", "-DVP_RZ=8", "-w",
                                *defs, f"-I{L.RUNTIME}", f"-I{L.klee_include()}", f"-I{L.CONTRACT_SYNTHESIS}",
                                f"-I{t.directory}", src], capture_output=True, text=True)
            check(f"{ret!r} {name}", r.returncode == 0, r.stderr[-400:])
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
