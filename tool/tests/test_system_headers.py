#!/usr/bin/env python3
"""Build_config takes the headers of the system packages the unit's compile read: the dependency command
it runs in the image, the package directories it keeps from the dependency file, and the include record.
Host only. Ends with ALL TESTS PASSED."""
import json, os, shlex, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis")]
os.environ.setdefault("VP_TARGET", "strntol")
import build_config as BC                                            # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:500]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


print("[the dependency command]")
args = ["/usr/lib/llvm-14/bin/clang", "-cc1", "-triple", "x86_64-pc-linux-gnu", "-emit-obj", "-fdebug-compilation-dir=/src/ccx/build",
        "-I", "/src/ccx/src", "-D", "GPAC_64_BITS", "-dependency-file", "x.d", "-MT", "x.o", "-o", "mp4.c.o",
        "/src/ccx/src/lib_ccx/mp4.c"]
c = BC.deps_command(args)
toks = shlex.split(c.split("&&", 1)[1].split(">", 1)[0])
check("it runs in the unit's directory", c.startswith("cd /src/ccx/build &&"), c)
check("it preprocesses only, to /dev/null", "-E" in toks and toks[toks.index("-o") + 1] == "/dev/null" and "-emit-obj" not in toks, toks)
check("it writes every header, system ones included, to /w/deps.d",
      "-sys-header-deps" in toks and toks[toks.index("-dependency-file") + 1] == "/w/deps.d", toks)
check("the build's own dependency and output options are gone, its flags kept",
      "x.d" not in toks and "x.o" not in toks and "mp4.c.o" not in toks and "GPAC_64_BITS" in toks, toks)
check("the unit is the last argument", toks[-1] == "/src/ccx/src/lib_ccx/mp4.c", toks[-1])

print("[the package directories kept]")
deps = ("vp: /src/ccx/src/lib_ccx/mp4.c /usr/include/gpac/isomedia.h \\\n /usr/include/gpac/setup.h "
        "/usr/include/stdio.h /usr/include/x86_64-linux-gnu/bits/types.h /usr/include/linux/limits.h \\\n"
        " /usr/local/include/png/png.h /usr/lib/llvm-14/lib/clang/14.0.0/include/stddef.h /usr/include/zlib.h\n")
got = BC.system_dirs(deps)
check("gpac and a /usr/local package are kept", got == ["/usr/include/gpac", "/usr/local/include/png"], got)
check("the C library's and the kernel's directories and loose top-level headers are not",
      not any(x.endswith(("x86_64-linux-gnu", "linux", "stdio.h", "zlib.h")) for x in got), got)

print("[the include record]")
with tempfile.TemporaryDirectory() as td:
    work, tdir = os.path.join(td, "w"), os.path.join(td, "t")
    os.makedirs(os.path.join(work, "h", "sys", "gpac"))
    open(os.path.join(work, "h", "sys", "gpac", "isomedia.h"), "w").write("struct GF_ISOSample { int x; };\n")
    rec = BC.materialize_sys(work, tdir, ["/usr/include/gpac"])
    check("the headers land under build_cfg/sys/<package>/",
          os.path.isfile(os.path.join(tdir, "build_cfg", "sys", "gpac", "isomedia.h")), rec)
    check("one -I record names them", rec and rec["kind"] == "-I" and rec["gen"] == "build_cfg/sys"
          and rec["generated"] == ["gpac/isomedia.h"], rec)
    json.dump({"status": "applied", "defines": [], "includes": [rec]}, open(os.path.join(tdir, "build_config.json"), "w"))
    import targetspec
    inc, _d = targetspec.build_config_flags(tdir, None)
    check("and the module's compile searches it", inc == ["-I" + os.path.join(tdir, "build_cfg", "sys")], inc)
    check("an empty harvest gives no record", BC.materialize_sys(os.path.join(td, "none"), tdir, []) is None)

print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
