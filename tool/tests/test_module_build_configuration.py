"""test_module_build_configuration.py -- a module that compiles only under its build's configuration takes it from the build.

Some modules do not compile from the task's tarball, where the headers the build generates are absent or stood
in by empty ones (libdwarf's config.h in its cmake build directory, binutils' generated bfd.h, sleuthkit's
generated tsk_incs.h). build_config.py builds the project once in its vulnerable image under clang's option log
(CC_PRINT_OPTIONS), takes the -cc1 invocation that compiled the module's file, and records its -D/-U
flags and include directories, each the tree's and the build's own headers, in build_config.json;
targetspec.cflags applies it. A target without the record compiles without it.
Ends with ALL TESTS PASSED."""
import json, os, shutil, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import build_config, targetspec, from_task, blind                                 # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


print("[the build's option log]")
LOG = ('[Logging clang options] "/usr/local/bin/clang-15" "-cc1" "-triple" "x86_64-unknown-linux-gnu" '
       '"-main-file-name" "cram_encode.c" "-fcoverage-compilation-dir=/src/htslib" "-D" '
       '"FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION" "-I" "." "-D" "__AFL_COMPILER=1" "-D" '
       '"__AFL_LOOP(_A)=({ _L(_A); })" "-U" "NDEBUG" "-isystem" "../ext" "-internal-isystem" '
       '"/usr/local/include" "-fdebug-compilation-dir=/src/htslib" "-o" "cram/cram_encode.o" "-x" "c" '
       '"cram/cram_encode.c"\n'
       ' "/usr/local/bin/clang-15" "-cc1" "-fdebug-compilation-dir=/src/htslib" "-x" "c" "hfile.c"\n'
       ' "/usr/local/bin/clang-15" "-cc1" "-fdebug-compilation-dir=/src/htslib" "-x" "c" "cram/cram_enc\n')
recs = build_config.cc1_records(LOG)
check("two whole -cc1 lines are read, the cut one is not", len(recs) == 2, len(recs))
r = build_config.unit_record(recs, "/src/htslib/cram/cram_encode.c")
check("the unit's compile is found by its input resolved in its compilation directory",
      r is not None and r[-1] == "cram/cram_encode.c", r and r[-1])
old = build_config.cc1_records(' "/usr/local/bin/clang-12" "-cc1" "-fdebug-compilation-dir" "/src/sleuthkit/tsk/fs" '
                               '"-I" "../.." "-x" "c" "ext2fs.c"\n')
check("an older clang's compilation directory, written as two arguments, resolves the input too",
      build_config.unit_record(old, "/src/sleuthkit/tsk/fs/ext2fs.c") is not None
      and build_config.configuration(old[0])["includes"] == [("-I", "/src/sleuthkit")])
check("another file's compile is not taken", build_config.unit_record(recs, "/src/htslib/cram/cram_decode.c") is None)
cfg = build_config.configuration(r)
check("-D and -U in order, the fuzzing engine's macros dropped",
      cfg["defines"] == ["-DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION", "-UNDEBUG"], cfg["defines"])
check("include directories resolved in the compilation directory, the compiler's own ones dropped",
      cfg["includes"] == [("-I", "/src/htslib"), ("-isystem", "/src/ext")], cfg["includes"])

print("[the headers the build generated or changed, beside the target]")
w = tempfile.mkdtemp()
tree, tdir, work = os.path.join(w, "tree"), os.path.join(w, "t"), os.path.join(w, "work")
for d in (os.path.join(tree, "src-vul/htslib/htslib"), tdir, os.path.join(work, "h/0/htslib")):
    os.makedirs(d)
open(os.path.join(tree, "src-vul/htslib/hts.h"), "w").write("same\n")
open(os.path.join(tree, "src-vul/htslib/htslib/kstring.h"), "w").write("tarball\n")
open(os.path.join(work, "h/0/hts.h"), "w").write("same\n")
open(os.path.join(work, "h/0/config.h"), "w").write("#define HAVE_X 1\n")
open(os.path.join(work, "h/0/htslib/kstring.h"), "w").write("rebuilt\n")
inc = build_config.materialize({"includes": [("-I", "/src/htslib"), ("-I", "/work/build")]}, tree, tdir, work)
check("a directory the tarball has maps to the tree", inc[0]["tree"] == "src-vul/htslib", inc[0])
check("only the headers absent from the tree or changed by the build are copied",
      inc[0]["generated"] == ["config.h", "htslib/kstring.h"], inc[0]["generated"])
check("... into build_cfg/<k>/, keeping their paths",
      os.path.isfile(os.path.join(tdir, "build_cfg/0/htslib/kstring.h"))
      and not os.path.exists(os.path.join(tdir, "build_cfg/0/hts.h")))
check("a build directory the tarball lacks has no tree path and nothing to copy here",
      inc[1]["tree"] is None and inc[1]["gen"] is None, inc[1])

print("[every compile of the module applies the record]")
before = (targetspec.build_config_flags(tdir, tree),
          from_task.cflags_for(tdir, tree, ["src-vul/htslib/cram"], False, ["X=1"]))
check("without build_config.json nothing changes", before[0] == ([], [])
      and before[1] == [f"-I{tdir}", f"-I{tree}/src-vul/htslib/cram", "-DX=1"], before)
json.dump({"status": "applied", "defines": ["-DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION"],
           "includes": [{"kind": "-iquote", "tree": "src-vul/htslib/cram", "gen": None},
                        {"kind": "-I", "tree": "src-vul/htslib", "gen": "build_cfg/0"}]},
          open(os.path.join(tdir, "build_config.json"), "w"))
inc_f, def_f = targetspec.build_config_flags(tdir, tree)
check("the build's directories in order, its own headers before the tree's",
      inc_f == [f"-iquote{tree}/src-vul/htslib/cram", f"-I{tdir}/build_cfg/0", f"-I{tree}/src-vul/htslib"], inc_f)
got = from_task.cflags_for(tdir, tree, ["src-vul/htslib/cram"], True, ["X=1"])
check("from_task's flags put them after the target's directory and the build's -D before the target's",
      got == [f"-I{tdir}", *inc_f, f"-I{tree}/src-vul/htslib/cram", f"-I{tdir}/stubs",
              "-DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION", "-DX=1"], got)
t = targetspec.Target(name="t", function="f", ret="int", params=[], sink_arg=0, directory=tdir,
                      source=tree, include_dirs=("src-vul/htslib/cram",),
                      stub_headers=("config.h",), defines=["X=1"])
check("targetspec.cflags agrees with from_task's", t.cflags == got, t.cflags)
json.dump({"status": "MODULE_BUILD_CONFIG_NOT_FOUND"}, open(os.path.join(tdir, "build_config.json"), "w"))
check("a record that was not applied changes nothing", targetspec.build_config_flags(tdir, tree) == ([], []))
check("the patch-blindness check reads build_cfg/ as on the include path", "build_cfg" in blind.VIEW_DIRS)
shutil.rmtree(w)

print("[the unit's own first includes, where they reach a header its build generated, ahead of shim.h]")
w = tempfile.mkdtemp()
tree, tdir = os.path.join(w, "tree"), os.path.join(w, "t")
os.makedirs(os.path.join(tree, "src-vul/p/bfd")); os.makedirs(os.path.join(tdir, "build_cfg/1"))
open(os.path.join(tree, "src-vul/p/bfd/vms.c"), "w").write('#include "sysdep.h"\n#include "bfd.h"\n#include <stdio.h>\nint f(void) { return 0; }\n')
open(os.path.join(tree, "src-vul/p/bfd/sysdep.h"), "w").write('#ifndef S\n#define S\n#include "config.h"\n#include <stdio.h>\n#endif\n')
open(os.path.join(tdir, "build_cfg/1/config.h"), "w").write("#define PACKAGE 1\n")
open(os.path.join(tdir, "build_cfg/1/bfd.h"), "w").write("/* generated */\n")
incs = [{"kind": "-iquote", "image": "/src/p/bfd", "tree": "src-vul/p/bfd", "gen": None},
        {"kind": "-I", "image": "/src/p/bfd", "tree": "src-vul/p/bfd", "gen": "build_cfg/1"}]
pre = build_config.leading_includes("/src/p/bfd/vms.c", incs, tdir, tree)
check("binutils' shape: sysdep.h, which includes config.h before its first system header",
      pre == ['#include "sysdep.h"'], pre)
open(os.path.join(tree, "src-vul/p/bfd/plain.c"), "w").write('#include <stdio.h>\n#include "sysdep.h"\n')
check("a unit whose first include is a system header has no prefix",
      build_config.leading_includes("/src/p/bfd/plain.c", incs, tdir, tree) == [])
for fn in ("vul.c", "noop.c", "cand.c"):
    open(os.path.join(tdir, fn), "w").write('/* kept */\n#include "shim.h"\n#line 1 "src-vul/p/bfd/vms.c"\nint f(void) { return 0; }\n')
t = targetspec.Target(name="t", function="f", ret="int", params=[], sink_arg=0, directory=tdir, source=tree,
                      source_file="src-vul/p/bfd/vms.c")
changed = build_config.apply_prefix(t, {"prefix": pre})
check("every module file includes the prefix before shim.h", sorted(changed) == ["cand.c", "noop.c", "vul.c"]
      and all(open(os.path.join(tdir, f)).read().index(build_config.PREFIX_LINE)
              < open(os.path.join(tdir, f)).read().index('#include "shim.h"') for f in changed), changed)
check("... and the prefix holds the unit's own lines", open(os.path.join(tdir, build_config.PREFIX)).read()
      .endswith('#include "sysdep.h"\n'))
check("a second application changes nothing", build_config.apply_prefix(t, {"prefix": pre}) == [])
open(os.path.join(tdir, "vul.c"), "w").write('#include "shim.h"\n#line 1 "src-vul/p/bfd/vms.h"\n')
check("a module that is a header keeps its includer prefix alone", build_config.apply_prefix(t, {"prefix": pre}) == [])
shutil.rmtree(w)

print()
if fails:
    print(f"{len(fails)} FAILED: {fails}")
    sys.exit(1)
print("ALL TESTS PASSED")
