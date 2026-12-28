#!/usr/bin/env python3
"""The instruments' view of the target holds the records its include flags are read from.

  The agent's instruments compile against blind.build_view's copy of the target directory. The view
  holds build_config.json and includer.json, the view target's flags are the target's own with the directory
  changed, and the module compiles from the view, so an instrument build finds a generated config.h and the
  build's -D flags. A target with no record gets none, and no candidate enters.

Ends with ALL TESTS PASSED.
"""
import dataclasses, json, os, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
TMP = tempfile.mkdtemp(prefix="vp_instrument_view_include_flags_")
os.environ["VP_WORK_ROOT"] = os.path.join(TMP, "work")
os.environ.setdefault("VP_TARGET", "strntol")
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import targetspec, blind                                                # noqa: E402

fails = []
def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name + (f"   {detail}" if detail and not ok else ""))
    if not ok:
        fails.append(name)

def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)

VUL = """#include <config.h>
#include "chain.h"
#ifndef T187_BUILD
#error the build's own define is missing
#endif
int f(const unsigned char *p, int n) { return n > T187_HAVE ? p[CHAIN_AT] : 0; }
"""

def make(name, records):
    """A target directory with a header its build generated and one its includer chain reaches."""
    tdir = os.path.join(TMP, "targets", name)
    write(os.path.join(tdir, "vul.c"), VUL)
    write(os.path.join(tdir, "noop.c"), VUL)
    write(os.path.join(tdir, "patched.c"), VUL.replace("n > T187_HAVE", "n > T187_HAVE + 1"))
    write(os.path.join(tdir, "build_cfg", "0", "config.h"), "#define T187_HAVE 3\n")
    write(os.path.join(tdir, "tree", "lib", "inc", "chain.h"), "#define CHAIN_AT 2\n")
    if records:
        write(os.path.join(tdir, "build_config.json"), json.dumps({
            "status": "applied", "defines": ["-DT187_BUILD=1"],
            "includes": [{"kind": "-I", "image": "/src/p/build", "tree": None, "gen": "build_cfg/0",
                          "generated": ["config.h"]}]}))
        write(os.path.join(tdir, "includer.json"), json.dumps({
            "status": "chosen", "header": "lib/inc/f.h", "includer": "lib/f.c", "include_dirs": ["lib/inc"]}))
    return dataclasses.replace(targetspec.TARGETS["strntol"], name=name, function="f", directory=tdir,
                               vulnerable="vul.c", source="tree", include_dirs=(), stub_headers=(), defines=[])

def compiles(t):
    r = subprocess.run(["clang-14", "-fsyntax-only", "-w", *t.cflags, t.path(t.vulnerable)],
                       capture_output=True, text=True)
    return r.returncode == 0, r.stderr[-300:]

print("[a module that compiles only under its build's configuration]")
t = make("t187", True)
ok, err = compiles(t)
check("the target compiles the module with its own flags", ok, err)
view = blind.build_view(t)
vt = blind.view_target(t, view)
held = sorted(os.listdir(view))
check("the view holds build_config.json and includer.json",
      {"build_config.json", "includer.json"} <= set(held), str(held))
check("each equal to the target's", all(open(os.path.join(view, r)).read() == open(t.path(r)).read()
                                         for r in blind.VIEW_RECORDS if os.path.exists(os.path.join(view, r))))
want = [f.replace(t.directory, os.path.abspath(view)) if not f.startswith("-I" + os.path.join(t.directory, "tree"))
        else f for f in t.cflags]
check("the view target's flags are the target's, its directory the view", vt.cflags == want,
      "%s vs %s" % (vt.cflags, want))
check("they name the generated header's directory in the view",
      "-I" + os.path.join(os.path.abspath(view), "build_cfg/0") in vt.cflags, str(vt.cflags))
check("the includer chain's directory in the program's tree",
      "-I" + os.path.join(t.directory, "tree", "lib/inc") in vt.cflags, str(vt.cflags))
check("and the build's own define", "-DT187_BUILD=1" in vt.cflags, str(vt.cflags))
ok, err = compiles(vt)
check("the module compiles from the view", ok, err)
files = {os.path.relpath(os.path.join(d, f), view) for d, _, fs in os.walk(view) for f in fs}
check("the view holds no candidate module", not {"patched.c", "noop.c"} & files, str(sorted(files)))

print("\n[a target with no record]")
t0 = make("t187_plain", False)
view0 = blind.build_view(t0)
check("its view has neither record", not set(blind.VIEW_RECORDS) & set(os.listdir(view0)), str(os.listdir(view0)))
vt0 = blind.view_target(t0, view0)
check("and its flags name no build configuration",
      not any("build_cfg" in f or "T187_BUILD" in f for f in vt0.cflags), str(vt0.cflags))

print("\n[a record that is a link is not followed]")
t1 = make("t187_link", False)
os.symlink(os.path.join(t.directory, "build_config.json"), os.path.join(t1.directory, "build_config.json"))
view1 = blind.build_view(t1)
check("the view does not take it", "build_config.json" not in os.listdir(view1), str(os.listdir(view1)))

print("\nALL TESTS PASSED" if not fails else "\nFAILED: %s" % fails)
sys.exit(1 if fails else 0)
