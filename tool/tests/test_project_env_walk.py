#!/usr/bin/env python3
"""A tree that links back at its own root must not be walked forever.

project_env's search for generators must not follow directory symlinks. The fixture is
shaped like libwebsockets, whose embedded examples link back at the project root.
"""
import os, shutil, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
for p in ("..", "../common", "../contract_synthesis"):
    sys.path.insert(0, os.path.join(HERE, p))
import project_env  # noqa: E402


def check(label, got, want, fails):
    ok = got == want
    print("  %-5s %s" % ("ok:" if ok else "FAIL:", label))
    if not ok:
        fails.append("%s: got %r, wanted %r" % (label, got, want))


def build_tree(d):
    """A project shaped like libwebsockets: real generators, and deep subdirectories
    that link back at the root the way its embedded examples do."""
    os.makedirs(os.path.join(d, "base"))
    open(os.path.join(d, "base", "genarch.c"), "w").write("int main(void){return 0;}\n")
    open(os.path.join(d, "base", "notagen.c"), "w").write("\n")
    for i in range(4):
        deep = os.path.join(d, "minimal-examples", "embedded", "board%d" % i)
        os.makedirs(deep)
        os.symlink("../../..", os.path.join(deep, "project"))
    return d


def main():
    fails = []
    print("[the walk terminates on a tree that links back at its own root]")
    d = tempfile.mkdtemp(prefix="vp_pe_")
    try:
        build_tree(d)
        links = sum(1 for b, ds, fs in os.walk(d, followlinks=False)
                    for x in ds + fs if os.path.islink(os.path.join(b, x)))
        check("the tree really does contain the cycles", links, 4, fails)

        t0 = time.time()
        gens = project_env._generators(d)
        took = time.time() - t0
        check("it terminates quickly", took < 5.0, True, fails)
        print("       walked in %.4fs" % took)

        check("it finds the real generator", [os.path.basename(s) for s, _ in gens],
              ["genarch.c"], fails)
        check("and names the header it writes", [h for _, h in gens], ["arch.h"], fails)

        print("\n[a file behind a symlinked directory is not reached twice]")
        found = project_env._find(d, lambda f: f == "genarch.c")
        check("one path, not one per cycle", len(found), 1, fails)

        print("\n[a project that ships only configure.ac is bootstrapped, or says why not]")
        proj = os.path.join(d, "autotools")
        os.makedirs(proj)
        open(os.path.join(proj, "configure.ac"), "w").write("AC_INIT([x],[1])\n")
        kind, r = project_env._configure(proj, os.path.join(d, "b1"))
        check("it does not report the project generates nothing", kind is not None, True, fails)
        # Where the bootstrap works and yields a script the answer is "configure", which
        # is the better one; where it cannot run the answer names the bootstrap.
        check("it names a step it can account for",
              kind in ("autoreconf", "autogen.sh", "bootstrap", "configure"), True, fails)
        if not project_env._have("autoreconf"):
            check("and says the tool is absent rather than blaming the project",
                  "not installed" in (r.stderr or ""), True, fails)
            print("       reported: %s" % (r.stderr or "").strip())

        print("\n[a project carrying its own bootstrap is preferred over autoreconf]")
        proj2 = os.path.join(d, "withboot")
        os.makedirs(proj2)
        open(os.path.join(proj2, "configure.ac"), "w").write("AC_INIT([x],[1])\n")
        open(os.path.join(proj2, "bootstrap"), "w").write("#!/bin/sh\nexit 0\n")
        kind2, r2 = project_env._configure(proj2, os.path.join(d, "b2"))
        check("the project's own script wins over autoreconf", kind2, "bootstrap", fails)
        check("and a bootstrap that yields no script says so, rather than blaming the project",
              "produced no configure" in (r2.stderr or ""), True, fails)

        print("\n[a missing tool is never blamed on the project]")
        check("cmake is probed before it is run",
              "_have(\"cmake\")" in open(os.path.join(HERE, "..", "contract_synthesis",
                                                      "project_env.py")).read(), True, fails)

        print("\n[the walk is capped as well, for a tree no filter saves]")
        check("there is a cap", project_env.WALK_DIR_CAP > 0, True, fails)
        src = open(os.path.join(HERE, "..", "contract_synthesis", "project_env.py")).read()
        check("nothing globs with ** any more", "recursive=True" not in src, True, fails)
        check("the walk does not follow links", "followlinks=False" in src, True, fails)
    finally:
        shutil.rmtree(d, ignore_errors=True)

    print()
    if fails:
        for f in fails:
            print("FAILED: %s" % f)
        return 1
    print("ALL TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
