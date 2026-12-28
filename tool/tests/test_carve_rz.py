#!/usr/bin/env python3
"""A carve's redzone reaches every phase of a run.

CarveProposer records the redzone the carve's real layout needs in carve_plan.json beside
the carve, and targetspec adopts it at import, before engine reads VP_RZ, so the contract
and every later run on it agree. It only ever widens the default. engine.adopt_rz makes
it take effect in the process that derived it.

Standalone; ends with ALL TESTS PASSED.
"""
import json, os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
fails = 0


def check(cond, msg):
    global fails
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        fails += 1


def rz_in_fresh_process(target_dir, vp_rz=None):
    """engine.RZ as a fresh phase process sees it, with VP_TARGET=strntol at `target_dir`."""
    env = dict(os.environ, VP_TARGET="strntol", VP_TARGET_DIR=target_dir)
    env.pop("VP_RZ", None)
    if vp_rz is not None:
        env["VP_RZ"] = str(vp_rz)
    code = ("import sys; sys.path.insert(0, %r); import engine, os; "
            "print(engine.RZ, os.environ.get('VP_RZ'))" % os.path.join(SRC, "common"))
    r = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True)
    if r.returncode:
        print("    " + r.stderr.strip().splitlines()[-1] if r.stderr.strip() else "    (no output)")
        return None, None
    rz, env_rz = r.stdout.split()
    return int(rz), (None if env_rz == "None" else env_rz)


src_dir = os.path.join(L.TARGETS, "strntol")
tmp = tempfile.mkdtemp(prefix="vp_rz_")
tdir = os.path.join(tmp, "strntol")
shutil.copytree(src_dir, tdir)

check(rz_in_fresh_process(tdir) == (8, None), "no carve_plan.json: the default redzone (8)")

with open(os.path.join(tdir, "carve_plan.json"), "w") as fh:
    json.dump({"rz": 24, "split": True}, fh)
check(rz_in_fresh_process(tdir) == (24, "24"),
      "carve_plan.json rz 24: a fresh phase adopts it before engine reads VP_RZ")
check(rz_in_fresh_process(tdir, vp_rz=64) == (64, "64"),
      "a wider VP_RZ set by hand is kept: the carve only ever widens the redzone")

with open(os.path.join(tdir, "carve_plan.json"), "w") as fh:
    fh.write("not json")
check(rz_in_fresh_process(tdir) == (8, None), "an unreadable carve_plan.json is ignored")

sys.path.insert(0, os.path.join(SRC, "common"))
os.environ["VP_TARGET"] = "strntol"
import engine                                                    # noqa: E402
was = engine.RZ
check(engine.adopt_rz(24) == 24 and engine.RZ == 24 and os.environ.get("VP_RZ") == "24",
      "engine.adopt_rz makes the redzone take effect in this process and its phases")
engine.adopt_rz(was)

shutil.rmtree(tmp, ignore_errors=True)
print()
if fails:
    print("%d CHECK(S) FAILED" % fails)
    sys.exit(1)
print("ALL TESTS PASSED")
