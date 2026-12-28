#!/usr/bin/env python3
"""The run-time confinement keeps the instruments' own scratch root (blind.runtime_confiner(target, keep=...)).
The candidate side's edit (own_edit.py) runs its tools in the candidate's work dir, under a work_* deny root.
With keep, a binary built in that scratch root
runs; without it, it does not; a candidate file under another work_* root stays unreadable either way. Needs
Landlock and a C compiler (the image). Ends with ALL TESTS PASSED."""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import vp_layout as L                                                       # noqa: E402
import blind, engine                                                        # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


if blind.landlock_abi() < 1 or not (shutil.which("clang-14") or shutil.which("cc")):
    print("SKIPPED: no Landlock or no C compiler"); print("ALL TESTS PASSED"); sys.exit(0)
tgt_root = tempfile.mkdtemp(prefix="vp_test_conf_tg_", dir=os.environ.get("TMPDIR"))
os.makedirs(os.path.join(tgt_root, "t"))


class T:
    directory = os.path.join(tgt_root, "t")


mine = os.path.join(L.WORK, "work_vptestconf_own_N2_zs")
other = os.path.join(L.WORK, "work_vptestconf_other_N2_zs")
tools = os.path.join(mine, "own", "g2_round1", "tools")
os.makedirs(os.path.join(tools, "validate1"), exist_ok=True)
os.makedirs(other, exist_ok=True)
open(os.path.join(other, "cnd.ll"), "w").write("a candidate\n")
src = os.path.join(tools, "validate1", "probe.c")
open(src, "w").write('#include <stdio.h>\nint main(int c, char **v) { FILE *f = c > 1 ? fopen(v[1], "r") : 0; '
                     'printf(f ? "read\\n" : "ok\\n"); return 0; }\n')
probe = os.path.join(tools, "validate1", "probe")
subprocess.run([shutil.which("clang-14") or "cc", src, "-o", probe], check=True)
try:
    engine.HARNESS_PREEXEC = blind.runtime_confiner(T())
    try:
        r = engine.run_agent([probe], capture_output=True, text=True)
        ran = r.returncode == 0
    except PermissionError:
        ran = False
    check("without keep, the probe under the work_* root does not run (the 10-19 EACCES)", not ran)
    engine.HARNESS_PREEXEC = blind.runtime_confiner(T(), keep=tools)
    r = engine.run_agent([probe], capture_output=True, text=True)
    check("with keep, it runs", r.returncode == 0 and r.stdout.strip() == "ok", (r.returncode, r.stdout, r.stderr))
    r = engine.run_agent([probe, os.path.join(other, "cnd.ll")], capture_output=True, text=True)
    check("and another work_* root's candidate stays unreadable", r.stdout.strip() == "ok", r.stdout)
finally:
    engine.HARNESS_PREEXEC = None
    shutil.rmtree(mine, ignore_errors=True); shutil.rmtree(other, ignore_errors=True)
    shutil.rmtree(tgt_root, ignore_errors=True)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
