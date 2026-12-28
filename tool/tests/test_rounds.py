#!/usr/bin/env python3
"""The agent's round budget runs out. The scripted proposer's first two harnesses
are wrong and its third is the reference, so a budget of two rounds is exhausted
one round short of admission. The run must then say so, name the last signal,
and leave no contract and no kept harness behind. Then verify.py, whose default
derivation is the agent's, with a stub agent (`cat`, the prompt echoed back as the
reply) and one round: it must close with SYNTHESIS_BUDGET_EXHAUSTED as its output.
"""
import os, re, subprocess, sys, tempfile, shutil
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")     # the target these checks are written against
os.environ.setdefault("VP_HARNESS", "reference")   # never spend agent rounds in a test
import signals as SIG                                                              # noqa: E402

N = int(os.environ.get("VP_N", "2"))
fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

print(f"[the scripted proposer with a budget of 2 rounds at N={N}]")
tmp = tempfile.mkdtemp(prefix="vp_rounds_")
try:
    env = dict(os.environ, VP_TARGET="strntol", VP_WORK_ROOT=tmp)
    r = subprocess.run([sys.executable, L.script("synthesize.py"), str(N), "--scripted", "--rounds", "2"],
                       capture_output=True, text=True, env=env)
    out = r.stdout + r.stderr
    rounds = re.findall(r"^\s*round (\d+): (\w+)", out, re.M)
    check("exit status 1, no contract", r.returncode == 1, f"exit {r.returncode}")
    check("two rounds ran, each refused under a harness signal",
          len(rounds) == 2 and all(s in SIG.HARNESS for _, s in rounds), str(rounds))
    check("the run says the budget ran out and names the last signal",
          rounds and re.search(rf"^SYNTHESIS_BUDGET_EXHAUSTED: no contract after 2 of 2 round\(s\); "
                               rf"the last signal was {rounds[-1][1]}", out, re.M),
          out[-400:])
    check("no contract was admitted", "ADMITTED" not in out and "contract admitted" not in out)
    check("no other status line is printed", "NO CONTRACT" not in out)
    left = [f for f in os.listdir(tmp) if f.startswith("contract_") or f.endswith("_agent.c")]
    check("no contract file and no kept harness were written", not left, str(left))
    synth = os.path.join(tmp, f"synth_strntol_N{N}")
    check("the synthesis tree records the rounds", os.path.isdir(synth) and len(os.listdir(synth)) >= 1)
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print(f"\n[verify.py with a stub agent, VP_AGENT=cat, a budget of 1 round at N={N}]")
tmp = tempfile.mkdtemp(prefix="vp_rounds_")
try:
    env = dict(os.environ, VP_TARGET="strntol", VP_WORK_ROOT=tmp, VP_AGENT="cat", VP_HARNESS="agent")
    r = subprocess.run([sys.executable, L.script("verify.py"), "--target", "strntol", "--candidate", "patched",
                        "--n", str(N), "--rounds", "1"], capture_output=True, text=True, env=env)
    out = r.stdout + r.stderr
    check("the agent, not the reference harness, derived", "the agent writes the harness" in out, out[:300])
    check("the stub agent was used", "proposer: cat" in out, out[:600])
    check("one round ran", len(re.findall(r"^\s*round (\d+): (\w+)", out, re.M)) == 1, out[-600:])
    check("the output is SYNTHESIS_BUDGET_EXHAUSTED and exit status 2",
          re.search(r"^=== verification output: SYNTHESIS_BUDGET_EXHAUSTED", out, re.M) and r.returncode == 2,
          f"exit {r.returncode}  " + out[-400:])
    check("no verdict was printed", not re.search(r"^(NO )?VERDICT:", out, re.M))
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
