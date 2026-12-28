#!/usr/bin/env python3
"""A replay driver that exits 0 after answering fewer inputs than it was fed is reported as stopped part way,
not as a witness line it could not take (a program whose off-object writes overwrite the driver's own
input buffer answers a few of its inputs and exits 0). With apart
the run is repeated with each run in a child; a true 'skip' line with every input answered still yields None."""
import os, stat, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common"))
from contract_synthesis import contract as C
import engine

FAILS = 0


def check(what, ok, detail=""):
    global FAILS
    print(("  ok:   " if ok else "  FAIL: ") + what + ("" if ok or not detail else f"  [{detail}]"))
    FAILS += 0 if ok else 1


REC = "0 1 -1 100 117696 0 0 1 bt=40d1ed,401bad pc=401bad fa=7fbb26eec000"
CLEAN = "0 0 -1 4 0 0 0 0"


def driver(path, body):
    with open(path, "w") as fh:
        fh.write("#!/bin/bash\n" + body)
    os.chmod(path, stat.S_IRWXU)
    return path


tmp = tempfile.mkdtemp(prefix="short_answer_")
# answers two of what it is fed, then exits 0 (its state broken); with VP_RUN_APART=1 it answers every line
short = driver(os.path.join(tmp, "short.sh"), f'''
n=0
while IFS= read -r line; do
  n=$((n+1))
  if [ -z "$VP_RUN_APART" ] && [ $n -gt 2 ]; then exit 0; fi
  if [ $n = 1 ]; then echo "{REC}"; else echo "{CLEAN}"; fi
done
exit 0
''')
# answers every line, 'skip' for the second
skipper = driver(os.path.join(tmp, "skip.sh"), f'''
n=0
while IFS= read -r line; do
  n=$((n+1))
  if [ $n = 2 ]; then echo skip; else echo "{CLEAN}"; fi
done
exit 0
''')
lines = ["0000", "0100", "0200", "0300"]

print("\n[a driver that exits 0 part way, without apart]")
try:
    got = list(C._replay_lines(short, lines, os.path.join(tmp, "r1")))
    check("is refused", False, repr(got))
except engine.BuildError as e:
    s = str(e)
    check("is refused as stopped part way", "answered 2 of 4" in s or "2 record(s) for 4 input(s)" in s, s[:300])
    check("the refusal is not a witness-line refusal", "could not take" not in s, s[:300])
    check("the refusal names the off-object accesses of the last answer", "off the object" in s, s[:300])

print("\n[the same driver with apart]")
try:
    got = list(C._replay_lines(short, lines, os.path.join(tmp, "r2"), apart=True))
    check("every input is answered on the second run", len(got) == 4 and all(g is not None for g in got), repr(got)[:200])
    check("the first answer is the fault record", got[0] is not None and got[0].faulted == 1, repr(got[0])[:200])
except engine.BuildError as e:
    check("every input is answered on the second run", False, str(e)[:300])

print("\n[a driver that answers every input, 'skip' for one]")
try:
    got = list(C._replay_lines(skipper, lines, os.path.join(tmp, "r3")))
    check("yields None for the skipped input and records for the rest",
          len(got) == 4 and got[1] is None and all(got[i] is not None for i in (0, 2, 3)), repr(got)[:200])
except engine.BuildError as e:
    check("yields None for the skipped input and records for the rest", False, str(e)[:300])

print("\n[the bound validation runs the replay apart]")
src = open(os.path.join(os.path.dirname(HERE), "contract_synthesis", "contract.py")).read()
i = src.find("def validate_bound_sink(")
j = src.find("\ndef ", i + 10)
body = src[i:j]
check("validate_bound_sink passes apart=True to every _replay_lines call",
      body.count("_replay_lines(") >= 2 and body.count("_replay_lines(") == body.count("apart=True"),
      f"{body.count('_replay_lines(')} calls, {body.count('apart=True')} apart")

print(f"\n{FAILS} failure(s)")
sys.exit(1 if FAILS else 0)
