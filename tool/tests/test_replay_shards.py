#!/usr/bin/env python3
"""A long replay feed is dealt in contiguous slices to several driver processes and the answers joined in feed
order are what one process writes; a full domain that would not fit the time even so is not enumerated (the paths'
witnesses are replayed instead); a replay the time limit cut while it was answering is a budget with its rate, and
one input is named only where a process hung on it."""
import os, stat, sys, tempfile, filecmp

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


def driver(path, body):
    with open(path, "w") as fh:
        fh.write("#!/bin/bash\n" + body)
    os.chmod(path, stat.S_IRWXU)
    return path


tmp = tempfile.mkdtemp(prefix="replay_shards_")
# one record per line, its fields a function of the line; 'skip' for a line ending in 7
echo = driver(os.path.join(tmp, "echo.sh"), '''
while IFS= read -r line; do
  v=$((16#$line))
  if [ $((v % 16)) = 7 ]; then echo skip; else echo "$((v % 2)) 0 $((v % 5 - 1)) $((v % 9)) 0 0 0 0"; fi
done
exit 0
''')
slow = driver(os.path.join(tmp, "slow.sh"), '''
while IFS= read -r line; do sleep 0.05; echo "0 0 -1 4 0 0 0 0"; done
exit 0
''')
hang = driver(os.path.join(tmp, "hang.sh"), '''
n=0
while IFS= read -r line; do n=$((n+1)); if [ $n = 4 ]; then sleep 600; fi; echo "0 0 -1 4 0 0 0 0"; done
exit 0
''')
mute = driver(os.path.join(tmp, "mute.sh"), "sleep 600\n")
twice = driver(os.path.join(tmp, "twice.sh"), '''
n=0
while IFS= read -r line; do n=$((n+1)); echo "0 0 -1 4 0 0 0 0"; if [ $n = 1 ]; then echo "0 0 -1 4 0 0 0 0"; fi; done
exit 0
''')
lines = [f"{v:04x}" for v in range(1003)]

print("\n[slices]")
check("the slices are contiguous and cover the feed", C._shard_sizes(1003, 8) == [126, 126, 126, 125, 125, 125, 125, 125])
check("no more slices than lines", C._shard_sizes(3, 8) == [1, 1, 1])
check("the default is 8 processes", C.replay_shards() == 8 or "VP_REPLAY_SHARDS" in os.environ)

print("\n[the joined answers are the single process's]")
C.SHARD_MIN = 1 << 16
one = list(C._replay_lines(echo, lines, os.path.join(tmp, "one")))
check("a feed below SHARD_MIN runs in one process", not os.path.exists(os.path.join(tmp, "one", "out.0.txt")))
C.SHARD_MIN = 10
for k in (2, 5, 8):
    os.environ["VP_REPLAY_SHARDS"] = str(k)
    w = os.path.join(tmp, f"k{k}")
    got = list(C._replay_lines(echo, lines, w))
    check(f"{k} processes: out.txt is byte-identical", filecmp.cmp(os.path.join(tmp, "one", "out.txt"),
                                                                   os.path.join(w, "out.txt"), shallow=False))
    check(f"{k} processes: the records and skips are the same, in order", got == one, f"{len(got)} vs {len(one)}")
    check(f"{k} processes ran", os.path.exists(os.path.join(w, f"out.{k - 1}.txt"))
          and not os.path.exists(os.path.join(w, f"out.{k}.txt")))
check("skips are yielded as None", one[7] is None and one[0] is not None)

print("\n[a slice that answers twice for one input]")
os.environ["VP_REPLAY_SHARDS"] = "4"
try:
    list(C._replay_lines(twice, lines[:40], os.path.join(tmp, "tw")))
    check("is refused", False)
except engine.BuildError as e:
    check("is refused, not joined into a shifted stream", "other than once per input" in str(e), str(e)[:200])

print("\n[a replay the limit cuts while it answers]")
os.environ["VP_REPLAY_TIME"] = "2"
for name, k in (("one process", 1), ("four processes", 4)):
    os.environ["VP_REPLAY_SHARDS"] = str(k)
    C.SHARD_MIN = 10 if k > 1 else 1 << 16
    try:
        list(C._replay_lines(slow, lines[:400], os.path.join(tmp, f"slow{k}")))
        check(f"{name}: is refused", False)
    except C.ReplayBudget as e:
        s = str(e)
        check(f"{name}: is a budget with the count and the rate",
              "answered" in s and "of 400 inputs in the limit" in s and "per second" in s, s[:200])
        check(f"{name}: no input is named", "did not return" not in s, s[:200])
    except engine.BuildError as e:
        check(f"{name}: is a budget", False, str(e)[:200])

print("\n[a process that hangs on one input]")
os.environ["VP_REPLAY_TIME"] = "3"
os.environ["VP_REPLAY_SHARDS"] = "1"
C.SHARD_MIN = 1 << 16
try:
    list(C._replay_lines(hang, lines[:20], os.path.join(tmp, "hang")))
    check("is refused", False)
except C.ReplayBudget as e:
    check("is not a budget", False, str(e)[:200])
except engine.BuildError as e:
    s = str(e)
    check("names the input it hung on, in the words the single process always used",
          "input 4 of 20, '0003', did not return; the 3 before it did" in s, s[:200])
os.environ["VP_REPLAY_TIME"] = "2"
try:
    list(C._replay_lines(mute, lines[:20], os.path.join(tmp, "mute")))
    check("a driver that answers nothing is refused", False)
except C.ReplayBudget as e:
    check("a driver that answers nothing is not a budget", False, str(e)[:200])
except engine.BuildError as e:
    check("a driver that answers nothing names the first input", "input 1 of 20, '0000', did not return" in str(e), str(e)[:200])
C.HANG_QUIET = 1.0

print("\n[the rate and the choice of the full replay]")
os.environ["VP_REPLAY_TIME"] = "1800"
C.RATE_PROBE = 200
r = C.replay_rate(echo, 2, os.path.join(tmp, "rate"))
check("the probe gives answers per second", r is not None and r > 0, repr(r))
check("a driver that does not answer gives no rate", C.replay_rate(mute.replace("mute", "absent"), 2, os.path.join(tmp, "r0")) is None)
src = open(os.path.join(os.path.dirname(HERE), "contract_synthesis", "contract.py")).read()
i = src.find("def validate_bound_sink("); body = src[i:src.find("\ndef ", i + 10)]
check("validate_bound_sink asks the rate only above SHARD_MIN", "if full and domain > SHARD_MIN:" in body)
check("a domain that would not fit is not enumerated and the scope says so",
      "full = False" in body and "so it is not enumerated" in body and '+ slow' in body)
check("the estimate counts the processes", "rate * replay_shards()" in body)
check("the caller names a budget as one", "the native replay ran out of its time: " in src)
check("FULL_REPLAY_LIMIT is unchanged", C.FULL_REPLAY_LIMIT == 1 << 24)
# 1,651,367 answers in 1800 s
rate = 1651367 / 1800
need = (1 << 24) / (rate * 8)
check("About 2286 s, past 0.8 of 1800 s, so witnesses", 2200 < need < 2400 and need > 0.8 * 1800, f"{need:.0f}")
check("on 16 processes it fits (1143 s)", (1 << 24) / (rate * 16) < 0.8 * 1800)

print(f"\n{FAILS} failure(s)")
print("ALL TESTS PASSED" if not FAILS else f"{FAILS} FAILED")
sys.exit(1 if FAILS else 0)
