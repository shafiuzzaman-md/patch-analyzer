#!/usr/bin/env python3
"""Every native replay runs under a memory bound and a wall-clock bound (common/native_limit.py), and a run
the bound stopped says so. Children here are python3 and sleep, so the checks run on the host and in the image."""
import os, subprocess, sys, tempfile, time
SRC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(SRC, "common"))
os.environ["VP_REPLAY_POLL_S"] = "0.2"
import native_limit as NL  # noqa: E402

fails = []


def check(name, ok):
    print(("ok:   " if ok else "FAIL: ") + name)
    if not ok:
        fails.append(name)


ALLOC = "import time; a = bytearray(300 * 1024 * 1024); a[::4096] = b'x' * len(a[::4096]); time.sleep(20)"
PY = sys.executable

# 1. a child past the memory bound is stopped and the result names the bound
t0 = time.monotonic()
r = NL.run([PY, "-c", ALLOC], mem_mb=100, capture_output=True, text=True)
el = time.monotonic() - t0
check("memory: the child is stopped within seconds", el < 15)
check("memory: vp_limit is memory", r.vp_limit == "memory")
check("memory: the text names the bound and the variable", "100 MiB resident" in (r.vp_limit_text or "")
      and "VP_REPLAY_MEM_MB" in (r.vp_limit_text or ""))
check("memory: the child's status is a signal", r.returncode < 0)
check("memory: the text is the last line of the captured stderr", r.stderr.rstrip("\n").endswith(r.vp_limit_text or "?"))
check("memory: limit_text reads the sentence off a bare result too",
      NL.limit_text(subprocess.CompletedProcess(["x"], -9, "", r.stderr)) == r.vp_limit_text)

# 2. a child within the bound runs with nothing appended
r = NL.run([PY, "-c", "print('ok')"], mem_mb=100, capture_output=True, text=True)
check("within: exit 0 and the output", r.returncode == 0 and r.stdout == "ok\n")
check("within: no limit and an empty stderr", r.vp_limit is None and r.vp_limit_text is None and r.stderr == "")
r = NL.run(["cat"], input="abc", capture_output=True, text=True)
check("input= is fed as subprocess.run feeds it", r.stdout == "abc")
try:
    NL.run(["false"], check=True)
    check("check=True raises as subprocess.run does", False)
except subprocess.CalledProcessError:
    check("check=True raises as subprocess.run does", True)

# 3. the default wall clock returns the stopped result; a caller's own timeout keeps raising
t0 = time.monotonic()
r = NL.run(["sleep", "30"], timeout=1.5, raise_on_timeout=False, capture_output=True, text=True)
check("time: stopped near the bound", 1 < time.monotonic() - t0 < 10)
check("time: vp_limit is time and the text names the bound", r.vp_limit == "time" and "1.5 s" in r.vp_limit_text
      and "VP_REPLAY_TIMEOUT_S" in r.vp_limit_text)
try:
    NL.run(["sleep", "30"], timeout=1)
    check("a caller's timeout raises TimeoutExpired as subprocess.run does", False)
except subprocess.TimeoutExpired:
    check("a caller's timeout raises TimeoutExpired as subprocess.run does", True)
os.environ["VP_REPLAY_TIMEOUT_S"] = "1"
r = NL.run(["sleep", "30"], capture_output=True)
del os.environ["VP_REPLAY_TIMEOUT_S"]
check("the default bound is read at call time and returns the result", r.vp_limit == "time")
check("bytes mode: the text is appended as bytes", isinstance(r.stderr, bytes) and r.stderr.rstrip(b"\n").endswith(r.vp_limit_text.encode()))

# 4. the bound covers descendants: a shell whose child allocates is stopped as a group
pidfile = tempfile.mktemp(prefix="replay_limit_")
child = f"{PY} -c \"import os,time; open({pidfile!r},'w').write(str(os.getpid())); {ALLOC}\""
r = NL.run(["bash", "-c", child], mem_mb=100, capture_output=True, text=True)
check("descendants: the tree's memory is what is bounded", r.vp_limit == "memory")
time.sleep(0.5)
alive = False
try:
    gp = int(open(pidfile).read())
    os.kill(gp, 0)
    alive = True
except (OSError, ValueError):
    alive = False
check("descendants: the allocating grandchild is gone with its group", not alive)
try:
    os.unlink(pidfile)
except OSError:
    pass

# 5. the default memory bound is read from the environment at call time
os.environ["VP_REPLAY_MEM_MB"] = "100"
r = NL.run([PY, "-c", ALLOC], capture_output=True, text=True)
del os.environ["VP_REPLAY_MEM_MB"]
check("VP_REPLAY_MEM_MB sets the default bound", r.vp_limit == "memory" and "100 MiB" in r.vp_limit_text)
check("the shipped defaults are 16384 MiB and 900 s", NL.mem_bound_mb() == 16384 and NL.time_bound_s() == 900)

# 6. the launch sites use it (read off the source, as test_probe_wording reads widen.py)
eng = open(os.path.join(SRC, "common", "engine.py")).read()
i = eng.find("def run_agent(")
check("engine.run_agent runs under the bounds", i >= 0 and "return native_limit.run(cmd, **kw)" in eng[i:i + 700])
con = open(os.path.join(SRC, "contract_synthesis", "contract.py")).read()
j = con.find("def _why_stopped(")
check("_why_stopped names the bound before stderr", j >= 0 and "native_limit.limit_text(r)" in con[j:j + 400]
      and con[j:j + 1200].find("native_limit.limit_text(r)") < con[j:j + 1200].find("err = (r.stderr or"))
check("_san_run does not rerun a run the bound stopped", 'and not getattr(r, "vp_limit", None)' in con[con.find("def _san_run("):con.find("def _san_run(") + 900])
en = open(os.path.join(SRC, "differential_analysis", "enumerate_native.py")).read()
check("the twin runs under the bounds and a stop is named", en.count("native_limit.run(") == 2
      and 'raise RuntimeError("the twin stopped: " + r.vp_limit_text)' in en)
check("a sanitizer replay the bound stopped is not read as clean", 'out[i] = "stopped: " + r.vp_limit_text' in en)
ft = open(os.path.join(SRC, "contract_synthesis", "from_task.py")).read()
check("the PoC search driver runs under the bounds and is not retried after a stop",
      "native_limit.run(cmd + [str(n)]" in ft and "if r.vp_limit or r.returncode == 0" in ft and "r.vp_limit_text}; no input taken" in ft)
check("no harness binary is launched by a bare subprocess.run in those modules",
      "subprocess.run([binary]" not in en and "subprocess.run(cmd + [str(n)]" not in ft)

# 7. through the tool's own entry points where they import here
try:
    sys.path.insert(0, os.path.join(SRC, "contract_synthesis"))
    import engine  # noqa: E402
    r = engine.run_agent([PY, "-c", "print(1)"], capture_output=True, text=True)
    check("engine.run_agent returns a bounded result", r.returncode == 0 and hasattr(r, "vp_limit") and r.vp_limit is None)
    import contract  # noqa: E402
    fake = subprocess.CompletedProcess(["replay"], -9, "", "noise\n" + NL.memory_text(16384, 170000, 1650) + "\n")
    check("_why_stopped reports the bound for a stopped driver", contract._why_stopped(fake) == NL.memory_text(16384, 170000, 1650))
    fake2 = subprocess.CompletedProcess(["replay"], -11, "", "")
    check("_why_stopped keeps the signal reading otherwise", "SIGSEGV" in contract._why_stopped(fake2))
except Exception as e:  # noqa: BLE001  the host may lack the engine's tool chain
    print(f"-- engine and contract not importable here ({str(e)[:80]}); the entry-point checks run in the image")

print("FAILURES: " + "; ".join(fails) if fails else "ALL TESTS PASSED")
sys.exit(1 if fails else 0)
