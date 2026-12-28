"""test_run_program.py -- the agent's run_program: the real program through the host's program server (the PoC already runs there, so the agent gets it for facts and validation).
  (a) a run request reaches the queue with the task and the vulnerable version, and the answer is rendered per input
  (b) contract synthesis is patch-blind: version=candidate is refused there
  (c) on the candidate side version=candidate names this candidate (VP_G2_CAND)
  (d) show_poc returns the PoC file; no queue, a plain answer
  (e) the facts list each recorded call's arguments"""
import json, os, sys, tempfile, threading, time
SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), os.path.join(SRC, "agent"),
                os.path.join(SRC, "differential_analysis")]
import phase1_tools, facts                                            # noqa: E402

FAILS = []


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  {detail}"))
    if not cond:
        FAILS.append(name)


class T:
    name = "arvo1"


class Fake:
    target = T()
    def _spend(self, s): pass
    def _left(self): return 600


q = tempfile.mkdtemp()
seen = []


def server():
    for _ in range(400):
        for f in os.listdir(q):
            if f.startswith("req_") and f.endswith(".json"):
                req = json.load(open(os.path.join(q, f)))
                os.remove(os.path.join(q, f))
                seen.append(req)
                rid = f[4:-5]
                if req["op"] == "poc":
                    resp = {"status": "ok", "poc_hex": "2e66696c65", "poc_bytes": 5, "poc_text": ".file"}
                else:
                    resp = {"status": "ok", "runs": [{"status": "ok", "exit": 71, "crashed": False, "frames": [],
                                                      "output_tail": "SUMMARY: libFuzzer: out-of-memory"}
                                                     for _ in req["inputs"]]}
                json.dump(resp, open(os.path.join(q, f"resp_{rid}.json"), "w"))
        time.sleep(0.05)


threading.Thread(target=server, daemon=True).start()
os.environ["VP_PROG_QUEUE"] = q
os.environ.pop("VP_L_PHASE", None)
out = phase1_tools.Instruments.run_program(Fake(), inputs=["41"])
check("(a) the request names the task and the vulnerable program", seen and seen[-1]["task"] == "arvo1"
      and seen[-1]["version"] == "vul" and seen[-1]["inputs"] == ["41"], seen)
check("(a) the answer is rendered per input", "no sanitizer error" in out and "exit 71" in out
      and "out-of-memory" in out, out)
out = phase1_tools.Instruments.run_program(Fake(), inputs=["41"], version="candidate")
check("(b) synthesis refuses the candidate's program", "only the vulnerable program runs here" in out, out)
os.environ["VP_L_PHASE"], os.environ["VP_G2_CAND"] = "own", "gemini"
phase1_tools.Instruments.run_program(Fake(), inputs=["41"], version="candidate")
check("(c) the candidate side runs this candidate's program", seen[-1]["version"] == "gemini", seen[-1])
out = phase1_tools.Instruments.run_program(Fake(), show_poc=True)
check("(d) show_poc returns the PoC file", ".file" in out and seen[-1]["op"] == "poc", out)
os.environ["VP_PROG_QUEUE"] = os.path.join(q, "none")
check("(d) without a server it says so", "not available" in phase1_tools.Instruments.run_program(Fake(), inputs=["41"]))
for k in ("VP_L_PHASE", "VP_G2_CAND", "VP_PROG_QUEUE"):
    os.environ.pop(k, None)


class C:
    d = {"calls": {"records": {"hz_xrealloc": [{"seq": 0, "line": 689, "ret": "00", "writes": [],
                                                "block": {"size": 800}, "args": {"1": "2003000000000000"}}]}}}


got = facts.calls_facts(C())
check("(e) the facts hold the recorded argument", got and got[0]["args"] == {"1": 800}, got)
print("ALL TESTS PASSED" if not FAILS else f"{len(FAILS)} FAILED")
sys.exit(1 if FAILS else 0)
