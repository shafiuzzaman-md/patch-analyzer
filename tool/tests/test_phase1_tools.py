#!/usr/bin/env python3
"""test_phase1_tools.py -- the engine's instruments, as the agent is given them.

No instrument may name the candidate, and none admits a contract. The instruments are
offered only where a target is named, the budget refuses work once spent, and an
unknown tool is refused rather than dispatched.
"""
import inspect, io, json, os, sys, tempfile, shutil
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, os.path.dirname(HERE))
from agent import phase1_tools, claude_cli                                   # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

print("[the candidate is invisible to every instrument]")
src = inspect.getsource(phase1_tools)
body = src[src.index("class Instruments"):]
# `vulnerable` is the only module an instrument may name; `candidate` and `patched`
# belong to phase 2 and must not appear in phase 1's reach at all.
check("no instrument names the candidate", ".candidate" not in body and "patched" not in body,
      "an instrument that can reach the candidate would let a contract be fitted to it")
check("each instrument compiles the vulnerable module", "target.vulnerable" in body)
check("no instrument admits anything", "admit" not in body.lower().replace("admission", ""),
      "the instruments report; the round decides")

print("\n[the instruments are offered only where a target is named]")
tmp = tempfile.mkdtemp(prefix="vp_p1tools_")
try:
    root = os.path.join(tmp, "src"); os.makedirs(root)
    with open(os.path.join(root, "a.c"), "w") as fh:
        fh.write("int f(void){return 0;}\n")

    cfg = claude_cli.mcp_config_for(root, tmp)
    named = json.load(open(cfg))["mcpServers"]
    check("without a target only the source server is served", set(named) == {"src"}, str(sorted(named)))
    argv = claude_cli.claude_argv("p", mcp_config=cfg)
    allowed = argv[argv.index("--allowedTools") + 1]
    check("and the instruments are not allowed", "mcp__vp__" not in allowed, allowed)

    cfg2 = claude_cli.mcp_config_for(root, tmp, target="strntol", work=os.path.join(tmp, "w"), budget=60)
    named2 = json.load(open(cfg2))["mcpServers"]
    check("with a target both servers are served", set(named2) == {"src", "vp"}, str(sorted(named2)))
    args = named2["vp"]["args"]
    check("the instrument server is told the target, the work root and the budget",
          args[1] == "strntol" and args[3] == "60", str(args))
    argv2 = claude_cli.claude_argv("p", mcp_config=cfg2, instruments=True)
    allowed2 = argv2[argv2.index("--allowedTools") + 1]
    for t in ("build", "slice", "validate", "explore", "inspect"):
        check(f"{t} is allowed", f"mcp__vp__{t}" in allowed2)
    check("and the CLI's own tools are still disallowed", "--disallowedTools" in argv2)

    print("\n[the budget bounds the loop]")
    inst = phase1_tools.Instruments.__new__(phase1_tools.Instruments)
    inst.root = os.path.join(tmp, "w"); os.makedirs(inst.root, exist_ok=True)
    inst.calls = 0
    import time
    inst.deadline = time.time() + 120
    check("a call inside the budget is allowed what it asks for", inst._spend(30) == 30)
    check("and is capped by what is left", inst._spend(9999) <= 120, str(inst._spend(9999)))
    inst.deadline = time.time() - 1
    try:
        inst._spend(10); spent = False
    except RuntimeError as e:
        spent = "budget" in str(e)
    check("a spent budget refuses, and says to submit what it has", spent)

    print("\n[an unknown tool is refused, not dispatched]")
    check("inspect refuses before any run", "call explore first" in inst.inspect("x"))
    try:
        inst.call("compile_the_candidate", {}); refused = False
    except ValueError as e:
        refused = "no tool" in str(e)
    check("an instrument that does not exist is refused", refused)

    print("\n[the server speaks MCP]")
    out = io.StringIO()
    reqs = "\n".join(json.dumps(r) for r in (
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    ))
    phase1_tools.serve(inst, io.StringIO(reqs), out)
    got = [json.loads(l) for l in out.getvalue().strip().split("\n")]
    check("it initializes as the vp server", got[0]["result"]["serverInfo"]["name"] == "vp")
    names = {t["name"] for t in got[1]["result"]["tools"]}
    check("and lists exactly the five instruments",
          names == {"build", "slice", "validate", "explore", "inspect"}, str(sorted(names)))
    described = all(len(t["description"]) > 60 for t in got[1]["result"]["tools"])
    check("each carries a description the agent can act on", described)
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
