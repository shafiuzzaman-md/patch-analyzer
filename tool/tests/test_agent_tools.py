#!/usr/bin/env python3
"""test_agent_tools.py -- the agent reads the program through the tool's own tools, and only the program.

src_tools.py serves one tree over MCP; a path that resolves outside it is refused, a
search never leaves it. The CLI is run with those three tools allowed and every tool
of its own disallowed, since its permission rules confine Read but not Grep or Glob.
"""
import io, json, os, subprocess, sys, tempfile, shutil
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")     # the target these checks are written against
os.environ.setdefault("VP_HARNESS", "reference")   # never spend agent rounds in a test
sys.path.insert(0, os.path.dirname(HERE))
from agent import src_tools, claude_cli                                                    # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

tmp = tempfile.mkdtemp(prefix="vp_tools_")
try:
    root = os.path.join(tmp, "src"); os.makedirs(os.path.join(root, "lib"))
    with open(os.path.join(root, "lib", "buf.h"), "w") as fh:
        fh.write("struct buf { char *p; size_t n; };\nint buf_len(struct buf *b);\n")
    with open(os.path.join(tmp, "secret.c"), "w") as fh:
        fh.write("int the_candidate(void) { return 42; }\n")
    os.symlink(os.path.join(tmp, "secret.c"), os.path.join(root, "link.c"))
    t = src_tools.Tree(root)
    print("[the tree, and nothing outside it]")
    check("a file of the tree is read with line numbers", t.read("lib/buf.h", 2, 2) == "2\tint buf_len(struct buf *b);\n", repr(t.read("lib/buf.h", 2, 2)))
    check("a search finds it", "lib/buf.h:1:" in t.grep("struct buf"))
    check("a glob lists it", t.glob("**/*.h") == "lib/buf.h", repr(t.glob("**/*.h")))
    for bad in ("../secret.c", "/../secret.c", os.path.join(tmp, "secret.c"), "link.c"):
        try:
            t.read(bad); ok = False
        except ValueError:
            ok = True
        check(f"{bad!r} is refused", ok)
    try:
        t.grep("candidate", ".."); ok = False
    except ValueError:
        ok = True
    check("a search outside the tree is refused", ok)
    print("[the conversation over stdio]")
    reqs = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "read", "arguments": {"path": "lib/buf.h"}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "read", "arguments": {"path": "../secret.c"}}}]
    r = subprocess.run([sys.executable, src_tools.__file__, root], input="".join(json.dumps(q) + "\n" for q in reqs),
                       capture_output=True, text=True)
    replies = [json.loads(l) for l in r.stdout.splitlines() if l.strip()]
    check("the server answers each request in turn", [x["id"] for x in replies] == [1, 2, 3, 4], r.stdout[:300] + r.stderr[:300])
    check("it lists the three tools", sorted(x["name"] for x in replies[1]["result"]["tools"]) == ["glob", "grep", "read"])
    check("it reads inside and refuses outside", "struct buf" in replies[2]["result"]["content"][0]["text"]
          and replies[3]["result"].get("isError") and "outside" in replies[3]["result"]["content"][0]["text"])
    print("[the CLI's command line]")
    cfg = claude_cli.mcp_config_for(root, tmp)
    argv = claude_cli.claude_argv("p", mcp_config=cfg)
    check("with a source root the CLI gets the tool's server and only its tools",
          "--mcp-config" in argv and "--strict-mcp-config" in argv and argv[argv.index("--allowedTools") + 1] == claude_cli.SRC_TOOLS)
    dis = argv[argv.index("--disallowedTools") + 1].split(",")
    check("and every file tool of its own is disallowed", all(x in dis for x in ("Read", "Grep", "Glob", "Bash", "Write", "LS")), str(dis))
    check("the configuration names the server over the tree", json.load(open(cfg))["mcpServers"]["src"]["args"][-1] == os.path.abspath(root))
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("[the calls take turns, as many at once as the slots allow]")
import subprocess as sp, time
lock = os.path.join(tempfile.mkdtemp(prefix="vp_slots_"), "lock")
HOLD = "import os, sys, time; sys.path.insert(0, %r)\nfrom agent import claude_semaphore as c\nwith c.claude_slot(): print('in', flush=True); time.sleep(%s)"
def race(n_slots, holders=2, hold=1.5):
    env = dict(os.environ, VP_CLAUDE_LOCK=lock, VP_AGENT_SLOTS=str(n_slots))
    t0 = time.time()
    ps = [sp.Popen([sys.executable, "-c", HOLD % (os.path.dirname(HERE), hold)], env=env, stdout=sp.PIPE, text=True) for _ in range(holders)]
    for p in ps:
        p.wait()
    return time.time() - t0
serial, together = race(1), race(2)
check("one slot serialises two calls, two slots let them overlap", serial >= 2.8 and together < 2.6, f"1 slot {serial:.1f}s, 2 slots {together:.1f}s")
# every slot held here; the waiter does not choose which slot is freed, since callers may share a pid
import fcntl
fds = [os.open(lock if i == 0 else f"{lock}.{i}", os.O_CREAT | os.O_RDWR, 0o644) for i in range(4)]
for fd in fds:
    fcntl.flock(fd, fcntl.LOCK_EX)
env = dict(os.environ, VP_CLAUDE_LOCK=lock, VP_AGENT_SLOTS="4")
t0 = time.time()
p = sp.Popen([sys.executable, "-c", HOLD % (os.path.dirname(HERE), 0)], env=env, stdout=sp.PIPE, text=True)
time.sleep(0.6); fcntl.flock(fds[2], fcntl.LOCK_UN)
try:
    p.wait(timeout=6); waited = time.time() - t0
except sp.TimeoutExpired:
    p.kill(); waited = 99
check("a waiter takes whichever slot frees", waited < 4, f"{waited:.1f}s")
for fd in fds:
    os.close(fd)
# slot 0 left free while 1 and 2 are free too: a caller with three slots takes 2, then 1, and slot 0 last
fds = [os.open(lock if i == 0 else f"{lock}.{i}", os.O_CREAT | os.O_RDWR, 0o644) for i in range(3)]
env = dict(os.environ, VP_CLAUDE_LOCK=lock, VP_AGENT_SLOTS="3")
p = sp.Popen([sys.executable, "-c", HOLD % (os.path.dirname(HERE), 2)], env=env, stdout=sp.PIPE, text=True)
p.stdout.readline()
free0 = free2 = False
try:
    fcntl.flock(fds[0], fcntl.LOCK_EX | fcntl.LOCK_NB); free0 = True; fcntl.flock(fds[0], fcntl.LOCK_UN)
except OSError:
    pass
try:
    fcntl.flock(fds[2], fcntl.LOCK_EX | fcntl.LOCK_NB); free2 = True
except OSError:
    pass
p.wait()
check("slot 0 is taken last, so a caller with only slot 0 is not outrun", free0 and not free2, f"0 free {free0}, 2 free {free2}")
for fd in fds:
    os.close(fd)
shutil.rmtree(os.path.dirname(lock), ignore_errors=True)

# A round's cost comes from the CLI's report, and the round is recorded under the model
# that wrote the harness, not the small model the CLI uses for bookkeeping.
spent = {"claude-haiku-4-5-20251001": {"outputTokens": 900, "costUSD": 0.01},
         "claude-sonnet-4-5": {"outputTokens": 43642, "costUSD": 0.84}}
_, rec = claude_cli.record_usage(json.dumps({"result": "x", "usage": {"output_tokens": 43642},
                                             "total_cost_usd": 0.85, "modelUsage": spent}))
check("the model recorded is the one that did the work", rec.get("model") == "claude-sonnet-4-5",
      str(rec.get("model")))
check("the cost recorded is the call's own total", rec.get("cost_usd") == 0.85, str(rec.get("cost_usd")))
_, rec = claude_cli.record_usage("not a report")
check("an unreadable report breaks nothing", rec.get("parse_error") and rec.get("model") is None)

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
