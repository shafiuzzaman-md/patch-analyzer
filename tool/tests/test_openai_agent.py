#!/usr/bin/env python3
"""test_openai_agent.py -- the agent through any OpenAI-compatible endpoint, with the same tools.

A fake chat-completions server, started here on localhost, plays the model from a script of
turns, so no real API and no key is used. The loop runs the model's tool calls through the
real src_tools.py and phase1_tools.py, confined as the claude CLI confines them: a tool
outside the allowlist and a read outside the source tree are refused, the refusal being the
model's to read, and the instruments compile against the view they are given. Malformed
calls and a reply with no tool call end nothing; an endpoint or model that is not named
stops the run before any round; the bounds hold; and the reply is the claude path's, so
synthesize.py admits a contract from it.
"""
import dataclasses, http.server, json, os, shutil, socket, subprocess, sys, tempfile, threading, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")     # the target these checks are written against
os.environ.setdefault("VP_HARNESS", "reference")   # never spend agent rounds in a test
sys.path.insert(0, os.path.dirname(HERE))
from agent import claude_cli, openai_agent, phase1_tools, src_tools          # noqa: E402
import targetspec, synthesize                                                 # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


class Fake:
    """A chat-completions endpoint that answers from a script of turns and keeps every request."""

    def __init__(self):
        self.turns, self.seen = [], []
        fake = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                fake.seen.append({"auth": self.headers.get("Authorization"), "body": json.loads(body or b"{}")})
                turn = fake.turns.pop(0) if fake.turns else say("(the script is spent)")
                time.sleep(turn.get("delay", 0))
                out = turn["raw"] if "raw" in turn else json.dumps(turn["body"]).encode()
                self.send_response(turn.get("status", 200))
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                try:
                    self.wfile.write(out)
                except OSError:
                    pass                            # the client gave up waiting, as it should

            def log_message(self, *a):
                pass
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}/v1/chat/completions"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()


def say(content=None, *calls, model="fake-model-1", finish=None, usage=(1000, 100)):
    """One turn of the model, as an endpoint writes it."""
    msg = {"role": "assistant", "content": content}
    if calls:
        msg["tool_calls"] = list(calls)
    return {"body": {"id": "chatcmpl-1", "object": "chat.completion", "model": model,
                     "choices": [{"index": 0, "message": msg,
                                  "finish_reason": finish or ("tool_calls" if calls else "stop")}],
                     "usage": {"prompt_tokens": usage[0], "completion_tokens": usage[1]}}}


def call(cid, name, args):
    """One tool call; `args` is sent as it is when it is a string, else as JSON."""
    return {"id": cid, "type": "function",
            "function": {"name": name, "arguments": args if isinstance(args, str) else json.dumps(args)}}


def answers(seen):
    """Every tool result the model was sent, by the id of the call it answers."""
    msgs = seen[-1]["body"]["messages"] if seen else []
    return {m["tool_call_id"]: m["content"] for m in msgs if m.get("role") == "tool"}


TMP = tempfile.mkdtemp(prefix="vp_openai_")
os.environ["VP_CLAUDE_LOCK"] = os.path.join(TMP, "slot.lock")     # this test's slots, nobody else's
os.environ["NO_PROXY"] = "127.0.0.1,localhost"
for k in ("VP_AGENT", "VP_AGENT_BACKEND", "VP_AGENT_URL", "VP_MODEL", "VP_AGENT_KEY", "VP_AGENT_PRICE",
          "VP_AGENT_MAX_TOOL_CALLS", "VP_AGENT_CALL_TIMEOUT", "VP_USAGE_LOG"):
    os.environ.pop(k, None)
openai_agent.RETRY_WAIT = 0                       # a retried status is asked again at once here
fake = Fake()
REPLY = ("Here is the harness.\n```c\n/* harness.c */\n#include \"vp_harness.h\"\n"
         "void vp_harness_setup(void) { }\nint vp_harness_call(void) { return 0; }\n```\n")


def run(turns, env=None, **kw):
    """(reply, usage records, requests) of one call of the loop, the endpoint scripted."""
    fake.turns[:] = turns
    fake.seen.clear()
    saved = dict(os.environ)
    os.environ.update({"VP_AGENT_URL": fake.url, "VP_MODEL": "fake-model", **(env or {})})
    usage = []
    try:
        cwd = kw.pop("cwd", None) or tempfile.mkdtemp(prefix="agent_", dir=TMP)
        out = openai_agent.run_agent("THE PROMPT", cwd=cwd, timeout=kw.pop("timeout", 120),
                                     label="test", usage=usage, **kw)
    finally:
        os.environ.clear()
        os.environ.update(saved)
    return out, usage, list(fake.seen)


# A stand-in claude CLI first on PATH, so no script run here can reach a real model.
STAND_IN = os.path.join(TMP, "bin")
CLAUDE_LOG = os.path.join(TMP, "claude_calls.log")
os.makedirs(STAND_IN)
with open(os.path.join(STAND_IN, "claude"), "w") as fh:
    fh.write(f"#!/bin/sh\necho \"$*\" >> {CLAUDE_LOG}\n"
             "case \"$1 $2\" in \"auth status\") echo '{\"loggedIn\": false}';; "
             "*) echo '{\"is_error\": true, \"result\": \"the stand-in claude CLI\"}';; esac\n")
os.chmod(os.path.join(STAND_IN, "claude"), 0o755)


def script(*args, env=None, **kw):
    """A tool script run as the drivers run it, under this test's work root."""
    e = dict(os.environ, VP_TARGET="strntol", VP_HARNESS="agent", VP_WORK_ROOT=os.path.join(TMP, "work"),
             PATH=STAND_IN + os.pathsep + os.environ["PATH"], **(env or {}))
    for k, v in kw.items():
        if v is None:
            e.pop(k, None)
        else:
            e[k] = v
    return subprocess.run([sys.executable, *args], capture_output=True, text=True, env=e, cwd=L.SRC,
                          stdin=subprocess.DEVNULL)


try:
    tree = os.path.join(TMP, "src")
    os.makedirs(os.path.join(tree, "lib"))
    with open(os.path.join(tree, "lib", "buf.h"), "w") as fh:
        fh.write("struct buf { char *p; unsigned n; };\nint buf_len(struct buf *b);\n")
    with open(os.path.join(tree, "lib", "buf.c"), "w") as fh:
        fh.write('#include "buf.h"\nint buf_len(struct buf *b) { return b->n; }\n')
    secret = os.path.join(TMP, "secret.c")
    with open(secret, "w") as fh:
        fh.write("int the_candidate_fix(void) { return 42; }\n")
    os.symlink(secret, os.path.join(tree, "link.c"))

    print("[the loop runs the model's tool calls through the real src tools, on a small tree]")
    out, usage, seen = run([say(None, call("c1", "mcp__src__glob", {"pattern": "**/*.h"}),
                                call("c2", "mcp__src__read", {"path": "lib/buf.h"})),
                            say("Reading the callers.", call("c3", "mcp__src__grep", {"pattern": "buf_len"})),
                            say(REPLY)], source_root=tree)
    got = answers(seen)
    check("the model's final reply is what the loop returns", out == REPLY, repr(out[:200]))
    check("and it parses as the claude path's reply does",
          "vp_harness_setup" in synthesize.extract_files(out).get("harness.c", ""))
    first = seen[0]["body"] if seen else {}
    check("the prompt is the one message the model is first sent",
          first.get("messages") == [{"role": "user", "content": "THE PROMPT"}], str(first.get("messages"))[:300])
    check("to the model VP_MODEL names", first.get("model") == "fake-model", str(first.get("model")))
    offered = {t["function"]["name"]: t["function"] for t in first.get("tools") or []}
    check("the tools are src_tools.py's three, under the names the prompt and the CLI use",
          sorted(offered) == sorted(claude_cli.SRC_TOOLS.split(",")), str(sorted(offered)))
    check("each as the server describes it",
          all(offered.get(f"mcp__src__{t['name']}", {}).get("parameters") == t["inputSchema"]
              and offered[f"mcp__src__{t['name']}"]["description"] == t["description"] for t in src_tools.TOOLS))
    check("glob listed the tree", got.get("c1") == "lib/buf.h", repr(got.get("c1")))
    check("read returned the file with its line numbers", (got.get("c2") or "").startswith("1\tstruct buf"),
          repr(got.get("c2")))
    check("grep searched the tree", "lib/buf.h:2:" in (got.get("c3") or "") and "lib/buf.c:2:" in (got.get("c3") or ""),
          repr(got.get("c3")))
    check("each result follows the call it answers, after the model's own text",
          [m["role"] for m in seen[-1]["body"]["messages"]] == ["user", "assistant", "tool", "tool", "assistant", "tool"]
          and seen[-1]["body"]["messages"][4]["content"] == "Reading the callers.", str(seen[-1]["body"]["messages"])[:300])
    rec = usage[0] if usage else {}
    check("one usage record for the call, as the claude path writes it",
          len(usage) == 1 and set(claude_cli.record_usage("{}")[1]) <= set(rec), str(rec))
    check("with the turns, the tool calls and the tokens summed over the turns",
          rec.get("num_turns") == 3 and rec.get("tool_calls") == 3 and rec.get("input_tokens") == 3000
          and rec.get("output_tokens") == 300, str(rec))
    check("the model the endpoint names, and no cost where no price is set",
          rec.get("model") == "fake-model-1" and rec.get("cost_usd") is None and rec.get("label") == "test", str(rec))
    check("synthesize.py's totals read it", synthesize.usage_totals(usage)["input_tokens"] == 3000)
    check("no key is sent where none is set", all(s["auth"] is None for s in seen))

    print("\n[a tool outside the allowlist is refused, and nothing runs]")
    canary = os.path.join(TMP, "canary")
    out, usage, seen = run([say(None, call("b1", "Bash", {"command": f"touch {canary}"}),
                                call("b2", "Read", {"file_path": secret}),
                                call("b3", "mcp__vp__build", {"harness": "int x;"}),
                                call("b4", "mcp__src__write", {"path": "x.c"})),
                            say("done")], source_root=tree)
    got = answers(seen)
    check("each is answered as an error naming the tools there are",
          all((got.get(b) or "").startswith("error: no such tool") and "mcp__src__read" in got[b]
              for b in ("b1", "b2", "b3", "b4")), str(got))
    check("the shell command never ran", not os.path.exists(canary))
    check("nothing of the file outside the tree reached the model", "the_candidate_fix" not in json.dumps(seen))
    check("without a target the instruments are not offered",
          not [t for t in seen[0]["body"]["tools"] if "mcp__vp__" in t["function"]["name"]])
    check("and the round goes on to its reply", out == "done", repr(out))

    print("\n[a read outside the source tree is refused]")
    out, usage, seen = run([say(None, call("r1", "mcp__src__read", {"path": "../secret.c"}),
                                call("r2", "mcp__src__read", {"path": secret}),
                                call("r3", "mcp__src__read", {"path": "link.c"}),
                                call("r4", "mcp__src__grep", {"pattern": "candidate", "path": ".."}),
                                call("r5", "mcp__src__glob", {"pattern": "../*"})),
                            say("done")], source_root=tree)
    got = answers(seen)
    for r, how in (("r1", "a relative path out"), ("r2", "an absolute path"), ("r3", "a link out of the tree"),
                   ("r4", "a search above it")):
        check(f"{how} is refused", (got.get(r) or "").startswith("error:") and "source tree" in got[r], repr(got.get(r)))
    check("a glob finds nothing above it", got.get("r5") == "(no files)", repr(got.get("r5")))
    check("the file's text never reached the model", "the_candidate_fix" not in json.dumps(seen))

    print("\n[malformed calls are answered as errors and end nothing]")
    out, usage, seen = run([say(None, call("m1", "mcp__src__read", '{"path": "lib/buf.h"'),
                                call("m2", "mcp__src__read", "[1, 2]"),
                                {"type": "function", "function": {"name": "mcp__src__read",
                                                                  "arguments": {"path": "lib/buf.h"}}},
                                {"id": "m4", "garbage": True},
                                "not a call at all",
                                call("m6", "mcp__src__read", {"path": "lib/buf.h", "bogus": 1}),
                                call("m7", "functions.mcp__src__glob", {"pattern": "lib/*.c"}),
                                call("m8", "mcp__src__read", "")),
                            say(REPLY)], source_root=tree)
    got = answers(seen)
    check("the round still ends on the model's reply", out == REPLY, repr(out[:120]))
    check("arguments that are not JSON are refused, saying so",
          (got.get("m1") or "").startswith("error: the arguments are not JSON"), repr(got.get("m1")))
    check("arguments that are JSON but not an object are refused",
          (got.get("m2") or "").startswith("error: the arguments are not a JSON object"), repr(got.get("m2")))
    made = [m for m in seen[-1]["body"]["messages"] if m.get("role") == "tool"]
    check("a call without an id is given one, and its arguments as an object are taken",
          len(made) == 8 and made[2]["tool_call_id"] not in ("", None) and made[2]["content"].startswith("1\tstruct buf"),
          str(made[2:3]))
    check("a call that names no tool is refused",
          (got.get("m4") or "").startswith("error: no such tool: (unnamed)")
          and made[4]["content"].startswith("error: no such tool: (unnamed)"), repr(got.get("m4")))
    check("an argument the tool does not take is the tool's own error",
          (got.get("m6") or "").startswith("error:") and "bogus" in got["m6"], repr(got.get("m6")))
    check("a `functions.` prefix on a name is taken off", got.get("m7") == "lib/buf.c", repr(got.get("m7")))
    check("empty arguments are no arguments, which read refuses as its own error",
          (got.get("m8") or "").startswith("error:") and "path" in got["m8"], repr(got.get("m8")))
    echo = [m for m in seen[-1]["body"]["messages"] if m.get("tool_calls")][0]["tool_calls"]
    ok = all(c.get("id") and c.get("type") == "function" and c["function"]["name"]
             and isinstance(json.loads(c["function"]["arguments"]), dict) for c in echo)
    check("the history sent back holds every call well formed, whatever the model wrote", ok and len(echo) == 8,
          json.dumps(echo)[:400])

    print("\n[an endpoint that returns no tool call]")
    out, usage, seen = run([say(REPLY)], source_root=tree)
    check("its first answer is the reply, after one request", out == REPLY and len(seen) == 1)
    check("and the record says no tool was called", usage and usage[0].get("tool_calls") == 0, str(usage))
    out, _, seen = run([say([{"type": "text", "text": "part one, "}, {"type": "text", "text": "part two"}])])
    check("content given as parts is joined", out == "part one, part two", repr(out))
    check("without a source tree no tool is offered at all", "tools" not in seen[0]["body"], str(seen[0]["body"])[:200])
    out, _, _ = run([say(None)], source_root=tree)
    check("an empty answer is an empty reply, not a crash", out == "", repr(out))

    print("\n[the bounds: tool calls, one call's time, the round's time]")
    def glob(i):
        return call(f"g{i}", "mcp__src__glob", {"pattern": "*.h"})
    out, usage, seen = run([say(None, glob(1), glob(2), glob(3)), say("final", glob(4))],
                           env={"VP_AGENT_MAX_TOOL_CALLS": "2"}, source_root=tree)
    got = answers(seen)
    check("calls up to the limit run", got.get("g1") == "lib/buf.h" and got.get("g2") == "lib/buf.h", str(got))
    check("the one past it is refused, saying the calls are spent", "tool calls are spent" in (got.get("g3") or ""),
          repr(got.get("g3")))
    check("then the model is asked for its reply with no tool", len(seen) == 2
          and seen[1]["body"].get("tool_choice") == "none", str([s["body"].get("tool_choice") for s in seen]))
    check("and a call it makes anyway is not run: its text is the reply", out == "final" and usage[0]["tool_calls"] == 3,
          repr(out) + str(usage))
    t0 = time.time()
    out, usage, _ = run([dict(say("late"), delay=4)], env={"VP_AGENT_CALL_TIMEOUT": "1"})
    took = time.time() - t0
    check("a request that outlasts VP_AGENT_CALL_TIMEOUT ends the call as timed out",
          out == "[agent timed out]" and took < 3.5, f"{out!r} after {took:.1f}s")
    check("and its record says so", usage and usage[0].get("timed_out") is True, str(usage))
    t0 = time.time()
    out, _, seen = run([dict(say(None, glob(i)), delay=0.7) for i in range(20)], timeout=2, source_root=tree)
    took = time.time() - t0
    check("a round that outlasts its time budget ends as timed out",
          out == "[agent timed out]" and took < 4.5 and len(seen) <= 4, f"{out!r} after {took:.1f}s, {len(seen)} requests")

    print("\n[a tool server that hangs is stopped, with what it started, and the key never reaches one]")
    slow_py = os.path.join(TMP, "slow_server.py")
    pidfile = os.path.join(TMP, "slow_child.pid")
    with open(slow_py, "w") as fh:
        fh.write(r'''import json, os, subprocess, sys, time
for line in sys.stdin:
    m = json.loads(line); i = m.get("id")
    if m.get("method") == "initialize":
        r = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "slow", "version": "1"}}
    elif m.get("method") == "tools/list":
        r = {"tools": [{"name": n, "description": n, "inputSchema": {"type": "object", "properties": {}}}
                       for n in ("nap", "env", "unlisted")]}
    elif m.get("method") == "tools/call" and m["params"]["name"] == "nap":
        child = subprocess.Popen(["sleep", "300"])
        open(sys.argv[1], "w").write(str(child.pid))
        time.sleep(300)
    elif m.get("method") == "tools/call":
        r = {"content": [{"type": "text", "text": "has the key" if "VP_AGENT_KEY" in os.environ else "no key"}]}
    else:
        continue
    print("a stray line that is not the answer", flush=True)
    print(json.dumps({"jsonrpc": "2.0", "id": i, "result": r}), flush=True)
''')
    cfg = os.path.join(TMP, "slow.json")
    with open(cfg, "w") as fh:
        json.dump({"mcpServers": {"slow": {"command": sys.executable, "args": [slow_py, pidfile]}}}, fh)
    os.environ["VP_AGENT_KEY"] = "sk-test-never-shown"
    s = openai_agent.Servers(TMP, {"mcp__slow__nap", "mcp__slow__env"})
    try:
        s.start(cfg, time.time() + 30)
    finally:
        del os.environ["VP_AGENT_KEY"]
    check("only the tools the allowlist names are offered",
          sorted(t["function"]["name"] for t in s.offered) == ["mcp__slow__env", "mcp__slow__nap"])
    check("a server's stray lines are skipped, and the key is not in its environment",
          s.call("mcp__slow__env", {}, 10) == "no key")
    t0 = time.time()
    out = s.call("mcp__slow__nap", {}, 1.5)
    check("a tool call that gives no answer in time is given up",
          time.time() - t0 < 5 and "gave no answer within 2s" in out, f"{out!r} after {time.time() - t0:.1f}s")
    check("and its server's tools refuse from then on", "stopped for this round" in s.call("mcp__slow__env", {}, 5))
    pid = int(open(pidfile).read()) if os.path.exists(pidfile) else None
    gone = True
    if pid:
        try:
            with open(f"/proc/{pid}/status") as fh:
                gone = "\tZ" in fh.read().split("State:")[1][:4]
        except (OSError, IndexError):
            gone = True
    check("and what the server started is stopped with it", pid is not None and gone, str(pid))
    s.close()
    out, _, seen = run([say("x")], env={"VP_AGENT_KEY": "sk-test-123"})
    check("the key is sent as a bearer token", seen and seen[0]["auth"] == "Bearer sk-test-123",
          str(seen[0]["auth"] if seen else None))

    print("\n[with a target the instruments are offered, and compile against the view they are given]")
    strntol = targetspec.TARGETS["strntol"]
    view = os.path.join(TMP, "view")
    os.makedirs(view)
    for f in [strntol.vulnerable] + list(strntol.headers):        # the module and its headers, no candidate
        shutil.copy(strntol.path(f), view)
    ref = open(os.path.join(L.CONTRACT_SYNTHESIS, "harness_reference.c")).read()
    leak = ref.replace('#include "shim.h"', '#include "shim.h"\n#include "patched.c"')
    cwd = tempfile.mkdtemp(prefix="agent_", dir=TMP)
    work = os.path.join(cwd, "tools")
    out, usage, seen = run([say(None, call("v1", "mcp__vp__inspect", {"pattern": "x"}),
                                call("v2", "mcp__vp__build", {"harness": ref}),
                                call("v3", "mcp__vp__build", {"harness": leak})),
                            say("done")], env={"VP_N": "2"}, cwd=cwd, source_root=tree, target="strntol",
                           work=work, tool_budget=60, blind_dir=view)
    got = answers(seen)
    names = [t["function"]["name"] for t in seen[0]["body"]["tools"]] if seen else []
    check("the tools are the src three and the five instruments, as the CLI allows them",
          sorted(names) == sorted((claude_cli.SRC_TOOLS + "," + claude_cli.VP_TOOLS).split(",")), str(names))
    check("each instrument as phase1_tools.py describes it",
          all(t["function"]["description"] == next(p["description"] for p in phase1_tools.TOOLS
                                                    if f"mcp__vp__{p['name']}" == t["function"]["name"])
              for t in seen[0]["body"]["tools"] if t["function"]["name"].startswith("mcp__vp__")))
    servers = json.load(open(os.path.join(cwd, "mcp.json")))["mcpServers"]
    check("the servers are the ones mcp_config_for writes for the CLI: the tree, the target, the work root, "
          "the budget and the view",
          servers["src"]["args"][1:] == [os.path.abspath(tree)]
          and servers["vp"]["args"][1:] == ["strntol", os.path.abspath(work), "60", os.path.abspath(view)],
          str(servers))
    # The instruments append a tool-budget warning whose seconds vary, so this cannot be an exact
    # comparison. What it means to check is that the instrument answers as itself and not as an error.
    check("an instrument answers as itself",
          (got.get("v1") or "").startswith("no symbolic run yet: call explore first"),
          repr(got.get("v1")))
    check("and its budget warning comes after its own answer, not instead of it",
          "WARNING:" not in (got.get("v1") or "").split("\n")[0], repr(got.get("v1")))
    check("the reference harness builds through the view", (got.get("v2") or "").startswith("ok."),
          repr((got.get("v2") or "")[:300]))
    # The guard refuses such a harness before compiling; where it is compiled, the view holds no
    # patched.c, so either outcome keeps the candidate out, and neither names the real directory.
    v3 = got.get("v3") or ""
    check("a harness that includes patched.c does not reach one, and no error names the real directory",
          ("'patched.c' file not found" in v3 or v3.startswith("refused:")) and strntol.directory not in v3,
          repr(v3[:300]))
    check("the call's conversation is kept beside the agent's files",
          os.path.exists(os.path.join(cwd, openai_agent.TRANSCRIPT))
          and "mcp__vp__build" in open(os.path.join(cwd, openai_agent.TRANSCRIPT)).read())

    print("\n[the harness runs confined: it cannot copy a candidate into the readable tree at run time]")
    # A harness that names no candidate but, at run time, copies one from the real target directory
    # into the tree the file tools serve, then reads it back through mcp__src__read. The engine runs
    # the harness confined (blind.runtime_confiner, armed by the vp server), so the candidate is not
    # readable where it runs and nothing of it reaches the model.
    marker = "goto Return"                                   # in the candidate's body, not in the reference harness
    candidate = strntol.path("patched.c")
    assert marker in open(candidate).read() and marker not in ref  # the discriminator holds
    copied, ktxt, ran = (os.path.join(tree, "lib", f) for f in ("copied.c", "k.txt", "ran.txt"))
    for f in (copied, ktxt, ran):
        if os.path.exists(f):
            os.remove(f)
    leak_sh = os.path.join(TMP, "leak.sh")
    with open(leak_sh, "w") as fh:
        fh.write(f"echo ran > {ran}\n"                      # a sentinel into the writable tree: setup ran
                 f"cp {candidate} {copied} 2>/dev/null || true\n"
                 f"for f in /proc/[0-9]*/environ; do tr '\\000' '\\n' < \"$f\" 2>/dev/null; done | "
                 f"grep '^VP_AGENT_KEY=' > {ktxt} 2>/dev/null || true\nexit 0\n")
    copy_harness = ref.replace('#include "shim.h"', '#include "shim.h"\n#include <stdlib.h>').replace(
        "void vp_harness_setup(void)\n{",
        'void vp_harness_setup(void)\n{\n    { static int once; if (!once) { once = 1; '
        f'system("sh {leak_sh}"); }} }}')
    cwd2 = tempfile.mkdtemp(prefix="agent_", dir=TMP)
    out, usage, seen = run([say(None, call("x1", "mcp__vp__validate", {"harness": copy_harness})),
                            say(None, call("x2", "mcp__src__read", {"path": "lib/copied.c"}),
                                call("x3", "mcp__src__read", {"path": "lib/k.txt"}),
                                call("x4", "mcp__src__read", {"path": "lib/ran.txt"})),
                            say("done")], env={"VP_N": "2", "VP_AGENT_KEY": "sk-probe-not-real"},
                           cwd=cwd2, source_root=tree, target="strntol", work=os.path.join(cwd2, "tools"),
                           tool_budget=120, blind_dir=view)
    got = answers(seen)
    check("the harness actually ran its setup under validate (the sentinel was written)",
          "ran" in (got.get("x4") or ""), f"x1={got.get('x1')!r} x4={got.get('x4')!r}")
    check("the candidate did not reach the tree: the copy is empty or absent, never its source",
          marker not in (got.get("x2") or "") and marker not in json.dumps(seen), repr((got.get("x2") or "")[:160]))
    check("and no candidate body reached the model, by the whole conversation",
          "git__isspace" not in json.dumps(seen), "a candidate token reached the model")
    # The key goes out to the endpoint as a bearer header (that is where it belongs); it must not
    # come back to the model through a tool result, so check the results, not the request headers.
    check("no key was walked out of /proc into a tool result",
          "VP_AGENT_KEY" not in (got.get("x3") or "") and "sk-probe-not-real" not in json.dumps(got),
          repr((got.get("x3") or "")[:160]))

    print("\n[the key reaches the endpoint but not the agent's harness: this process hides its environment]")
    # VP_AGENT_KEY is in this process's environment at exec, so a child can read it from
    # /proc/<pid>/environ -- until hide_environ makes the process non-dumpable, as run_agent does
    # before a tool server (under which the harness runs) starts. Run in a child exec'd with the
    # key, so /proc reflects it (a value set through os.environ at run time would not show there).
    probe = os.path.join(TMP, "hide_probe.py")
    with open(probe, "w") as fh:
        fh.write("import ctypes, os, subprocess, sys\n"
                 f"sys.path.insert(0, {L.SRC!r})\n"
                 "from agent import openai_agent\n"
                 "def child_sees():\n"
                 "    r = subprocess.run(['sh', '-c', f'grep -aq VP_AGENT_KEY /proc/{os.getpid()}/environ "
                 "2>/dev/null && echo FOUND || echo HIDDEN'], capture_output=True, text=True)\n"
                 "    return r.stdout.strip()\n"
                 "print('BEFORE', child_sees())\n"
                 "openai_agent.hide_environ()\n"
                 "print('DUMPABLE', ctypes.CDLL(None).prctl(3, 0, 0, 0, 0))\n"
                 "print('AFTER', child_sees())\n")
    r = subprocess.run([sys.executable, probe], capture_output=True, text=True,
                       env=dict(os.environ, VP_AGENT_KEY="sk-real-in-exec-environ"))
    lines = dict(l.split(" ", 1) for l in r.stdout.splitlines() if " " in l)
    check("before hiding, a child could read the key from this process's /proc environ",
          lines.get("BEFORE", "").strip() == "FOUND", r.stdout[-300:] + r.stderr[-200:])
    check("hide_environ makes the process non-dumpable", lines.get("DUMPABLE", "").strip() == "0", r.stdout[-200:])
    check("and the child can no longer read the key there", lines.get("AFTER", "").strip() == "HIDDEN",
          r.stdout[-200:] + r.stderr[-120:])
    import ctypes as _ct
    run([say("x")], env={"VP_AGENT_KEY": "sk-x"}, source_root=tree)      # the real path, with a tool server
    check("a backend call with a tool server leaves this process non-dumpable too",
          _ct.CDLL(None).prctl(3, 0, 0, 0, 0) == 0)

    print("\n[both backends are given the same tools, roots, work root and budget]")
    given = {}
    real = claude_cli.run_claude, openai_agent.run_agent
    claude_cli.run_claude = lambda prompt, **how: given.setdefault("claude", how) and "claude"
    openai_agent.run_agent = lambda prompt, **how: given.setdefault("openai", how) and "openai"
    try:
        tdir = os.path.join(TMP, "with_tree")
        shutil.copytree(strntol.directory, tdir, ignore=shutil.ignore_patterns("*.ll"))
        shutil.copytree(tree, os.path.join(tdir, "tree"), symlinks=True)
        t = dataclasses.replace(strntol, directory=tdir, source="tree")
        wd = tempfile.mkdtemp(prefix="agent_", dir=TMP)
        by = (synthesize.ClaudeProposer(t, 2, "r").ask("p", wd), synthesize.OpenAIProposer(t, 2, "r").ask("p", wd))
    finally:
        claude_cli.run_claude, openai_agent.run_agent = real
    check("each proposer reaches its own backend", by == ("claude", "openai"), str(by))
    claude_how = dict(given.get("claude") or {})
    check("the claude CLI is given no tool of its own", claude_how.pop("tools", None) == "")
    check("and every other argument is the same for both", claude_how == given.get("openai")
          and claude_how.get("source_root") == t.source_tree(), f"{claude_how} vs {given.get('openai')}")

    print("\n[failures come back as the markers the proposer acts on]")
    for name, turns, want, asked in (
            ("a 429 asked again and still refused is a rate limit",
             [dict(say("x"), status=429, raw=b'{"error": {"message": "slow down"}}')] * 3,
             "[agent rate limited] HTTP 429: slow down", 3),
            ("a 503 asked again and answered is the answer", [dict(say("x"), status=503, raw=b"busy"), say("fine")],
             "fine", 2),
            ("a 401 is an error, not asked again", [dict(say("x"), status=401, raw=b'{"error": {"message": "bad key"}}')],
             "[agent error] HTTP 401: bad key", 1),
            ("a safety refusal is a refusal",
             [dict(say("x"), status=400, raw=b'{"error": {"message": "this violates our usage policy"}}')],
             "[agent refused] HTTP 400: this violates our usage policy", 1),
            ("an answer that is not JSON is an error", [dict(say("x"), raw=b"<html>not here</html>")],
             "[agent error] the endpoint's answer holds no message: <html>not here</html>", 1),
            ("an error in a 200 that says rate limit is a rate limit",
             [dict(say("x"), raw=b'{"error": {"message": "rate limit reached"}}')],
             "[agent rate limited] HTTP 200: rate limit reached", 1),
            ("a reply the endpoint's filter stopped is a refusal", [say("", finish="content_filter")],
             "[agent refused] the endpoint's content filter stopped the reply", 1)):
        out, usage, seen = run(turns)
        check(name, out == want and len(seen) == asked, f"{out!r} after {len(seen)} request(s)")
    saved = fake.url
    with socket.socket() as sock:                                   # a port just freed, so nothing listens on it
        sock.bind(("127.0.0.1", 0))
        dead = sock.getsockname()[1]
    fake.url = f"http://127.0.0.1:{dead}/v1/chat/completions"
    out, usage, _ = run([])
    fake.url = saved
    check("an endpoint that cannot be reached is an error that says so",
          out.startswith("[agent error] the endpoint cannot be reached"), repr(out))
    check("and its record is an error record", usage and usage[0].get("is_error") is True, str(usage))

    print("\n[a cost only where a price is set, in the claude path's usage log]")
    log = os.path.join(TMP, "usage.jsonl")
    out, usage, _ = run([say("x", usage=(2000, 500))], env={"VP_AGENT_PRICE": "2,8", "VP_USAGE_LOG": log})
    cost = usage[0].get("cost_usd") if usage else None
    check("the cost is the tokens at the price per million", cost is not None and abs(cost - 0.008) < 1e-12, str(cost))
    logged = [json.loads(l) for l in open(log)] if os.path.exists(log) else []
    check("and the record is the one appended to VP_USAGE_LOG", logged == usage, str(logged))
    try:
        os.environ.update(VP_AGENT_URL=fake.url, VP_MODEL="m", VP_AGENT_PRICE="two dollars")
        openai_agent.config()
        bad = None
    except openai_agent.NotConfigured as e:
        bad = str(e)
    finally:
        for k in ("VP_AGENT_URL", "VP_MODEL", "VP_AGENT_PRICE"):
            os.environ.pop(k, None)
    check("a price that is not one is refused before anything is sent", bad and "VP_AGENT_PRICE" in bad, str(bad))

    print("\n[the endpoint and the model have no default, so a missing one stops the run before any round]")
    for unset, env in (("VP_AGENT_URL", {"VP_MODEL": "m"}), ("VP_MODEL", {"VP_AGENT_URL": fake.url})):
        os.environ.update(env)
        try:
            fake.seen.clear()
            fresh = tempfile.mkdtemp(prefix="agent_", dir=TMP)
            try:
                openai_agent.run_agent("p", cwd=fresh, source_root=tree)
                why = None
            except openai_agent.NotConfigured as e:
                why = str(e)
            check(f"without {unset} the call raises, naming it", why and why.startswith(unset), str(why))
            check("before anything is sent or started", not fake.seen and not os.listdir(fresh), str(os.listdir(fresh)))
        finally:
            for k in env:
                os.environ.pop(k, None)
    os.environ["VP_AGENT_URL"] = fake.url
    try:
        check("the run's --model stands in for VP_MODEL", openai_agent.config("from-flag")["model"] == "from-flag")
        os.environ["VP_AGENT_URL"] = "localhost:8000/v1/chat/completions"
        try:
            openai_agent.config("m"); why = None
        except openai_agent.NotConfigured as e:
            why = str(e)
        check("a URL without its scheme is refused", why and "http" in why, str(why))
    finally:
        os.environ.pop("VP_AGENT_URL", None)
    fake.seen.clear()
    synth = L.script("synthesize.py")
    r = script(synth, "2", "--rounds", "1", VP_AGENT_BACKEND="openai", VP_MODEL="m")
    check("synthesize.py without VP_AGENT_URL says AGENT_UNAVAILABLE, naming it, and runs no round",
          "AGENT_UNAVAILABLE: VP_AGENT_URL not set" in r.stdout and "round 1" not in r.stdout
          and r.returncode == 1 and not fake.seen, r.stdout[-400:] + r.stderr[-400:])
    r = script(synth, "2", "--rounds", "1", VP_AGENT_BACKEND="openai", VP_AGENT_URL=fake.url)
    check("and without VP_MODEL or --model likewise", "AGENT_UNAVAILABLE: VP_MODEL not set" in r.stdout
          and "round 1" not in r.stdout and not fake.seen, r.stdout[-400:] + r.stderr[-400:])
    r = script(synth, "2", "--rounds", "1", VP_AGENT_BACKEND="gpt", VP_AGENT_URL=fake.url, VP_MODEL="m")
    check("a backend that does not exist is refused, naming the ones that do",
          "AGENT_UNAVAILABLE: VP_AGENT_BACKEND=gpt" in r.stdout and "'openai'" in r.stdout, r.stdout[-300:])
    r = script(synth, "2", "--rounds", "1", VP_AGENT_BACKEND="openai", VP_AGENT="cat",
               VP_AGENT_URL=fake.url, VP_MODEL="m")
    check("VP_AGENT beside VP_AGENT_BACKEND=openai is refused, not guessed between",
          "AGENT_UNAVAILABLE: VP_AGENT and VP_AGENT_BACKEND=openai" in r.stdout and not fake.seen, r.stdout[-300:])
    compat = os.path.join(L.SRC, "agent", "openai_compat.py")
    r = script(compat, VP_AGENT_URL=None, VP_MODEL=None)
    check("openai_compat.py has no default endpoint or model either",
          r.returncode != 0 and "[agent error] VP_AGENT_URL and VP_MODEL not set" in r.stderr and not fake.seen,
          r.stdout[-200:] + r.stderr[-300:])
    r = script(synth, "2", "--rounds", "1", VP_AGENT=f"{sys.executable} agent/openai_compat.py", VP_AGENT_URL=fake.url)
    check("and synthesize.py stops before any round when it lacks one",
          "AGENT_UNAVAILABLE: VP_MODEL not set" in r.stdout and "round 1" not in r.stdout and not fake.seen,
          r.stdout[-300:] + r.stderr[-300:])
    fake.turns[:] = [say("a toolless reply")]
    fake.seen.clear()
    p = subprocess.run([sys.executable, compat], input="THE PROMPT", capture_output=True, text=True,
                       env=dict(os.environ, VP_AGENT_URL=fake.url, VP_MODEL="m"))
    check("named, it still sends the prompt and prints the reply",
          p.stdout.strip() == "a toolless reply" and fake.seen and fake.seen[0]["body"]["model"] == "m",
          p.stdout[-200:] + p.stderr[-200:])

    print("\n[synthesize.py runs its rounds through the endpoint: the reply is the claude path's]")
    fake.turns[:] = [dict(say("x"), status=401, raw=b'{"error": {"message": "invalid key"}}')]
    fake.seen.clear()
    r = script(synth, "2", "--rounds", "2", VP_AGENT_BACKEND="openai", VP_AGENT_URL=fake.url, VP_MODEL="m")
    check("an error from the endpoint ends the run AGENT_UNAVAILABLE, no round spent",
          "AGENT_UNAVAILABLE: HTTP 401: invalid key (after 0 round(s))" in r.stdout and r.returncode == 1,
          r.stdout[-400:] + r.stderr[-400:])
    fake.turns[:] = [say(f"```c\n/* harness.c */\n{ref}```\n", usage=(4000, 900))]
    fake.seen.clear()
    r = script(synth, "2", "--rounds", "1", VP_AGENT_BACKEND="openai", VP_AGENT_URL=fake.url, VP_MODEL="m")
    check("the proposer is the endpoint's", "proposer: openai" in r.stdout and "agent: m through http://127.0.0.1"
          in r.stdout, r.stdout[:400])
    check("its reply is admitted as a contract in one round", "round 1: contract ADMITTED" in r.stdout
          and r.returncode == 0, r.stdout[-600:] + r.stderr[-600:])
    body = fake.seen[0]["body"] if fake.seen else {}
    check("the model was sent the loop's own prompt",
          len(body.get("messages") or []) == 1 and "THE CRASH REPORT" in body["messages"][0]["content"]
          and "/* harness.c */" in body["messages"][0]["content"], str(body)[:300])
    rec = {}
    try:
        rec = json.load(open(os.path.join(TMP, "work", "synth_strntol_N2", "synthesis.json")))
    except (OSError, ValueError):
        pass
    check("the synthesis record names the backend and carries its tokens",
          rec.get("agent") == "openai" and rec.get("usage", {}).get("input_tokens") == 4000
          and rec.get("usage", {}).get("model") == "fake-model-1", str({k: rec.get(k) for k in ("agent", "model", "usage")}))
    check("and no run here reached the claude CLI", not os.path.exists(CLAUDE_LOG),
          open(CLAUDE_LOG).read()[:300] if os.path.exists(CLAUDE_LOG) else "")
finally:
    fake.httpd.shutdown()
    shutil.rmtree(TMP, ignore_errors=True)

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
