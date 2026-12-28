"""Every prompt the synthesis loop sends carries how the program calls the function: the first
run through verify.py, a run resumed after the agent was lost, a run over a wider domain as
verify.py's re-derivation asks for, and the rounds after the environment is derived again."""
import json, os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, ".."), os.path.join(HERE, "..", "common"),
                os.path.join(HERE, "..", "contract_synthesis")]
import vp_layout as L                                                      # noqa: E402

fails = 0
def check(what, ok, detail=""):
    global fails
    print(("  ok:   " if ok else "  FAIL: ") + what + (f"   {detail}" if detail and not ok else ""))
    fails += not ok

TAG = """#include <string.h>

static void unescape_tag(char *tag)
{
\tchar *tmp;
\tfor (tmp = tag; *tmp != '\\0'; tmp++) {
\t\tif (*tmp == '\\\\')
\t\t\ttmp++;
\t}
}

void parse_tags(const char *tags)
{
\tchar *kv = strdup(tags);
\tunescape_tag(kv);
}
"""
SPEC = {"name": "callersloop", "function": "unescape_tag", "ret": "void", "params": [["char *", "a_tag"]],
        "sink_arg": 0, "dir": "callersloop", "headers": [], "vulnerable": "vul.c", "runtime": "object-gated",
        "source": "tree", "source_file": "src/tag.c",
        "report": {"kind": "heap-buffer-overflow", "access": "READ of size 1", "file": "src/tag.c",
                   "lines": [3, 10], "frame": [0, "unescape_tag", "tag.c", 6], "object": {"kind": "heap", "size": 15}}}
AGENT = """import os, sys
d = os.environ["VP_TEST_PROMPTS"]
with open(os.path.join(d, "%02d.txt" % len(os.listdir(d))), "w") as fh:
    fh.write(sys.stdin.read())
print("no harness in this reply")
"""

tmp = tempfile.mkdtemp(prefix="vp_callers_loop_")
try:
    targets, work, prompts = (os.path.join(tmp, d) for d in ("targets", "work", "prompts"))
    tdir = os.path.join(targets, "callersloop")
    os.makedirs(os.path.join(tdir, "tree", "src")); os.makedirs(work); os.makedirs(prompts)
    for rel in ("tree/src/tag.c", "vul.c", "patched.c"):
        with open(os.path.join(tdir, rel), "w") as fh:
            fh.write(TAG)
    with open(os.path.join(targets, "callersloop.json"), "w") as fh:
        json.dump(SPEC, fh)
    agent = os.path.join(tmp, "agent.py")
    with open(agent, "w") as fh:
        fh.write(AGENT)
    env = dict(os.environ, VP_TARGETS=targets, VP_TARGET="callersloop", VP_WORK_ROOT=work, VP_HARNESS="agent",
               VP_AGENT=f"{sys.executable} {agent}", VP_TEST_PROMPTS=prompts)
    env.pop("VP_N", None)

    def verify(n):
        r = subprocess.run([sys.executable, L.script("verify.py"), "--target", "callersloop", "--candidate",
                            "patched", "--n", str(n), "--rounds", "1"], capture_output=True, text=True, env=env)
        sent = sorted(os.listdir(prompts))
        with open(os.path.join(prompts, sent[-1])) as fh:
            return r.stdout + r.stderr, len(sent), fh.read()

    def carries(prompt):
        return "HOW THE PROGRAM CALLS IT" in prompt and "src/tag.c:15" in prompt and "strdup(tags)" in prompt

    print("[the first run, through verify.py with a stub agent]")
    out, sent, prompt = verify(2)
    check("one round ran and the budget ran out", sent == 1 and "SYNTHESIS_BUDGET_EXHAUSTED" in out, out[-400:])
    check("the prompt carries the call site", carries(prompt))

    print("[a run resumed after the agent was lost]")
    with open(os.path.join(work, "synth_callersloop_N2", "synthesis.json"), "w") as fh:
        json.dump({"history": [{"round": 1, "signal": "BUILD_FAILED", "detail": "no harness"}],
                   "unavailable": "[agent rate limited] usage limit"}, fh)
    out, sent, prompt = verify(2)
    check("it resumes the rounds already spent", "resuming: 1 round(s)" in out and sent == 2, out[-400:])
    check("and its prompt carries the call site", carries(prompt))

    print("[the contract derived again over a wider domain]")
    out, sent, prompt = verify(3)
    check("a fresh synthesis at the new width ran", sent == 3 and os.path.isdir(os.path.join(work, "synth_callersloop_N3")))
    check("and its prompt carries the call site", carries(prompt))

    print("[the rounds after the environment is derived again]")
    os.environ.update(VP_TARGETS=targets, VP_WORK_ROOT=work)
    import targetspec, synthesize, from_task                               # noqa: E402
    target = targetspec.load_targets(targets)["callersloop"]
    READY = {"status": "READY", "checker": {"status": "READY", "base": {"kind": "param", "index": 0, "name": "tag"},
                                            "size": 15}, "domain": {"status": "READY", "n": 2}}

    class Stub(synthesize.ClaudeProposer):
        def ask(self, prompt, workdir):
            self.sent = getattr(self, "sent", []) + [prompt]
            return ("```c\n/* harness.c */\n#include \"vp_harness.h\"\nvoid vp_harness_setup(void) {}\n"
                    "int vp_harness_call(void) { return 0; }\n```")
    real = from_task.derive_environment
    try:
        from_task.derive_environment = lambda *a, **k: READY
        p = Stub(target, 2, "a report")
        wd = os.path.join(tmp, "agentdir"); os.makedirs(wd)
        p.propose(0, None, "", wd)
        before = dict(target.environment)
        p.propose(1, "BUILD_FAILED", "no such header", wd)
    finally:
        from_task.derive_environment = real
    block = synthesize.callers_block(target)
    check("the environment was derived again after the first round", before.get("status") == "READY")
    check("the next round's prompt answers the signal", "YOUR PREVIOUS ATTEMPT WAS NOT ACCEPTED" in p.sent[1])
    check("and both rounds carry the same call sites", block and all(block in x for x in p.sent) and carries(block))
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("\n%s (%d failures)" % ("FAILURES" if fails else "ALL TESTS PASSED", fails))
sys.exit(1 if fails else 0)
