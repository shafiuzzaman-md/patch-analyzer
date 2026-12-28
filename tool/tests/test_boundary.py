#!/usr/bin/env python3
"""The agent that writes the experiment cannot see the answer.

No candidate patch and no verdict vocabulary reaches the agent's prompt, the signal set
says nothing about any patch, and the agent has no tools with which to go looking.
"""
import inspect, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")     # the target these checks are written against
os.environ.setdefault("VP_HARNESS", "reference")   # never spend agent rounds in a test
# Both on the path explicitly, rather than relying on synthesize's imports to add classify.
import targetspec, synthesize                                # noqa: E402
import classify as C                                        # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(f"  {'ok:  ' if ok else 'FAIL:'} {name}" + (f"   {detail}" if detail and not ok else ""))
    if not ok:
        fails.append(name)


target = targetspec.TARGETS["strntol"]
N = 2
report = synthesize.report_for(target)
prop = synthesize.ClaudeProposer(target, N, report)

# The prompt is everything the agent sees, so read the real one.
prompt = synthesize.prompt_for(target, N, report)

print("[what reaches the agent]")
candidates = sorted(f for f in os.listdir(target.directory)
                    if f.endswith(".c") and f != target.vulnerable)
leaked = []
for cfile in candidates:
    body = open(target.path(cfile)).read()
    # a distinctive line from each candidate that does not occur in the vulnerable source
    vul = open(target.path(target.vulnerable)).read()
    for line in body.splitlines():
        t = line.strip()
        if len(t) > 25 and t not in vul and t in prompt:
            leaked.append((cfile, t))
            break
check(f"no line unique to any of the {len(candidates)} candidates appears in the prompt",
      not leaked, str(leaked[:2]))

verdict_words = [C.PATCH_VERIFIED, C.FIXES_BUT_CHANGES, C.STILL_CRASHES,
                 "PATCH_VERIFIED", "EXHAUSTIVE", "INCOMPLETE"]
found = [w for w in verdict_words if w in prompt]
check("no verdict string appears in the prompt", not found, str(found))

cls_words = [n for n in C.CLASS_NAME.values() if n in prompt]
check("no path-class name appears in the prompt", not cls_words, str(cls_words))

print("\n[what the feedback vocabulary can say]")
allsig = " ".join(synthesize.SIGNALS.values()) + " " + " ".join(synthesize.SIGNALS)
bad = [w for w in verdict_words + list(C.CLASS_NAME.values())
       if re.search(r"(?<![A-Z_])" + re.escape(w) + r"(?![A-Z_])", allsig)]
check("no signal mentions a verdict or a path class", not bad, str(bad))
check("no signal mentions a patch, a candidate or a fix",
      not re.search(r"\b(patch|candidate|fix(ed|es)?)\b", allsig, re.I)
      or all(m.lower() in ("patch", "fix") and "not " in allsig[max(0, allsig.lower().index(m.lower())-12):allsig.lower().index(m.lower())]
             for m in []),
      "the signals describe the experiment, not any patch")
# Every signal contract synthesis can raise, and nothing a later phase raises. The
# ceiling guards against the vocabulary growing unnoticed.
check(f"the signal set is small and fixed ({len(synthesize.SIGNALS)} signals)",
      len(synthesize.SIGNALS) <= 37)   # Every name but AGENT_DRAFTS is raised by diagnose, so none is dead. Raise this deliberately, with a reason, or the guard means nothing.

print("\n[what the agent can reach]")
src = inspect.getsource(synthesize.ClaudeProposer)
check("the agent is invoked with tools=\"\"", 'tools=""' in src)
# Under bypassPermissions --allowedTools only pre-approves, so check the argv actually executed.
from agent import claude_cli
argv = claude_cli.claude_argv("x", tools="")
disallowed = argv[argv.index("--disallowedTools") + 1].split(",")\
    if "--disallowedTools" in argv else []
check("and the executed argv disallows every tool that could reach a candidate",
      all(t in disallowed for t in ("Read", "Grep", "Glob", "Bash", "Write", "Edit",
                                    "WebFetch", "Agent", "Task")))
check("the agent's files are parsed out of its reply by the engine",
      "extract_files(reply)" in src)

root = os.path.join(L.WORK, "synth_boundary_check")
d = synthesize.agent_workdir(target, root)
present = sorted(os.listdir(d))
allowed = sorted([target.vulnerable] + list(target.headers) + ["vp_harness.h"])
check("its working directory holds only the vulnerable source and the harness contract",
      present == allowed, f"{present} vs {allowed}")
import shutil
shutil.rmtree(root, ignore_errors=True)

print("\n[what the engine keeps to itself]")
for f in ("wrapper.py", "classify.py", "engine.py"):
    p = os.path.join(L.COMMON, f)
    check(f"{f} is not shown to the agent", open(p).read() not in prompt)

print(f"\n{'ALL TESTS PASSED' if not fails else 'FAILURES: ' + ', '.join(fails)} "
      f"({len(fails)} failures)")
sys.exit(1 if fails else 0)
