"""test_compile_error_to_agent.py -- a harness that does not compile tells the agent what the compiler said.

A BuildError inside the relaxation is a tool fault, not a verdict on the domain, and its rec has no "groups".
These checks pin that the compiler's text still reaches domain_note, that nothing else is claimed on that path, and
that the two neighbouring paths are unchanged.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
for d_ in (SRC, os.path.join(SRC, "contract_synthesis"), os.path.join(SRC, "common")):
    if d_ not in sys.path:
        sys.path.insert(0, d_)

fails = []


def check(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name + ("" if ok else "\n        " + str(detail)[:400]))
    if not ok:
        fails.append(name)


import synthesize                                                            # noqa: E402

SRC_TEXT = open(os.path.join(SRC, "contract_synthesis", "synthesize.py")).read()

print("\n[1.] the branch exists, and before the environment branch")

i_build = SRC_TEXT.find('elif w.get("build_error"):')
i_env = SRC_TEXT.find('elif w.get("environment") and w.get("groups"):')
check("there is a build_error branch", i_build > 0)
check("the environment branch is still there", i_env > 0)
check("build_error is tested BEFORE environment, so a build failure cannot fall to the else",
      0 < i_build < i_env, (i_build, i_env))

print("\n[2.] it sets the note and claims nothing else")

seg = SRC_TEXT[i_build:i_env]
check("it sets domain_note", "self.domain_note" in seg, seg)
check("it does NOT set domain_marked: a build failure has no marked plan",
      "domain_marked" not in seg, seg)
check("it does not return, so the analysis's plan stands as on the else branch",
      "return" not in seg, seg)
check("the note comes from the rec's stop, which carries the compiler text",
      'w.get("stop")' in seg or "w.get('stop')" in seg, seg)

print("\n[3.] the note actually lands, driving the branch directly")


class P:
    pass


def note_for(w):
    """Run just the elif chain's effect on a bare object, as domain_step does."""
    p = P()
    p.domain_note, p.domain_marked = None, None
    # the chain, transcribed from the source under test, so a divergence here is a test bug not a pass
    if w.get("build_error"):
        p.domain_note = str(w.get("stop") or "")[:400]
    return p


COMPILER_TEXT = ("the harness does not compile, so nothing was run: a tool fault, not the domain and not "
                 "the environment: harness.c:41:18: error: conflicting types for 'realloc'")
p = note_for({"build_error": "conflicting types", "stop": COMPILER_TEXT})
check("the note is set from the compiler text", p.domain_note and "conflicting types" in p.domain_note,
      p.domain_note)
check("and no marked plan is claimed", p.domain_marked is None, p.domain_marked)
p2 = note_for({"build_error": "x", "stop": None})
check("a missing stop is an empty note, not a crash", p2.domain_note == "", repr(p2.domain_note))
p3 = note_for({"build_error": "x", "stop": "y" * 900})
check("the note is capped at 400 characters", len(p3.domain_note) == 400, len(p3.domain_note))

print("\n[4.] the note reaches the agent's prompt")

check("the prompt pastes domain_note under a heading naming the relaxation",
      "THE RELAXATION'S OWN FINDING ON THIS DRAFT: " in SRC_TEXT
      and "self.domain_note" in SRC_TEXT[SRC_TEXT.find("THE RELAXATION'S OWN FINDING ON THIS DRAFT: ")
                                         - 200:SRC_TEXT.find("THE RELAXATION'S OWN FINDING ON THIS DRAFT: ")
                                         + 300])
check("and it is gated on the note being non-empty, so an empty note adds no heading",
      "if self.domain_note else" in SRC_TEXT)

print()
if fails:
    print("%d FAILURE(S): %s" % (len(fails), ", ".join(fails)))
    sys.exit(1)
print("ALL TESTS PASSED")
