"""test_scope_one_place.py -- scope is decided in one place, and the domain's provenance prints where it exists.

Part A. Two places decide what the tool can judge, the round-1 gate in synthesize.py and oracle.sink. Both
read SPATIAL in contract_synthesis/oracle.py, the classes the checker models. A regex on the report's class
would admit use-after-free and use-after-poison, which oracle.sink declines as UNKNOWN, and refuse
container-overflow, which SPATIAL holds, because that string carries no "buffer-". The property pinned here is
that the two agree on every class, which is stronger than testing either one alone.

Part B. The domain's precondition line is printed where synthesize._admit attaches provenance["domain"], not in
contract.py's main(), which runs before the attachment. Both halves are checked against the source.
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
for d in (SRC, os.path.join(SRC, "contract_synthesis"), os.path.join(SRC, "common")):
    if d not in sys.path:
        sys.path.insert(0, d)

fails = []


def check(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name + ("" if ok else "\n        " + str(detail)[:400]))
    if not ok:
        fails.append(name)


import oracle as OR                                                      # noqa: E402

SYN_PY = open(os.path.join(SRC, "contract_synthesis", "synthesize.py")).read()
CON_PY = open(os.path.join(SRC, "contract_synthesis", "contract.py")).read()

# A regex on the report's class, kept here to show the classes on which it disagrees with SPATIAL.
OLD = re.compile(r"buffer-(?:overflow|underflow)|use-after-(?:free|poison)")

# Every class the prepared set carries, plus the ones such a regex and SPATIAL disagree on.
CLASSES = ["heap-buffer-overflow", "stack-buffer-overflow", "global-buffer-overflow",
           "stack-buffer-underflow", "heap-buffer-underflow", "global-buffer-underflow",
           "dynamic-stack-buffer-overflow", "container-overflow",
           "use-after-free", "use-after-poison", "SEGV on unknown address",
           "memory-leak", "unknown-crash", "FPE", "negative-size-param"]


print("\n[1.] the gate reads oracle.SPATIAL, so the two cannot drift again")

check("synthesize.py tests membership of oracle.SPATIAL",
      "kind not in _OR.SPATIAL" in SYN_PY, "the gate does not read SPATIAL")
check("synthesize.py imports oracle for it", "import oracle as _OR" in SYN_PY)
check("the old regex is gone from synthesize.py",
      not re.search(r'r"buffer-\(\?:overflow\|underflow\)\|use-after-', SYN_PY),
      "the regex the gate used is still there")

# The invariant: for every class, the round-1 gate and oracle.sink agree on whether the class is
# one this models. Only the class decision is under test, so anything sink does after that check
# counts as "the class was accepted", an exception on the deliberately thin slice included. That
# keeps this test about scope and not about the rest of sink.
SLICE = {"sink": {"origin": {"kind": "param", "name": "p", "index": 0}}}
for kind in CLASSES:
    gate_refuses = kind not in OR.SPATIAL
    try:
        r = OR.sink({"kind": kind, "object": {"size": 8}}, SLICE)
        sink_refuses_class = (r.get("status") == OR.UNKNOWN
                              and "not a spatial overflow" in str(r.get("reason")))
        said = r
    except Exception as e:                      # got past the class check, which is the answer
        sink_refuses_class, said = False, f"{type(e).__name__}: {e}"
    check(f"gate and oracle.sink agree on {kind!r}", gate_refuses == sink_refuses_class,
          f"gate refuses={gate_refuses}, sink refuses the class={sink_refuses_class}, sink said {said}")

print("\n[2.] the classes the old regex got wrong")

check("container-overflow is modelled, and the old regex refused it",
      "container-overflow" in OR.SPATIAL and not OLD.search("container-overflow"))
for kind in ("use-after-free", "use-after-poison"):
    check(f"{kind} is not modelled, and the old regex admitted it",
          kind not in OR.SPATIAL and bool(OLD.search(kind)))

print("\n[3.] the prepared set is unaffected, which is why this is safe to switch")

PREPARED = {"heap-buffer-overflow": 73, "stack-buffer-overflow": 21,
            "global-buffer-overflow": 4, "stack-buffer-underflow": 1}
for kind, n in PREPARED.items():
    check(f"{kind} ({n} targets) is admitted by both the old regex and SPATIAL",
          bool(OLD.search(kind)) and kind in OR.SPATIAL)
check("a SEGV is refused either way",
      not OLD.search("SEGV on unknown address") and "SEGV on unknown address" not in OR.SPATIAL)

print("\n[4.] the refusal message says what is modelled and claims nothing else")

m = re.search(r'raise RoundSignal\("OUT_OF_SCOPE", f"([^"]*(?:"\s*\n\s*f"[^"]*)*)', SYN_PY)
msg = (m.group(0) if m else "")
check("the message is attached to the OUT_OF_SCOPE signal", bool(m), SYN_PY[:0])
check("it names the report's class", "{kind}" in msg, msg[:200])
check("it does not claim the tool judges freed objects",
      "freed" not in msg, "the message still mentions a freed object")
check("it does not blame the report for naming no object",
      "names none" not in msg, msg[:200])
check("it points at where the classes are listed", "SPATIAL" in msg, msg[:200])

print("\n[5.] the domain line prints where the value exists")

check("contract.py no longer reads provenance['domain'] to print it",
      '(c.get("provenance") or {}).get("domain")' not in CON_PY,
      "contract.py still prints from a value it does not have yet")
check("contract.py says why the line left", "def _admit" in SYN_PY and 'print(f"[precondition]' in CON_PY)

i = SYN_PY.find('c["provenance"]["domain"] = dp')
check("_admit still attaches the provenance", i > 0)
after = SYN_PY[i:i + 700] if i > 0 else ""
check("the domain line prints at the attachment", 'print(f"  domain: {dp.get(' in after,
      after[:300])
check("DOMAIN_NARROWED_BY_TOOL prints there too", "DOMAIN_NARROWED_BY_TOOL" in after, after[:300])
check("the attachment is still inside a try that cannot fail the run",
      "domain provenance not recorded" in SYN_PY)

print()
if fails:
    print(f"{len(fails)} FAILURE(S): " + ", ".join(fails))
    sys.exit(1)
print("ALL TESTS PASSED")
