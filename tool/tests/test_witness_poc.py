#!/usr/bin/env python3
"""The PoC search replays the symbolic run's own witnesses before its random draws.

Above N = 2 the search tries fixed shapes and a random sample, which cannot hit an input
that needs a particular multi-byte value. The admission run's violating paths already
carry one, so the run is made before the search wherever a search is needed, and their
witnesses are tried ahead of the sample.
"""
import json, os, shutil, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")     # the target these checks are written against
os.environ.setdefault("VP_HARNESS", "reference")   # never spend agent rounds in a test
import targetspec, from_task, contract, engine                            # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


print("[the witnesses come after the shapes and literals, before the sample]")
w = bytes([0x7a, 0x12, 0x20, 0x15])
c = from_task.candidates(4, witnesses=[w, b"\x01\x02"])
shapes = from_task.candidates(4)[:6]
check("the fixed shapes still lead", c[:6] == shapes)
check("a witness of the length is tried right after them", c[6] == w, str(c[6:8]))
check("one of another length is not", b"\x01\x02" not in c)
c2 = from_task.candidates(2, witnesses=[b"\xab\xcd"])
check("at N = 2 it comes before the enumeration", c2.index(b"\xab\xcd") == 6, str(c2.index(b"\xab\xcd")))
check("the observed seed still comes first", from_task.candidates(4, seed=b"seed", witnesses=[w])[:1] == [b"seed"])

if not os.path.exists(L.klee()) and not any(os.access(os.path.join(p, "klee"), os.X_OK)
                                              for p in os.environ.get("PATH", "").split(":")):
    print("\n[SKIPPED: no KLEE for the end-to-end check]")
    print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
    sys.exit(1 if fails else 0)

print("\n[a crash that needs one 4-byte value is found through the run's witness]")
VUL = r'''int magic(const unsigned char *b, unsigned int n)
{
	unsigned int i = 0;
	if (b[0] * 7 + b[1] == 1000 && (b[2] ^ b[0]) == 0x5a && b[3] == (unsigned char)(b[1] + 3))
		i = n;
	return b[i];
}
'''
HARNESS = r'''#include "vp_harness.h"
int magic(const unsigned char *b, unsigned int n);
#ifndef VP_N
#define VP_N 4
#endif
static unsigned char *h_buf;
void vp_harness_setup(void) { h_buf = vp_sink_object(); }
int vp_harness_call(void) { return magic(h_buf, VP_N); }
'''
root = tempfile.mkdtemp(prefix="vp_test_witness_poc_")
tdir = os.path.join(root, "magic")
os.makedirs(tdir)
for name, text in (("vul.c", VUL), ("harness_reference.c", HARNESS)):
    with open(os.path.join(tdir, name), "w") as fh:
        fh.write(text)
spec = {"name": "magic", "function": "magic", "ret": "int",
        "params": [["const unsigned char *", "a_b"], ["unsigned int", "a_n"]],
        "sink_arg": 0, "dir": "magic", "headers": [], "vulnerable": "vul.c",
        "runtime": "object-gated", "poc": {},
        "report": {"kind": "heap-buffer-overflow", "access": "READ of size 1", "file": "vul.c",
                   "frame": [0, "magic", "vul.c", 6],
                   "object": {"kind": "heap", "size": 4, "name": None, "line": None, "frame": None,
                              "at": {"bytes": 0, "side": "right"}}}}
with open(os.path.join(root, "magic.json"), "w") as fh:
    json.dump(spec, fh)
t = targetspec.load_targets(root)["magic"]
os.environ["VP_SINK_OBJECT"] = "1"
harness = t.path("harness_reference.c")
work = os.path.join(root, "work")
sink = contract.declared_span(t, harness, 4, os.path.join(work, "probe0"))
got, _, at_line, seen = contract.search_poc_sink(t, harness, 4, os.path.join(work, "bare"), sink_info=sink)
check("without the witnesses the search does not find it", got is None,
      f"{got!r} after {seen['inputs']} inputs")
runs = []
_run_klee = engine.run_klee
engine.run_klee = lambda *a, **k: runs.append(1) or _run_klee(*a, **k)
c, facts, paths, notes = contract.derive(t, harness, 4, os.path.join(work, "derive"), max_time=60)
engine.run_klee = _run_klee
s = c["poc"].get("searched") or {}
b = bytes(c["poc"]["bytes"])
check("the run's violating paths were handed to the search", s.get("witnesses", 0) > 0, str(s))
check("and the search found the input through one of them", s.get("found") and len(b) == 4, str(s))
check("which is the one input shape that crashes",
      len(b) == 4 and b[0] * 7 + b[1] == 1000 and b[2] ^ b[0] == 0x5a and b[3] == (b[1] + 3) & 0xff, b.hex())
check("it reproduces under the guard page with the bound firing",
      c["poc"]["in_domain"] and c["poc"]["faulted"] and c["poc"]["declared"], str(c["poc"]))
check("the symbolic run was made once and its facts kept",
      len(runs) == 1 and facts["queries"] > 0 and len(paths) > 0, f"{len(runs)} runs")
shutil.rmtree(root, ignore_errors=True)

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
