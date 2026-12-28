#!/usr/bin/env python3
"""The harness states where the declared input lives, and the engine lays it out so:
`#define VP_INPUT_LAYOUT VP_INPUT_OWN` makes it memory of its own (VP_IN_OWN=1),
`VP_INPUT_PREFIX` or no declaration makes it the object's first N bytes. The
environment's derivation never decides it. An input longer than the object is its own
memory, and a harness that declares PREFIX then is refused as INPUT_NOT_PREFIX. The
contract records the layout and why.
"""
import copy, os, shutil, sys, tempfile
from types import SimpleNamespace
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")     # the target these checks are written against
os.environ.setdefault("VP_HARNESS", "reference")   # never spend agent rounds in a test
import engine, targetspec, contract, synthesize                           # noqa: E402
import signals as SIG                                                     # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


class T:
    def __init__(self, size, env=None):
        self.environment, self.size = env or {}, size
    def sink_bytes(self, N):
        return self.size or N


tmp = tempfile.mkdtemp(prefix="vp_test_harness_layout_")
def harness(body):
    p = os.path.join(tmp, f"h{len(os.listdir(tmp))}.c")
    with open(p, "w") as fh:
        fh.write('#include "vp_harness.h"\n' + body)
    return p

SETUP = "void vp_harness_setup(void) { (void)vp_sink_object(); u = vp_input(); }\n"
OWN = harness("#define VP_INPUT_LAYOUT VP_INPUT_OWN\n" + SETUP)
PREFIX = harness("#define VP_INPUT_LAYOUT VP_INPUT_PREFIX\n" + SETUP)
NONE = harness(SETUP)
COMMENTED = harness("/* #define VP_INPUT_LAYOUT VP_INPUT_OWN */\n// #define VP_INPUT_LAYOUT VP_INPUT_OWN\n" + SETUP)
BAD = harness("#define VP_INPUT_LAYOUT 7\n" + SETUP)
said_own = {"domain": {"sink_is_input": False}}
said_object = {"domain": {"sink_is_input": True}}

print("[the harness declares, whatever the environment derived]")
check("VP_INPUT_OWN is memory of its own, over a derivation of the object",
      engine.input_layout(T(64, said_object), 4, OWN) == ("OWN", "declared VP_INPUT_OWN"))
check("VP_INPUT_PREFIX is the object's prefix, over a derivation of its own memory",
      engine.input_layout(T(64, said_own), 4, PREFIX) == ("PREFIX", "declared VP_INPUT_PREFIX"))
check("calling vp_input() without a declaration decides nothing: PREFIX",
      engine.input_layout(T(64, said_own), 4, NONE) == ("PREFIX", "no declaration: VP_INPUT_PREFIX"))
check("a declaration in a comment is not one", engine.declared_layout(COMMENTED) is None)
check("and no harness at all is PREFIX, whatever was derived",
      engine.input_layout(T(64, said_own), 4)[0] == "PREFIX")
check("the defines follow", "VP_IN_OWN=1" in engine.sink_defines(T(64, said_object), 4, OWN)
      and "VP_IN_OWN=0" in engine.sink_defines(T(64, said_own), 4, PREFIX))
try:
    engine.declared_layout(BAD); bad = None
except engine.BuildError as e:
    bad = str(e)
check("any other value is a build error the agent is shown", bad and "VP_INPUT_OWN or VP_INPUT_PREFIX" in bad, str(bad))

print("\n[an input longer than the object cannot be its prefix]")
check("it is its own memory where the harness says nothing",
      engine.input_layout(T(1), 2, NONE) == ("OWN", "the input is longer than the object"))
check("or declares OWN", engine.input_layout(T(1), 2, OWN)[0] == "OWN")
try:
    engine.input_layout(T(1), 2, PREFIX); why = None
except engine.BuildError as e:
    why = str(e)
check("a harness that declares PREFIX is refused by name", why and why.startswith("INPUT_NOT_PREFIX:"), str(why))
check("which is a harness signal the agent can act on",
      SIG.agent_visible("INPUT_NOT_PREFIX") and "VP_INPUT_OWN" in SIG.text("INPUT_NOT_PREFIX"))

print("\n[the contract records the layout and why]")
os.environ["VP_SINK_OBJECT"] = "1"
strntol = targetspec.TARGETS["strntol"]
ref = os.path.join(L.CONTRACT_SYNTHESIS, "harness_reference.c")
N = 2
sink = contract.declared_span(strntol, ref, N, os.path.join(tmp, "probe"))
check("the reference harness declares nothing and is PREFIX",
      sink.get("input_layout") == "PREFIX" and sink.get("input_layout_why") == "no declaration: VP_INPUT_PREFIX",
      str(sink))
t = SimpleNamespace(function="f", environment={}, vulnerable="vul.c", headers=[], directory=tmp,
                    spec_file="", path=lambda f: os.path.join(tmp, f))
with open(os.path.join(tmp, "vul.c"), "w") as fh:
    fh.write("int f(void) { return 0; }\n")
c = contract._contract(t, ref, N, 0, {"queries": 0, "exploration_completed": False, "reasons": []}, [],
                       {"unsound": False, "obs": set(), "cov": b"", "not_called": 0},
                       {"in_domain": False, "faulted": False, "declared": False, "bytes": []},
                       {"missed": 0, "spurious": 0}, [], "", sink_info=dict(sink))
so = c.get("sink_object") or {}
check("contract.json names the layout and why",
      so.get("input_layout") == "PREFIX" and so.get("input_layout_why") == "no declaration: VP_INPUT_PREFIX", str(so))

print("\n[a PREFIX declaration on an input longer than the object ends the round as INPUT_NOT_PREFIX]")
tiny = copy.deepcopy(strntol)
tiny.sink_bytes = lambda n: 1
bad_ref = os.path.join(tmp, "harness_prefix.c")
with open(ref) as fh, open(bad_ref, "w") as out:
    out.write("#define VP_INPUT_LAYOUT VP_INPUT_PREFIX\n" + fh.read())
c, facts, paths, notes = contract.derive(tiny, bad_ref, N, os.path.join(tmp, "derive"), max_time=10)
sig, detail = synthesize.diagnose(c, facts, paths, notes)
check("the signal is INPUT_NOT_PREFIX and nothing was run", sig == "INPUT_NOT_PREFIX" and facts["queries"] == 0,
      f"{sig}: {detail}")

print("\n[the prompt asks for the declaration, and gives the derivation only as a hint]")
r = synthesize.object_rule(strntol)
check("the prompt names both declarations", "#define VP_INPUT_LAYOUT VP_INPUT_PREFIX" in r
      and "#define VP_INPUT_LAYOUT VP_INPUT_OWN" in r and "a hint and not a rule" in r)
print("\n[the declaration probe lays the input out as the harness declares it]")
import subprocess
probe_h = os.path.join(tmp, "probe_layout.c")
with open(probe_h, "w") as fh:
    fh.write('#include <stdio.h>\n#include "vp_harness.h"\n'
             'void vp_harness_setup(void) { unsigned char *o = vp_sink_object(), *i = vp_input();\n'
             '  fprintf(stderr, "IN_OBJECT=%d\\n", i >= o && i < o + VP_S); }\n'
             'int vp_harness_call(void) { return 0; }\n')
for own, want in ((0, "IN_OBJECT=1"), (1, "IN_OBJECT=0")):
    exe = os.path.join(tmp, f"probe{own}")
    cmd = ["clang-14", "-O0", "-DVP_SINK_OBJECT=1", "-DVP_N=2", "-DVP_S=8", "-DVP_RZ=8",
           f"-DVP_IN_OWN={own}", f"-I{L.CONTRACT_SYNTHESIS}", f"-I{engine.KINC}", f"-I{engine.RT}",
           probe_h, os.path.join(L.CONTRACT_SYNTHESIS, "harness_probe.c"),
           os.path.join(engine.RT, "vp_probes.c"), os.path.join(engine.RT, "vp_undolog.c"), "-o", exe]
    b = subprocess.run(cmd, capture_output=True, text=True)
    r = subprocess.run([exe], capture_output=True, text=True) if b.returncode == 0 else None
    check(f"VP_IN_OWN={own}: the input is {'separate memory' if own else 'the object prefix'}",
          r is not None and want in r.stderr, (b.stderr[-300:] if r is None else r.stderr[-200:]))

os.environ.pop("VP_SINK_OBJECT")
shutil.rmtree(tmp, ignore_errors=True)

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
