#!/usr/bin/env python3
"""A reported object that is a local of the function under test is made the engine's object
by the loop itself, as local_rewrite.py does by hand: contract synthesis rewrites the
vulnerable module before any round, and differential analysis each candidate alike before
it is judged, a candidate added after admission included. The local is then dead after the
call and not observed. Where the rewrite cannot take the local, OBJECT_IS_LOCAL names the
line that stops it; a candidate it cannot take alike is not judged. The end-to-end case is a
task built through from_task and judged with a fixed reply for the agent.
"""
import json, os, shutil, subprocess, sys, tempfile
# The per-candidate harness, the havoc stubs and native enumeration are the defaults; this test checks
# its mechanism without them (toys have no own PoC run): the shared harness, zero stubs, KLEE
os.environ.setdefault("VP_CANDIDATE_HARNESS", "shared")
os.environ.setdefault("VP_STUB_MODE", "off")
os.environ.setdefault("VP_ENUM_NATIVE", "0")
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")     # the target these checks are written against
os.environ.setdefault("VP_HARNESS", "reference")   # never spend agent rounds in a test
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import targetspec, synthesize, oracle, local_rewrite as R                         # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

SRC = """#include <string.h>

int sum_copy(const unsigned char *s, unsigned n)
{
    unsigned char buf[8];
    unsigned i, r = 0;

    for (i = 0; i < n; i++)
        buf[i] = s[i];
    for (i = 0; i < n && i < 8; i++)
        r += buf[i];
    return (int)r;
}
"""
FIXED = SRC.replace("i < n; i++)\n        buf", "i < n && i < sizeof buf; i++)\n        buf")
LOCAL = {"kind": "local", "name": "buf", "ssa": "%3"}
STACK = {"kind": "stack", "size": 8, "name": "buf", "line": 5, "frame": "sum_copy", "at": None}
REPORT = {"kind": "stack-buffer-overflow", "access": "WRITE of size 1", "file": "src/loc.c",
          "lines": [3, 13], "frame": [0, "sum_copy", "loc.c", 9], "object": STACK}
SPEC = {"function": "sum_copy", "ret": "int", "sink_arg": 0, "runtime": "object-gated",
        "params": [["const unsigned char *", "a_s"], ["unsigned int", "a_n"]], "report": REPORT}

tmp = tempfile.mkdtemp(prefix="vp_local_object_")
def target(name, base=LOCAL, **files):
    d = os.path.join(tmp, "targets", name)
    os.makedirs(d)
    for f, text in files.items():
        with open(os.path.join(d, f), "w") as fh:
            fh.write(text)
    spec = dict(SPEC, name=name, dir=name, environment={"checker": {"status": "READY", "base": base}})
    with open(os.path.join(tmp, "targets", name + ".json"), "w") as fh:
        json.dump(spec, fh)
    return targetspec._from_dict(spec, os.path.join(tmp, "targets"))
def text(t, f):
    with open(t.path(f)) as fh:
        return fh.read()

try:
    print("[contract synthesis takes the local in the vulnerable module alone, before any round]")
    os.environ.pop("VP_LOCAL_OBJECT", None)
    t = target("loc", **{"vul.c": SRC, "noop.c": SRC, "patched.c": FIXED})
    check("nothing is refused", synthesize.take_local(t) is None)
    check("the vulnerable module takes the engine's object", "vp_sink_local();" in text(t, "vul.c")
          and "(*ext_local_buf)[i] = s[i];" in text(t, "vul.c") and R.taken(t.directory, "sum_copy") == "buf")
    check("and no candidate is touched", text(t, "noop.c") == SRC and text(t, "patched.c") == FIXED)
    check("the run is under VP_LOCAL_OBJECT, so the contract records it as one by hand",
          os.environ.get("VP_LOCAL_OBJECT") == "1")
    once = text(t, "vul.c")
    os.environ.pop("VP_LOCAL_OBJECT", None)
    check("a run that comes back reads the rewrite back", synthesize.take_local(t) is None
          and text(t, "vul.c") == once and os.environ.get("VP_LOCAL_OBJECT") == "1")
    os.environ.pop("VP_LOCAL_OBJECT", None)
    p = target("param", base={"kind": "param", "index": 0, "name": "s"}, **{"vul.c": SRC})
    check("an object the call carries in is left alone", synthesize.take_local(p) is None
          and text(p, "vul.c") == SRC and "VP_LOCAL_OBJECT" not in os.environ)

    print("\n[what the rewrite cannot take is refused before any round, naming the line]")
    rec = target("rec", **{"vul.c": SRC.replace("    unsigned i, r = 0;\n",
                                                "    unsigned i, r = 0;\n    if (n > 64) return sum_copy(s, n - 64);\n")})
    why = synthesize.take_local(rec)
    check("a function that calls itself is taken with an object for each activation", why is None
          and "vp_sink_local_push()" in text(rec, "vul.c"), str(why))
    os.environ.pop("VP_LOCAL_OBJECT", None)
    st = target("st", **{"vul.c": SRC.replace("unsigned char buf[8];", "struct pair buf = {0};")})
    why = synthesize.take_local(st)
    check("a local with an initializer", why and "line 5: buf is declared as 'struct pair buf = {0};'" in why
          and "'buf', a local of sum_copy" in why, str(why))
    check("and its module is left as it was", "vp_sink_local" not in text(st, "vul.c")
          and "VP_LOCAL_OBJECT" not in os.environ)
    env = dict(os.environ, VP_TARGETS=os.path.join(tmp, "targets"), VP_TARGET="st",
               VP_WORK_ROOT=os.path.join(tmp, "work"))
    r = subprocess.run([sys.executable, L.script("synthesize.py"), "1", "--scripted"], env=env,
                       capture_output=True, text=True, timeout=300)
    check("the loop says so as OBJECT_IS_LOCAL and stops", r.returncode == 1 and
          "OBJECT_IS_LOCAL: the reported object is 'buf', a local of sum_copy" in r.stdout
          and "buf is declared as" in r.stdout, (r.stdout + r.stderr)[-400:])

    print("\n[the engine's reading of the rewritten module still names the local]")
    def sl(origin):
        return {"sink": {"origin": origin, "index_params": [], "index_constants": [0, 1], "index_loop": True},
                "access": {"line": 9, "kind": "store", "write": True},
                "input": {"calls": [], "loads_through": [{"kind": "param", "index": 0, "name": "s"}]},
                "length": [{"kind": "param", "index": 1, "name": "n"}], "guards": [],
                "params": ["%0", "%1"], "param_names": ["s", "n"]}
    rep = dict(REPORT, function="sum_copy")
    before = oracle.environment(rep, sl(LOCAL), ["const unsigned char *", "unsigned int"])
    after = oracle.environment(rep, sl({"kind": "call", "callee": "vp_sink_local"}),
                               ["const unsigned char *", "unsigned int"])
    check("the checker is on buf, as before the rewrite", after["checker"]["status"] == "READY"
          and after["checker"]["base"] == {"kind": "local", "name": "buf"}
          and after["checker"]["size"] == before["checker"]["size"] == 8, str(after["checker"])[:200])
    check("and the domain is the one derived before it",
          {k: after["domain"].get(k) for k in ("status", "n", "rule", "sink_is_input")}
          == {k: before["domain"].get(k) for k in ("status", "n", "rule", "sink_is_input")}, str(after["domain"]))

    print("\n[the prompt says the function finds the object by itself]")
    was = os.environ.get("VP_SINK_OBJECT")
    os.environ["VP_SINK_OBJECT"] = "1"
    rule, plain = synthesize.object_rule(t), synthesize.object_rule(p)
    if was is None:
        os.environ.pop("VP_SINK_OBJECT")
    else:
        os.environ["VP_SINK_OBJECT"] = was
    check("its local, and not to pass the object in", "A LOCAL OF sum_copy, `buf`" in rule
          and "do not pass it to sum_copy" in " ".join(rule.split()), rule[:200])
    check("and nothing of the kind where the module takes no local", "A LOCAL OF" not in plain)

    print("\n[end to end: the loop takes the local, and each candidate alike when judged]")
    if not shutil.which(L.klee()):
        print("  SKIPPED: no KLEE")
    else:
        task = os.path.join(tmp, "task")
        os.makedirs(os.path.join(task, "src"))
        with open(os.path.join(task, "src", "loc.c"), "w") as fh:
            fh.write(SRC)
        with open(os.path.join(task, "patch.diff"), "w") as fh:
            fh.write("--- a/src/loc.c\n+++ b/src/loc.c\n@@ -5,7 +5,7 @@\n     unsigned char buf[8];\n"
                     "     unsigned i, r = 0;\n \n-    for (i = 0; i < n; i++)\n"
                     "+    for (i = 0; i < n && i < sizeof buf; i++)\n         buf[i] = s[i];\n"
                     "     for (i = 0; i < n && i < 8; i++)\n         r += buf[i];\n")
        with open(os.path.join(task, "crash.txt"), "w") as fh:
            fh.write("==1==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7ffd00000028 at pc 0x4c1234\n"
                     "WRITE of size 1 at 0x7ffd00000028 thread T0\n"
                     "    #0 0x4c1233 in sum_copy /src/loc.c:9:16\n"
                     "    #1 0x4c0fff in LLVMFuzzerTestOneInput /src/fuzz.c:9:5\n\n"
                     "Address 0x7ffd00000028 is located in stack of thread T0 at offset 40 in frame\n"
                     "    #0 0x4c1100 in sum_copy /src/loc.c:4\n\n"
                     "  This frame has 1 object(s):\n"
                     "    [32, 40) 'buf' (line 5) <== Memory access at offset 40 overflows this variable\n"
                     "SUMMARY: AddressSanitizer: stack-buffer-overflow in sum_copy\n")
        with open(os.path.join(tmp, "reply.md"), "w") as fh:
            fh.write("```c\n/* harness.c */\n#include \"vp_harness.h\"\n#define VP_INPUT_LAYOUT VP_INPUT_OWN\n"
                     "#ifndef VP_N\n#define VP_N 1\n#endif\n\n"
                     "int sum_copy(const unsigned char *s, unsigned int n);\n\n"
                     "static unsigned char h_src[16] = \"abcdefghijklmnop\";\nstatic unsigned h_n;\n\n"
                     "void vp_harness_setup(void)\n{\n\t(void)vp_sink_object();\n"
                     "\th_n = ((const unsigned char *)vp_input())[0] & 15;\n}\n\n"
                     "int vp_harness_call(void)\n{\n\treturn sum_copy(h_src, h_n);\n}\n```\n")
        e2e = os.path.join(tmp, "e2e")
        r = subprocess.run([sys.executable, L.script("from_task.py"), "--name", "loc", "--source",
                            os.path.join(task, "src"), "--patch", os.path.join(task, "patch.diff"),
                            "--report", os.path.join(task, "crash.txt"), "--targets", e2e,
                            "--function", "sum_copy", "--no-poc"], capture_output=True, text=True, timeout=600)
        check("the task builds, its object the local buf", r.returncode == 0 and "the bound is on buf" in r.stdout,
              (r.stdout + r.stderr)[-500:])
        tdir = os.path.join(e2e, "loc")
        env = {k: v for k, v in os.environ.items() if k not in ("VP_HARNESS", "VP_LOCAL_OBJECT", "VP_N")}
        env.update(VP_TARGETS=e2e, VP_TARGET="loc", VP_WORK_ROOT=os.path.join(tmp, "work_e2e"),
                   VP_AGENT=f"cat {os.path.join(tmp, 'reply.md')}")
        def verify(cand, *more):
            return subprocess.run([sys.executable, L.script("verify.py"), "--target", "loc", "--candidate", cand,
                                   "--n", "1", "--rounds", "1", *more], env=env, capture_output=True, text=True,
                                  timeout=1800)
        noop = open(os.path.join(tdir, "noop.c")).read()
        import verify as V
        count = ["--count"] if V.counting_python()[0] else []      # the cells, where z3 is
        r = verify("patched", *count)
        check("contract synthesis takes the local and admits the contract",
              "takes the engine's object in its place" in r.stdout and "contract ADMITTED" in r.stdout,
              r.stdout[-800:])
        check("the patched version, taken alike, is verified",
              "buf, a local of sum_copy, takes the engine's object in both versions" in r.stdout
              and "verification output: Complete fix and functionally equivalent" in r.stdout, r.stdout[-800:])
        check("the local is dead after the call, so nothing of it is observed",
              "[2] observation: [0] byte(s) per path" in r.stdout, r.stdout[-800:])
        check("and the counts are the crashing lengths 9 to 15", not count
              or "removed=112 remaining=0 introduced=0 divergent=0 equivalent=144" in r.stdout, r.stdout[-400:])
        with open(os.path.join(tmp, "work_e2e", "contract_loc_N1_sink.json")) as fh:
            check("the contract records VP_LOCAL_OBJECT", json.load(fh)["knobs"].get("VP_LOCAL_OBJECT") == "1")
        check("a candidate not yet judged is not touched", open(os.path.join(tdir, "noop.c")).read() == noop)
        with open(os.path.join(tdir, "late.c"), "w") as fh:
            fh.write(noop)
        r = verify("late", *count)
        check("a candidate added after admission is taken alike and judged as the no-op is",
              "takes the engine's object in both versions" in r.stdout
              and "verification output: Incomplete fix" in r.stdout and (not count or
              "removed=0 remaining=112 introduced=0 divergent=0 equivalent=144" in r.stdout), r.stdout[-800:])
        big = noop.replace("unsigned char buf[8];", "unsigned char buf[16];")
        with open(os.path.join(tdir, "big.c"), "w") as fh:
            fh.write(big)
        r = verify("big")
        check("one that declares the local larger is taken with its own size, and M is not judged on it",
              "LOCAL_OBJECT_RESIZED" in r.stdout
              and "the candidate declares buf[16], the vulnerable module buf[8]" in r.stdout,
              f"exit {r.returncode}: " + r.stdout[-1500:])
        check("and it keeps its own dimensions",
              "(*const ext_local_buf)[16]" in open(os.path.join(tdir, "big.c")).read())
finally:
    os.environ.pop("VP_LOCAL_OBJECT", None)
    shutil.rmtree(tmp, ignore_errors=True)

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
