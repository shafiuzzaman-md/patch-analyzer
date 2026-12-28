#!/usr/bin/env python3
"""contract_synthesis/klee_feedback.py and engine.run_klee's VP_KLEE_FEEDBACK hook.

1. gtoy (tests/fixtures/gtoy.py) with the frontier word set, through draft_run: the build, a completed and
   exhaustive run, the violations of M at the reported access (one leaving the object, one inside the redzone,
   located by the native replay), the slice and the patch's impacted lines covered.
2. A KLEE toy halted by its time limit: where the states stood (exec_tree.db), the line holding the solver time,
   the 8 KB symbolic array.
3. The same toy killed past its limit: the positions from the last periodic run.istats.
4. A harness that does not build: the compiler's error, nothing run.
5. The CLI end to end.
6. With VP_KLEE_FEEDBACK unset run_klee writes no execution tree, no stderr.txt and no run.json.
7. The .err stack reader.

Needs the image (clang-14, KLEE). Ends with ALL TESTS PASSED.
"""
import json, os, shutil, signal, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
TMP = tempfile.mkdtemp(prefix="vp_test_kfb_")
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC,
                os.path.join(HERE, "fixtures")]
import gtoy                                                             # noqa: E402

td, T = gtoy.make(TMP)
os.environ.update(VP_TARGETS=td, VP_TARGET="gtoy", VP_SINK_OBJECT="1", VP_RZ="8", VP_CANDIDATES="patched")
os.environ.pop("VP_KLEE_FEEDBACK", None)
import vp_layout as L                                                   # noqa: E402
L.WORK = os.path.join(TMP, "work"); os.makedirs(L.WORK, exist_ok=True)

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:700]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


if not shutil.which("clang-14") or not L.klee() or not os.path.exists(L.klee()):
    print("SKIPPED: no clang-14 or KLEE"); sys.exit(0)

import targetspec, materialize, engine, facts                           # noqa: E402
import klee_feedback as kf                                              # noqa: E402

t = targetspec.TARGETS["gtoy"]
carve = materialize.Carve.load(T)
t.poc[1] = bytes([6])
t.leaves = {"parts": gtoy.PLAN["parts"]}
synth = os.path.join(TMP, "synth")
os.makedirs(os.path.join(synth, "agent"))
H = os.path.join(synth, "agent", "harness_agent.c")
open(H, "w").write(gtoy.with_ext(gtoy.draft(carve)))
F = facts.build_facts(t, synth, harness=H, n=1, census=False)

# 1. gtoy through draft_run
d = kf.draft_run(t, H, 1, os.path.join(synth, "agent", "tools", "klee_1"), 60, F)
out = d["kleeout"]
check("the build: ok, helper replays the PoC run's recorded results at the link",
      d["build"]["ok"] and "helper" in d["build"]["replayed"] and "helper" not in d["build"]["stubbed"], d["build"])
check("the run: completed, exhaustive, path counts",
      d["run"]["stopped_by"] == "completed" and d["run"]["exhaustive"] and d["run"]["completed"] >= 1, d["run"])
check("the hook ran KLEE with --write-exec-tree and kept stderr and the exit",
      all(os.path.exists(os.path.join(out, x)) for x in ("exec_tree.db", "stderr.txt", "run.json")),
      os.listdir(out))
v = d["violations"]
check("a violation of M at the reported access, leaving the object (vpm)",
      any(x["kind"] == "vpm" and x["at_reported_access"] and x["line"] == 9 for x in v), v)
check("the PoC's violation inside the redzone, located at line 9 by the native replay",
      any(x["kind"] == "redzone" and x["line"] == 9 and x["at_reported_access"] and x["input"] == "06" for x in v), v)
check("coverage: the slice 3 of 3", d["coverage"]["slice"]["covered"] == 3 and not d["coverage"]["slice"]["missing"],
      d["coverage"])
check("coverage: patched's impacted lines covered", d["coverage"]["impacted"]["patched"]["covered"] == 3
      and not d["coverage"]["impacted"]["patched"]["missing"], d["coverage"])
check("the solver time of line 9 includes M's check (via vp_bound_check_w)",
      any(x["line"] == 9 and "vp_bound_check_w" in x["via"] for x in d["hot"]["lines"]), d["hot"]["lines"])
txt = kf.render(d, F)
check("render: every stage", all(s in txt for s in ("BUILD: ok", "RUN:", "VIOLATIONS OF M: 2", "COVERAGE OF THE SLICE: 3 of 3",
                                                    "COVERAGE OF patched")), txt)

# 2. a toy halted by its time limit
TOY = r"""#include "klee/klee.h"
unsigned char b[8192];
int g(int n) {
  int s = 0;
  for (int i = 0; i < n; i++)
    if (b[(b[i] * 31 + i) % 8192] > 100) s++;
  return s;
}
int main(void) {
  klee_make_symbolic(b, sizeof b, "b");
  return g(64) > 3;
}
"""
toy = os.path.join(TMP, "toy")
os.makedirs(toy)
open(os.path.join(toy, "toy.c"), "w").write(TOY)
bc = os.path.join(toy, "toy.bc")
subprocess.run(["clang-14", "-emit-llvm", "-c", "-g", "-O0", "-Xclang", "-disable-O0-optnone",
                f"-I{L.klee_include()}", os.path.join(toy, "toy.c"), "-o", bc], check=True)
tf = {"f": {"name": "g", "file": os.path.join(toy, "toy.c")}, "report": {"site": {"line": 6, "function": "g"}},
      "slice": {"lines": [5, 6]}, "patches": [], "poc": {"n": 0}, "carve": {}}
os.environ["VP_KLEE_FEEDBACK"] = "1"
o2 = os.path.join(toy, "halt")
engine.run_klee(bc, o2, max_time=8, fn="g")
os.environ.pop("VP_KLEE_FEEDBACK")
h = kf.feedback(o2, None, tf)
check("halted by the time limit, partial paths, not exhaustive",
      h["run"]["stopped_by"] == "max-time" and h["run"]["partial"] and not h["run"]["exhaustive"], h["run"])
check("states at the halt, read from the execution tree, in g's loop",
      h["halted_read_from"] == "exec tree" and h["halted_at"]
      and all(x["function"] == "g" and x["line"] in (4, 5, 6) for x in h["halted_at"])
      and sum(x["count"] for x in h["halted_at"]) == h["run"]["partial"], h["halted_at"])
check("the solver time lands on the loop's line", h["hot"]["lines"] and h["hot"]["lines"][0]["line"] in (5, 6),
      h["hot"]["lines"][:2])
check("the large array: 8192 bytes, the global b", [x[:2] for x in h["large_arrays"]] == [[8192, "global:b"]],
      h["large_arrays"])
check("render: the halt and the array", "STATES AT THE HALT" in kf.render(h, tf)
      and "8192 bytes allocated at global:b" in kf.render(h, tf), kf.render(h, tf))

# 3. the same toy killed past its limit: the last periodic run.istats
o3 = os.path.join(toy, "killed")
cmd = [L.klee(), f"--output-dir={o3}", "--max-time=600s", "--write-exec-tree", "--istats-write-interval=2s", bc]
p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
time.sleep(9)
p.send_signal(signal.SIGKILL)
_o, err = p.communicate()
kf.keep_run(o3, cmd, err, -9, True)
k = kf.feedback(o3, None, tf)
check("a killed run: stopped_by killed, positions from the last periodic run.istats",
      k["run"]["stopped_by"] == "killed" and k["halted_read_from"] == "last periodic run.istats"
      and any(x["function"] == "g" for x in k["halted_at"]), (k["run"], k["halted_at"]))

# 4. a harness that does not build
bad = os.path.join(synth, "agent", "harness_bad.c")
open(bad, "w").write(gtoy.with_ext(gtoy.draft(carve)).replace("vp_harness_setup(void)\n{", "vp_harness_setup(void)\n{ int x = ;", 1))
b = kf.draft_run(t, bad, 1, os.path.join(synth, "agent", "tools", "klee_bad"), 30, F)
check("a harness with a syntax error: build failed with the compiler's line, nothing run",
      not b["build"]["ok"] and any("error" in e for e in b["build"]["errors"]) and b["run"]["stopped_by"] == "not-run",
      b["build"])
check("render of a failed build names the error", kf.render(b, F).startswith("BUILD: failed"), kf.render(b, F))

# 5. the CLI
r = subprocess.run([sys.executable, os.path.join(SRC, "contract_synthesis", "klee_feedback.py"), "run", H,
                    "--max-time", "30"], capture_output=True, text=True,
                   env=dict(os.environ, VP_L_AGENT_KLEE="40"))
check("the CLI prints the feedback (facts.json found beside the harness's synth dir)",
      r.returncode == 0 and "VIOLATIONS OF M" in r.stdout and "COVERAGE OF THE SLICE: 3 of 3" in r.stdout,
      r.stdout[-800:] + r.stderr[-800:])
check("the CLI's run lands under synth/agent/tools", os.path.isdir(os.path.join(synth, "agent", "tools", "klee_2")),
      os.listdir(os.path.join(synth, "agent", "tools")))

# 6. off by default
o6 = os.path.join(toy, "off")
engine.run_klee(bc, o6, max_time=3, fn="g")
check("VP_KLEE_FEEDBACK unset: no execution tree, no stderr.txt, no run.json",
      not any(os.path.exists(os.path.join(o6, x)) for x in ("exec_tree.db", "stderr.txt", "run.json")), os.listdir(o6))

# 7. the .err stack
ERR = """Error: the access fails the assertion M
Stack:
\t#000014253 in vp__violation(0, symbolic, 1)
\t#100014113 in vp__gate(0, symbolic, 8)
\t#200012695 in vp_bound_check_w(0, symbolic, 8)
\t#300015191 in pdfi_deref_compressed_vul(22832348577880, 25, 0) at src-vul/ghostpdl/pdf/pdf_deref.c:560
\t#400014377 in pdfi_deref_compressed(22832348577880, 25, 0) at work/synth/round1/spec/wrapper_spec.c:152
\t#500014322 in vp_harness_call() at work/synth/agent/harness_agent.c:764
"""
st = kf.err_stack(ERR)
check("the .err stack: six frames, the innermost program frame F_vul at pdf_deref.c:560",
      len(st) == 6 and kf.program_frame(st) == ("pdfi_deref_compressed_vul", "src-vul/ghostpdl/pdf/pdf_deref.c", 560),
      st)

print()
if fails:
    print(f"{len(fails)} FAILED: {fails}")
    sys.exit(1)
print("ALL TESTS PASSED")
