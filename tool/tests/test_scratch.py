#!/usr/bin/env python3
"""A run's bulk scratch goes after its last reader (common/scratch.py).

1. sweep removes the solver, counter, coverage and build files under a tree and nothing else; VP_KEEP_SCRATCH=1 keeps all.
2. cell_trees names one candidate's own trees at one N, never the synthesis or specification tree or another candidate's.
3. final: a verdict or a budget signal is complete; a defect signal or an incomplete count is not.
4. enumerate_native.run removes the twin's pcs.bin and slots.bin once it has read them back (a stood-in twin).
5. contract._replay removes its feed and answers once every answer is out; keep=True (the PoC's) and a replay that
   answered short keep them (a stood-in driver).
6. record_run sweeps the cell's own trees after the record and the summary line, guarded by scratch.final.
Runs on the host; ends with ALL TESTS PASSED."""
import os, shutil, stat, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, d) for d in ("common", "contract_synthesis", "differential_analysis")] + [SRC]
# under the tool's work root, not /tmp: the stood-in twin and driver are executed, and /tmp may be mounted noexec
_WR = os.environ.get("VP_WORK_ROOT") or os.path.join(SRC, "work")
os.makedirs(_WR, exist_ok=True)
TMP = tempfile.mkdtemp(prefix="vp_test_scratch_", dir=_WR)
fails = []


def check(name, ok):
    print(("ok:   " if ok else "FAIL: ") + name)
    if not ok:
        fails.append(name)


def touch(path, size=1):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(b"x" * size)
    return path


def script(path, text):
    with open(path, "w") as fh:
        fh.write(text)
    os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)
    return path


os.environ.pop("VP_KEEP_SCRATCH", None)
try:
    import scratch
except ImportError:
    scratch = None
check("common/scratch.py is there", scratch is not None)

# 1. the sweep's classes
if scratch:
    root = os.path.join(TMP, "work_T_C_N2_zs")
    gone = [touch(os.path.join(root, "kleeout", f)) for f in ("test000001.smt2", "test000001.smt2.cnf",
                                                               "test000001.kquery", "assembly.ll", "run.istats")]
    gone += [touch(os.path.join(root, f), 3) for f in ("vul.ll", "cnd.ll", "linked.bc", "harness.o")]
    gone += [touch(os.path.join(root, "enumerate", "runs", "probe1", f)) for f in ("pcs.bin", "slots.bin")]
    gone += [touch(os.path.join(root, "replay", f)) for f in ("inputs.hex", "out.txt")]
    kept = [touch(os.path.join(root, "kleeout", f)) for f in ("test000001.ktest", "run.stats", "info",
                                                               "messages.txt", "enumerated.json")]
    kept += [touch(os.path.join(root, f)) for f in ("handoff.json", "harness_check.c", "replay.c")]
    kept += [touch(os.path.join(root, "own", "g2_edit.json")), touch(os.path.join(root, "replay", "inputs.txt")),
             touch(os.path.join(root, "replay", "replay")), touch(os.path.join(root, "enumerate", "runs", "probe1", "twin.out"))]
    planned = {p for p, _ in scratch.plan(root)}
    check("plan names every scratch file and no other", planned == set(gone))
    os.environ["VP_KEEP_SCRATCH"] = "1"
    check("VP_KEEP_SCRATCH=1: the sweep removes nothing", scratch.sweep(root) == (0, 0) and all(os.path.exists(p) for p in gone))
    check("VP_KEEP_SCRATCH=1: unlink removes nothing", scratch.unlink(gone[0]) == 0 and os.path.exists(gone[0]))
    del os.environ["VP_KEEP_SCRATCH"]
    n, b = scratch.sweep(root)
    check("the sweep removes the scratch files and reports them", n == len(gone) and b == sum(1 for _ in gone[:5]) * 1 + 3 * 4 + 4
          and not any(os.path.exists(p) for p in gone))
    check("the other files stay", all(os.path.exists(p) for p in kept))
    check("unlink frees what it removes and tolerates a missing file",
          scratch.unlink(kept[0], os.path.join(root, "absent")) == 1 and not os.path.exists(kept[0]))

    # 2. the cell's own trees
    wr = os.path.join(TMP, "workroot")
    mine = ["work_T_C_N2_zs", "work_T_C_N2", "work_T_C_N2_t4", "esc_T_C_N2", "bounded_T_C"]
    others = ["work_T_C_N12_zs", "work_T_Cx_N2_zs", "work_T_patched_N2_zs", "synth_T_N2", "spec_T_N2_sink",
              "esc_T_C_N12", "bounded_T_Cx", "src_T", "harness_T_agent.c"]
    for d in mine + others[:-1]:
        os.makedirs(os.path.join(wr, d))
    touch(os.path.join(wr, others[-1]))
    got = scratch.cell_trees("T", "C", 2, work_root=wr)
    check("cell_trees: the candidate's trees at its N, and no other",
          sorted(os.path.basename(d) for d in got) == sorted(mine))
    check("cell_trees: the developer's cell owns its own trees only",
          [os.path.basename(d) for d in scratch.cell_trees("T", "patched", 2, work_root=wr)] == ["work_T_patched_N2_zs"])
    check("cell_trees: a missing work root is no tree", scratch.cell_trees("T", "C", 2, work_root=os.path.join(wr, "no")) == [])

    # 3. what is final
    check("a verdict is final", scratch.final({"verdict": "Complete fix", "completeness": "EXHAUSTIVE"}))
    check("a budget signal is final", all(scratch.final({"status": s}) for s in
                                          ("EXPLORATION_PARTIAL", "SYNTHESIS_BUDGET_EXHAUSTED", "COUNT_BUDGET_EXHAUSTED")))
    check("a defect signal is not", not scratch.final({"status": "REPLAY_NOT_CONFIRMED"}) and not scratch.final({})
          and not scratch.final(None))
    check("an incomplete count keeps the constraints", not scratch.final({"verdict": "Complete fix"}, {"status": "COUNT_INCOMPLETE"}))
    check("a count stopped by its budget is final", scratch.final({"verdict": "Complete fix"}, {"status": "COUNT_BUDGET_EXHAUSTED"}))

# 4. the twin's files
try:
    import enumerate_native as EN
except Exception as e:                       # noqa: BLE001
    EN = None
    print("enumerate_native import:", e)
check("enumerate_native imports", EN is not None)
if EN and scratch:
    twin = script(os.path.join(TMP, "twin.py"), f'''#!/usr/bin/env python3
import struct, sys
res, pcs, base, flip, live, arg_count, jobs, timeout = sys.argv[1:9]
count = int(arg_count) if not arg_count.startswith("@") else len(open(arg_count[1:]).read().split())
open(res, "wb").write(b"\\0" * ({EN.SLOT.size} * count))
open(pcs, "wb").write(struct.pack("<3Q", 0x401000, 0, 0x401010))
''')
    w = os.path.join(TMP, "twin_run")
    slots, gate = EN.run(twin, w, 2, b"\0\0", [0, 1], count=3)
    check("run reads the slots and the gate's PCs back", len(slots) == 3 and gate == {0x401000, 0x401010})
    check("run removed pcs.bin and slots.bin once read", not os.path.exists(os.path.join(w, "pcs.bin"))
          and not os.path.exists(os.path.join(w, "slots.bin")))
    check("the twin's output stays", os.path.exists(os.path.join(w, "twin.out")))
    os.environ["VP_KEEP_SCRATCH"] = "1"
    slots, gate = EN.run(twin, w + "_keep", 2, b"\0\0", [0, 1], count=2)
    check("VP_KEEP_SCRATCH=1: run keeps both files", len(slots) == 2 and os.path.exists(os.path.join(w + "_keep", "pcs.bin"))
          and os.path.exists(os.path.join(w + "_keep", "slots.bin")))
    del os.environ["VP_KEEP_SCRATCH"]
    src = open(os.path.join(SRC, "differential_analysis", "enumerate_native.py")).read()
    i, j = src.find("def run(binary, work, n, base, live"), src.find("\ndef domain(")
    body = src[i:j]
    check("the unlink follows the read of both files, before the return",
          0 < body.find("open(pcs, \"rb\").read()") < body.find("scratch.unlink(pcs, res)") < body.rfind("return slots"))

# 5. the native replay's feed and answers
try:
    import contract as C
except Exception as e:                       # noqa: BLE001
    C = None
    print("contract import:", e)
check("contract imports", C is not None)
if C and scratch:
    drv = script(os.path.join(TMP, "replay.py"), '''#!/usr/bin/env python3
import sys
for line in sys.stdin:
    if line.strip():
        print("1 0" if line.strip() != "ff" else "0 1")
''')
    short = script(os.path.join(TMP, "replay_short.py"), '''#!/usr/bin/env python3
import sys
lines = [l for l in sys.stdin if l.strip()]
for l in lines[:-1]:
    print("1 0")
''')
    def mk(name):                         # _replay writes into a directory its caller made (the replay build's)
        d = os.path.join(TMP, name)
        os.makedirs(d, exist_ok=True)
        return d
    w = mk("replay_run")
    got = list(C._replay(drv, [b"\x01", b"\xff", b"\x02"], w, 1))
    check("_replay yields every answer", got == [(1, 0), (0, 1), (1, 0)])
    check("_replay removed its feed and answers once every answer was out",
          not os.path.exists(os.path.join(w, "inputs.hex")) and not os.path.exists(os.path.join(w, "out.txt")))
    w2 = mk("replay_poc")
    got = list(C._replay(drv, [b"\x01"], w2, 1, keep=True))
    check("keep=True (the PoC's replay) keeps the feed for the record",
          got == [(1, 0)] and open(os.path.join(w2, "inputs.hex")).read() == "01\n" and os.path.exists(os.path.join(w2, "out.txt")))
    w3 = mk("replay_partial")
    g = C._replay(drv, [b"\x01", b"\x02"], w3, 1)
    next(g)
    check("a consumer that stops early leaves the files", os.path.exists(os.path.join(w3, "inputs.hex")))
    w4 = mk("replay_short")
    try:
        list(C._replay(short, [b"\x01", b"\x02"], w4, 1))
        raised = False
    except C.engine.BuildError:
        raised = True
    check("a driver that answered short raises and keeps the files",
          raised and os.path.exists(os.path.join(w4, "inputs.hex")) and os.path.exists(os.path.join(w4, "out.txt")))
    os.environ["VP_KEEP_SCRATCH"] = "1"
    w5 = mk("replay_keepenv")
    list(C._replay(drv, [b"\x01"], w5, 1))
    check("VP_KEEP_SCRATCH=1: _replay keeps the files", os.path.exists(os.path.join(w5, "inputs.hex")))
    del os.environ["VP_KEEP_SCRATCH"]
    csrc = open(os.path.join(SRC, "contract_synthesis", "contract.py")).read()
    check("reproduce_poc's replay is the one that keeps its feed",
          "_replay(binary, [poc], work, span, keep=True)" in csrc)
    check("validate_bound's replay does not keep it", "for r in _replay(binary, ins, work, span):" in csrc)

# 6. record_run's sweep
rr = open(os.path.join(SRC, "record_run.py")).read()
i_dump, i_print, i_sweep, i_ret = (rr.find('json.dump(manifest, fh, indent=1)'), rr.find('print(f"{tag}: {head}  "'),
                                   rr.find("scratch.sweep(*scratch.cell_trees(a.target, a.candidate, a.n))"),
                                   rr.rfind("return r.returncode"))
check("record_run sweeps the cell's own trees after the record and the summary line, before returning",
      0 < i_dump < i_print < i_sweep < i_ret)
seg = rr[i_print:i_ret] if i_sweep > 0 else ""
check("the sweep is guarded by scratch.final on the result and the impact",
      'scratch.final(res, manifest.get("impact"))' in seg and "not synth" in seg)
check("the sweep reports to stderr, not on the result line", "file=sys.stderr" in seg)
check("record_run imports scratch", "import targetspec, engine, scratch, contract as contract_mod" in rr)
rt = open(os.path.join(SRC, "run_tests.sh")).read()
check("run_tests.sh runs this test", 'tests/test_scratch.py' in rt)

shutil.rmtree(TMP, ignore_errors=True)
print("FAILURES: " + "; ".join(fails) if fails else "ALL TESTS PASSED")
sys.exit(1 if fails else 0)
