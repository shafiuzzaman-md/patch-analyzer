#!/usr/bin/env python3
"""M checks the writes the harness makes for calls outside the analysis boundary:
  1. a replayed call's recorded write through a pointer into the target object that would leave it fails M
     (materialize.replay_runtime vp_rr_fits), and one inside stays clean;
     a recorded write past another recorded object ends the path with a named cause (vprrdrop), not dropped;
  2. a havoc stub's symbolic write through a pointer based on the target object (vp_havoc.c vp_hv_out) fails M
     where it leaves the object, and one inside stays clean.
Toy F: put(buf, n, cfg), buf the 4-byte target object. Each case is judged the way run.py judges (KLEE) on the
vulnerable version alone (noop), and counts the paths on which the vulnerable version fails M.
Needs KLEE (the image). Ends with ALL TESTS PASSED."""
import json, os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
for sub in ("contract_synthesis", "differential_analysis"):
    sys.path.insert(0, os.path.join(SRC, sub))
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
os.environ["VP_SINK_OBJECT"] = "1"
os.environ["VP_NO_AGENT"] = "1"
import targetspec, engine, classify as C, materialize   # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:700]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


if not os.path.exists(L.klee()):
    print(f"SKIPPED: no KLEE at {L.klee()} (run it in the image)")
    sys.exit(0)

tmp = tempfile.mkdtemp(prefix="vp_test_write_checks_", dir=os.environ.get("TMPDIR"))


def region(rid, role, base, raw, name):
    return {"id": rid, "role": role, "base_addr": str(base), "size": len(raw), "alloc_size": len(raw),
            "alloc_kind": "heap", "ownership": True, "shadow_span": len(raw), "truncated": False,
            "global_name": name, "bytes_inline": raw.hex(), "bytes_file": None, "pointers": [],
            "unresolved_pointers": [], "functions": []}


def setup(name, prog, records, cfg_size=4):
    """A target `name` with vul.c = noop.c = prog, its carve (buf the 4-byte target object, cfg a recorded
    object of cfg_size bytes) with `records` (F's calls), and the harness H materialize emits."""
    d = os.path.join(tmp, name)
    os.makedirs(d)
    for f in ("vul.c", "noop.c"):
        open(os.path.join(d, f), "w").write(prog)
    carve = {"format": "carve/v1", "target": name, "function": "put", "pointer_bytes": 8, "calls_before_fault": 1,
             "crash": {"kind": "heap-buffer-overflow", "object_size": 4},
             "regions": [region(0, "target", 0x10000000, bytes(4), "buf"),
                         region(1, "arg", 0x20000000, bytes(cfg_size), "cfg")],
             "args": [{"index": 0, "name": "buf", "kind": "ptr", "to_region": 0, "to_off": 0},
                      {"index": 1, "name": "n", "kind": "int", "value": 1},
                      {"index": 2, "name": "cfg", "kind": "ptr", "to_region": 1, "to_off": 0}],
             "target_region": 0, "faulting": {"fault_addr": str(0x10000004), "in_region": 0, "in_region_off": 4},
             "calls": {"ids": {k: i for i, k in enumerate(records)}, "records": records}}
    json.dump(carve, open(os.path.join(d, "carve.json"), "w"))
    json.dump({"name": name, "function": "put", "ret": "int",
               "params": [["unsigned char *", "a_buf"], ["int", "a_n"], ["unsigned char *", "a_cfg"]],
               "sink_arg": 0, "dir": name, "environment": {"sink": {"size": 4}}},
              open(os.path.join(tmp, name + ".json"), "w"))
    target = targetspec.load_targets(tmp)[name]
    vc = materialize.Carve.load(d)
    plan = {"n": 1, "parts": [{"kind": "arg", "index": 1, "byte": 0}], "reason": "leaves: n", "rz": 8}
    H = os.path.join(d, "harness.c")
    open(H, "w").write(materialize.emit_harness(vc, plan, "", {"ret": "int", "params": [list(p) for p in target.params],
                                                                "tags": []}))
    return target, H


def judge(target, H, mode):
    if mode is None:
        os.environ.pop("VP_STUB_MODE", None)          # the default: havoc on, as in the full run
    else:
        os.environ["VP_STUB_MODE"] = mode
    work = os.path.join(tmp, "judge_" + target.name)
    try:
        linked, info = engine.build_diff(target, H, target.path("noop.c"), 1, work)
        facts, paths, notes = engine.run_klee(linked, os.path.join(work, "kleeout"), max_time=120, fn="put")
    except Exception as e:
        return {"error": f"{type(e).__name__}: {str(e)[:300]}"}
    blocked = engine.blocking_signals(info, notes, False)
    return {"viol_v": sum(1 for p in paths if p.viol_v), "paths": len(paths), "kinds": dict(notes.get("kinds") or {}),
            "unattributed": dict(notes.get("unattributed_kinds") or {}), "blocked": [b[0] for b in blocked]}


# F hands buf to a call outside the boundary and reads buf[0]: F itself stays inside the object
REPLAY = ("void fill(unsigned char *p, int n);\n"
          "int put(unsigned char *buf, int n, unsigned char *cfg)\n{\n\tfill(buf, n);\n\treturn buf[0] + cfg[0];\n}\n")
REPLAY_CFG = REPLAY.replace("fill(buf, n);", "fill(cfg, n);")
w = lambda hexs: {"fill": [{"seq": 0, "line": 4, "ret": "00", "writes": [{"arg": 0, "off": 0, "hex": hexs}]}]}

print("[gap 1: a replayed call's recorded write through a pointer into the target object]")
t, H = setup("wc_out", REPLAY, w("0102030405060708"))           # 8 bytes into the 4-byte object
r = judge(t, H, "off")
check("past the object: the vulnerable version fails M on it", "error" not in r and r["viol_v"] >= 1, r)
t, H = setup("wc_in", REPLAY, w("01020304"))                     # 4 bytes: inside
r = judge(t, H, "off")
check("inside the object: clean (no path fails M)", "error" not in r and r["viol_v"] == 0 and r["paths"] >= 1, r)
print("[gap 1: past another recorded object]")
t, H = setup("wc_cfg", REPLAY_CFG, w("0102030405060708"))        # 8 bytes into the 4-byte cfg
r = judge(t, H, "off")
check("past a recorded object other than the target: the path ends with the named cause, the run is refused",
      "error" not in r and r["unattributed"].get("vprrdrop", 0) >= 1 and "REPLAY_WRITE_PAST_RECORD" in r["blocked"], r)

print("[gap 2: a havoc stub's write through a pointer based on the target object]")
# a recorded callee called past its recording is a havoc stub (VP_STUB_MODE=havoc): it writes symbolic bytes where
# its records wrote (4 bytes through argument 0, havoc.shape); the second call is past the recording
HAVOC = ("void fill(unsigned char *p, int n);\n"
         "int put(unsigned char *buf, int n, unsigned char *cfg)\n{\n\t(void)cfg;\n"
         "\tfill(buf, n);\n\tfill(buf + 2, n);\n\treturn buf[0];\n}\n")
t, H = setup("wc_hv_out", HAVOC, w("01020304"))
r = judge(t, H, None)
check("past its recording the stub writes 4 bytes at buf + 2 of a 4-byte object: the vulnerable version fails M",
      "error" not in r and r["viol_v"] >= 1, r)
t, H = setup("wc_hv_in", HAVOC.replace("fill(buf + 2, n);", "fill(buf, n);"), w("01020304"))
r = judge(t, H, None)
check("past its recording the stub writes 4 bytes at buf: clean", "error" not in r and r["viol_v"] == 0
      and r["paths"] >= 1, r)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
