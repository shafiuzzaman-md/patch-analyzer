#!/usr/bin/env python3
"""M's coverage of replayed writes is not the agent's to edit (harness_check.m_replay_check, part of C3, so it holds
for the synthesis loop's edits and for own_edit's candidate-side ones alike): while the edited H still replays a
recorded write, removing vp_rr_fits, changing it, defining it away, or taking a write out from under it is refused;
keeping it is admitted; an H that replays no write any more (the callee's replay dropped, vp_rr_out a
no-op) may drop it. Host only. Ends with ALL TESTS PASSED."""
import json, os, re, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), os.path.join(SRC, "differential_analysis")]
os.environ.setdefault("VP_TARGET", "strntol")
os.environ["VP_SINK_OBJECT"] = "1"
os.environ.pop("VP_STUB_MODE", None)
import targetspec, materialize, harness_check as HC                      # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:700]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


VUL = ("int limit(unsigned char *cfg);\nint put(unsigned char *buf, int n, unsigned char *cfg)\n{\n"
       "\tif (n > limit(cfg))\n\t\treturn 0;\n\tbuf[n] = 1;\n\treturn 1;\n}\n")


def region(rid, role, base, raw, name):
    return {"id": rid, "role": role, "base_addr": str(base), "size": len(raw), "alloc_size": len(raw),
            "alloc_kind": "heap", "ownership": True, "shadow_span": len(raw), "truncated": False, "global_name": name,
            "bytes_inline": raw.hex(), "bytes_file": None, "pointers": [], "unresolved_pointers": [], "functions": []}


C = {"format": "carve/v1", "target": "mlock", "function": "put", "pointer_bytes": 8, "calls_before_fault": 1,
     "crash": {"kind": "heap-buffer-overflow", "object_size": 4},
     "regions": [region(0, "target", 0x10000000, bytes(4), "buf"), region(1, "arg", 0x20000000, bytes(4), "cfg")],
     "args": [{"index": 0, "name": "buf", "kind": "ptr", "to_region": 0, "to_off": 0},
              {"index": 1, "name": "n", "kind": "int", "value": 4},
              {"index": 2, "name": "cfg", "kind": "ptr", "to_region": 1, "to_off": 0}],
     "target_region": 0, "faulting": {"fault_addr": str(0x10000004), "in_region": 0, "in_region_off": 4},
     "calls": {"ids": {"limit": 0}, "records": {"limit": [{"seq": 0, "line": 4, "ret": "0800000000000000",
               "writes": [{"arg": 0, "off": 0, "hex": "01020304", "addr": str(0x20000000)}]}]}}}
tmp = tempfile.mkdtemp(prefix="vp_test_m_replay_lock_", dir=os.environ.get("TMPDIR"))
d = os.path.join(tmp, "mlock")
os.makedirs(d)
open(os.path.join(d, "vul.c"), "w").write(VUL)
json.dump(C, open(os.path.join(d, "carve.json"), "w"))
json.dump({"name": "mlock", "function": "put", "ret": "int",
           "params": [["unsigned char *", "a_buf"], ["int", "a_n"], ["unsigned char *", "a_cfg"]],
           "sink_arg": 0, "dir": "mlock", "environment": {"sink": {"size": 4}}}, open(os.path.join(tmp, "mlock.json"), "w"))
target = targetspec.load_targets(tmp)["mlock"]
vc = materialize.Carve.load(d)
DRAFT = materialize.emit_harness(vc, {"n": 1, "parts": [{"kind": "arg", "index": 1, "byte": 0}], "reason": "x", "rz": 8},
                                 "", {"ret": "int", "params": [list(p) for p in target.params], "tags": []})
FIT = HC.function_text(DRAFT, "vp_rr_fits")
OUT = HC.function_text(DRAFT, "vp_rr_out")
check("setup: the draft replays a recorded write under vp_rr_fits",
      FIT and OUT and "vp_rr_fits(p, 0, 4)" in OUT and "memcpy((char *)p" in OUT, OUT)


def lock(agent):
    return [s for s in HC.locked_check(DRAFT, agent, "put") if "M's check" in s or "vp_rr_fits" in s]


check("the draft itself passes", lock(DRAFT) == [], lock(DRAFT))
kept = DRAFT.replace("/* the restored regions", "/* the agent's comment */\n/* the restored regions", 1)
check("an edit that keeps vp_rr_fits and its calls is admitted", lock(kept) == [], lock(kept))
removed = DRAFT.replace(FIT, "").replace("vp_rr_fits(p, 0, 4)", "1")
r = lock(removed)
check("removing vp_rr_fits while the write is still replayed is refused (C3)",
      any(s.startswith("C3: the edit removes M's check on replayed writes (vp_rr_fits)") for s in r), r)
bypass = DRAFT.replace(FIT, FIT.replace("{\n", "{\n    return 1;\n", 1))
r = lock(bypass)
check("a vp_rr_fits made to return 1 at once is refused", any("differs from the draft's" in s for s in r), r)
uncalled = DRAFT.replace("a == 0 && vp_rr_fits(p, 0, 4)", "a == 0")
r = lock(uncalled)
check("a write taken out from under vp_rr_fits (the call removed from vp_rr_out) is refused",
      any("not under M's check" in s for s in r), r)
macro = DRAFT.replace(FIT, FIT + "\n#define vp_rr_fits(p, o, n) 1\n")
r = lock(macro)
check("a #define of vp_rr_fits is refused", any("#defines vp_rr_fits" in s for s in r), r)
dropped = DRAFT.replace(FIT, "").replace(OUT, "void vp_rr_out(int c, int a, void *p) { (void)c; (void)a; (void)p; }")
check("an H that replays no write any more may drop vp_rr_fits", lock(dropped) == [], lock(dropped))
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
