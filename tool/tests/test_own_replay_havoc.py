#!/usr/bin/env python3
"""A candidate's own view that carries its own call results, with the havoc stubs on (the default): the
replay runtime then also emits vp_rr_region and vp_rr_left, which H defines too; the view keeps its copies static
under its own names, so the product harness compiles with no
"redefinition of 'vp_rr_region'". Needs clang-14 for the syntax check (the image). Ends with ALL TESTS PASSED."""
import json, os, re, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), os.path.join(SRC, "differential_analysis")]
os.environ.setdefault("VP_TARGET", "strntol")
os.environ["VP_SINK_OBJECT"] = "1"
os.environ.pop("VP_STUB_MODE", None)          # havoc on: the default, as in the full run
os.environ.pop("VP_CANDIDATE_HARNESS", None)  # each candidate on its own harness: the default
import targetspec, materialize, own_harness as O                         # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:800]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


VUL = "int limit(void);\nint put(unsigned char *buf, int n, unsigned char *cfg)\n{\n\tif (n > limit())\n\t\treturn 0;\n\tbuf[n] = 1;\n\treturn 1;\n}\n"
CAND = VUL.replace("if (n > limit())", "if (n >= limit())")


def region(rid, role, base, raw, name):
    return {"id": rid, "role": role, "base_addr": str(base), "size": len(raw), "alloc_size": len(raw),
            "alloc_kind": "heap", "ownership": True, "shadow_span": len(raw), "truncated": False,
            "global_name": name, "bytes_inline": raw.hex(), "bytes_file": None, "pointers": [],
            "unresolved_pointers": [], "functions": []}


def carve(ret):
    return {"format": "carve/v1", "target": "ownr", "function": "put", "pointer_bytes": 8, "calls_before_fault": 1,
            "crash": {"kind": "heap-buffer-overflow", "object_size": 4},
            "regions": [region(0, "target", 0x10000000, bytes(4), "buf"), region(1, "arg", 0x20000000, bytes(4), "cfg")],
            "args": [{"index": 0, "name": "buf", "kind": "ptr", "to_region": 0, "to_off": 0},
                     {"index": 1, "name": "n", "kind": "int", "value": 4},
                     {"index": 2, "name": "cfg", "kind": "ptr", "to_region": 1, "to_off": 0}],
            "target_region": 0, "faulting": {"fault_addr": str(0x10000004), "in_region": 0, "in_region_off": 4},
            "calls": {"ids": {"limit": 0}, "records": {"limit": [{"seq": 0, "line": 4, "ret": ret, "writes": []}]}}}


tmp = tempfile.mkdtemp(prefix="vp_test_own_replay_havoc_", dir=os.environ.get("TMPDIR"))
d = os.path.join(tmp, "ownr")
os.makedirs(os.path.join(d, "own_cand"))
open(os.path.join(d, "vul.c"), "w").write(VUL)
open(os.path.join(d, "cand.c"), "w").write(CAND)
json.dump(carve("0800000000000000"), open(os.path.join(d, "carve.json"), "w"))
json.dump(carve("0300000000000000"), open(os.path.join(d, "own_cand", "carve.json"), "w"))
json.dump({"name": "ownr", "function": "put", "ret": "int",
           "params": [["unsigned char *", "a_buf"], ["int", "a_n"], ["unsigned char *", "a_cfg"]],
           "sink_arg": 0, "dir": "ownr", "environment": {"sink": {"size": 4}}}, open(os.path.join(tmp, "ownr.json"), "w"))
target = targetspec.load_targets(tmp)["ownr"]
vc = materialize.Carve.load(d)
plan = {"n": 1, "parts": [{"kind": "arg", "index": 1, "byte": 0}], "reason": "leaves: n", "rz": 8}
H = os.path.join(d, "harness.c")
open(H, "w").write(materialize.emit_harness(vc, plan, "", {"ret": "int", "params": [list(p) for p in target.params],
                                                           "tags": []}))
htext = open(H).read()
check("setup: H under havoc defines vp_rr_region", re.search(r"^unsigned char \*vp_rr_region\(", htext, re.M), htext[:600])
rec = O.build(target, "cand", H, 1, "C_vul", os.path.join(tmp, "own_cand_w"))
check("the candidate's own view carries its own call results", rec.get("harness") == "own" and rec.get("replay") == "own",
      rec)
prod = open(rec["product"]).read() if rec.get("product") else ""
check("one global vp_rr_region and one vp_rr_left in the product; the view's copies are static under its names",
      len(re.findall(r"^unsigned char \*vp_rr_region\(", prod, re.M)) == 1
      and len(re.findall(r"^int vp_rr_left\(", prod, re.M)) <= 1 and "vp_ro_region(" in prod, prod[:400])
import engine                                                          # noqa: E402
cc = shutil.which("clang-14")
if cc and prod and os.path.exists(os.path.join(engine.KINC, "klee", "klee.h")):
    for mode in ("product", "alone"):
        r = subprocess.run([cc, "-fsyntax-only", "-Wno-everything", f"-I{os.path.join(SRC, 'contract_synthesis')}",
                            f"-I{os.path.join(SRC, 'runtime')}", f"-I{engine.KINC}",
                            "-DVP_N=1", "-include", "stdint.h", "-include", "string.h", "-include", "stdlib.h", rec[mode]],
                           capture_output=True, text=True)
        check(f"the {mode} text compiles (no redefinition)", r.returncode == 0, r.stderr[-800:])
else:
    print("  SKIPPED the compile: no clang-14 or no KLEE headers (the image has both)")
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
