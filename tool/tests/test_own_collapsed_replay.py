#!/usr/bin/env python3
"""A candidate's own view over an agent-edited H whose replay the agent collapsed (the edit dropped a
callee's replay, so vp_rr_out became the one-line no-op `{ (void)c; (void)a; (void)p; }` and vp_rr_fits went with
it): emit finds H's vp_rr_ret and vp_rr_out by their signature and wraps them, so the view builds.
The generated form is unchanged: with VP_OLD_SRC set, the
same build on that tree gives byte-identical product and alone texts. Ends with ALL TESTS PASSED."""
import json, os, re, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.environ.get("VP_EMIT_SRC") or os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), os.path.join(SRC, "differential_analysis")]
os.environ.setdefault("VP_TARGET", "strntol")
os.environ["VP_SINK_OBJECT"] = "1"
os.environ.pop("VP_STUB_MODE", None)
os.environ.pop("VP_CANDIDATE_HARNESS", None)
import targetspec, materialize, own_harness as O, harness_check as HC     # noqa: E402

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
    return {"format": "carve/v1", "target": "ownc", "function": "put", "pointer_bytes": 8, "calls_before_fault": 1,
            "crash": {"kind": "heap-buffer-overflow", "object_size": 4},
            "regions": [region(0, "target", 0x10000000, bytes(4), "buf"), region(1, "arg", 0x20000000, bytes(4), "cfg")],
            "args": [{"index": 0, "name": "buf", "kind": "ptr", "to_region": 0, "to_off": 0},
                     {"index": 1, "name": "n", "kind": "int", "value": 4},
                     {"index": 2, "name": "cfg", "kind": "ptr", "to_region": 1, "to_off": 0}],
            "target_region": 0, "faulting": {"fault_addr": str(0x10000004), "in_region": 0, "in_region_off": 4},
            "calls": {"ids": {"limit": 0}, "records": {"limit": [{"seq": 0, "line": 4, "ret": ret, "writes": []}]}}}


def setup(tmp):
    d = os.path.join(tmp, "ownc")
    os.makedirs(os.path.join(d, "own_cand"))
    open(os.path.join(d, "vul.c"), "w").write(VUL)
    open(os.path.join(d, "cand.c"), "w").write(CAND)
    json.dump(carve("0800000000000000"), open(os.path.join(d, "carve.json"), "w"))
    json.dump(carve("0300000000000000"), open(os.path.join(d, "own_cand", "carve.json"), "w"))
    json.dump({"name": "ownc", "function": "put", "ret": "int",
               "params": [["unsigned char *", "a_buf"], ["int", "a_n"], ["unsigned char *", "a_cfg"]],
               "sink_arg": 0, "dir": "ownc", "environment": {"sink": {"size": 4}}}, open(os.path.join(tmp, "ownc.json"), "w"))
    target = targetspec.load_targets(tmp)["ownc"]
    vc = materialize.Carve.load(d)
    h = materialize.emit_harness(vc, {"n": 1, "parts": [{"kind": "arg", "index": 1, "byte": 0}], "reason": "x", "rz": 8},
                                 "", {"ret": "int", "params": [list(p) for p in target.params], "tags": []})
    return target, d, h


def build(tmp, target, d, htext, tag):
    H = os.path.join(d, f"harness_{tag}.c")
    open(H, "w").write(htext)
    return O.build(target, "cand", H, 1, "C_vul", os.path.join(tmp, f"w_{tag}"))


if os.environ.get("VP_EMIT_DUMP"):          # the old tree's side of the comparison: its texts for the generated H
    tmp = os.environ["VP_EMIT_DUMP"]
    t_, d_, h_ = setup(tmp)
    rec = build(tmp, t_, d_, h_, "gen")
    json.dump({m: open(rec[m]).read() if rec.get(m) else None for m in ("product", "alone")} | {"rec": str(rec.get("harness"))},
              open(os.path.join(tmp, "dump.json"), "w"))
    sys.exit(0)

tmp = tempfile.mkdtemp(prefix="vp_test_own_collapsed_", dir=os.environ.get("TMPDIR"))
target, d, H = setup(tmp)
gen = build(tmp, target, d, H, "gen")
check("setup: the generated H gets its own view with its own call results",
      gen.get("harness") == "own" and gen.get("replay") == "own", gen)
out = HC.function_text(H, "vp_rr_out")
fit = HC.function_text(H, "vp_rr_fits")
collapsed = H.replace(out, "void vp_rr_out(int c, int a, void *p) { (void)c; (void)a; (void)p; }")
if fit:
    collapsed = collapsed.replace(fit, "")
check("setup: the collapsed H has the one-line vp_rr_out and no vp_rr_fits",
      "void vp_rr_out(int c, int a, void *p) { (void)c;" in collapsed and "vp_rr_fits(" not in collapsed.split("vp_rr_out(int c")[0][-400:])
rec = build(tmp, target, d, collapsed, "col")
check("a collapsed vp_rr_out is wrapped: the candidate's own view is built (not refused)",
      rec.get("harness") == "own" and rec.get("replay") == "own", rec)
prod = open(rec["product"]).read() if rec.get("product") else ""
check("the product renames H's one-line vp_rr_out to the shared one and defines the dispatching vp_rr_out",
      "static void vp_rr_out_shared(int c, int a, void *p) { (void)c;" in prod
      and len(re.findall(r"^void vp_rr_out\(int c, int a, void \*p\)\s*$", prod, re.M)) == 1, prod[-1500:])
import engine                                                          # noqa: E402
cc = shutil.which("clang-14")
if cc and prod and os.path.exists(os.path.join(engine.KINC, "klee", "klee.h")):
    for mode in ("product", "alone"):
        r = subprocess.run([cc, "-fsyntax-only", "-Wno-everything", f"-I{os.path.join(SRC, 'contract_synthesis')}",
                            f"-I{os.path.join(SRC, 'runtime')}", f"-I{engine.KINC}",
                            "-DVP_N=1", "-include", "stdint.h", "-include", "string.h", "-include", "stdlib.h", rec[mode]],
                           capture_output=True, text=True)
        check(f"the collapsed H's {mode} text compiles", r.returncode == 0, r.stderr[-800:])
else:
    print("  SKIPPED the compile: no clang-14 or no KLEE headers (the image has both)")
old = os.environ.get("VP_OLD_SRC")
if old:
    otmp = tempfile.mkdtemp(prefix="vp_test_own_collapsed_old_", dir=os.environ.get("TMPDIR"))
    r = subprocess.run([sys.executable, os.path.abspath(__file__)], capture_output=True, text=True,
                       env=dict(os.environ, VP_EMIT_SRC=old, VP_EMIT_DUMP=otmp), cwd=old)
    dump = json.load(open(os.path.join(otmp, "dump.json"))) if os.path.exists(os.path.join(otmp, "dump.json")) else {}
    norm = lambda s: (s or "").replace(otmp, "@").replace(tmp, "@")
    check("the generated H's product and alone texts are byte-identical to the old tree's (paths aside)",
          dump and all(norm(open(gen[m]).read()) == norm(dump.get(m)) for m in ("product", "alone")),
          (r.stderr[-600:], [m for m in ("product", "alone") if dump and norm(open(gen[m]).read()) != norm(dump.get(m))]))
else:
    print("  SKIPPED the old-tree comparison: VP_OLD_SRC not set")
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
