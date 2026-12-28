#!/usr/bin/env python3
"""Deciding bytes F reads from memory its own calls produce, or from its own locals.

  the reported object is a block a callee handed back (result or out-parameter): the capture
  makes it the target region, and the replay hands back that region instead of a copy
  a pointer F got from a recorded call, kept in a local slot, or walked in a loop (a phi,
  located where the walk starts) is located; a block the replay copies holds leaves, written
  into the replay's (then writable) array by the harness
  a field of a local is what F stores there or copies there (memcpy) from the carve
  a constant index into an array type steps by its element
  a stack overflow's object that no region holds is F's local: the harness fills no carve into it
  a wrapped call standing as a statement builds under -Werror; nested calls wrap whole

clang-14 and opt-14 for the IR parts (skipped without them). Ends with ALL TESTS PASSED.
"""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import capture, materialize                                            # noqa: E402
import slice as vp_slice                                               # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name)
    if not ok:
        fails.append(f"{name}: {detail}")


def le8(v):
    return v.to_bytes(8, "little").hex()


print("[the reported object is a block a callee handed back]")
regs = [{"id": 0, "base_addr": "4096", "size": 64}]
recs = {"mk": [{"seq": 0, "line": 5, "ret": le8(0x7000), "writes": [],
                "block": {"size": 13, "hex": "41" * 13}}],
        "rd": [{"seq": 0, "line": 7, "ret": "00000000",
                "writes": [{"arg": 2, "off": 0, "hex": le8(0x9000)}],
                "blocks": [{"arg": 2, "off": 0, "size": 5, "hex": "0102030405"}]}]}
r1 = [dict(r) for r in regs]
rid = capture.callee_block_region(r1, {"region_lo": 0x7000}, recs)
check("a result block at the report's region is appended as the target region",
      rid == 1 and r1[1]["role"] == "target" and r1[1]["size"] == 13
      and r1[1]["callee"] == {"name": "mk", "seq": 0}, r1)
r2 = [dict(r) for r in regs]
rid = capture.callee_block_region(r2, {"region_lo": 0x9000}, recs)
check("so is a block written through an out-parameter, its address from the recorded write",
      rid == 1 and r2[1]["_bytes_hex"] == "0102030405"
      and r2[1]["callee"] == {"name": "rd", "seq": 0, "arg": 2, "off": 0}, r2)
prec = capture.parse_calls("VPR RET 0 0 7 00000000\nVPR W 0 0 2 0 7006\nVPR WB 0 0 2 0 2 36864\n"
                           "VPR WBH 0 0 2 0 0 0102\n", {"rd": 0})
check("a block's address comes with its record, though the pointer word changed only in part",
      capture._wb_addr(prec["rd"][0], prec["rd"][0]["blocks"][0]) == 0x9000, prec)
# a pointer 6 bytes into an 8-byte heap block (a read-ahead buffer): the block's region starts
# 6 bytes before it, the unrecorded bytes zero
irec = capture.parse_calls("VPR RET 0 0 7 %s\nVPR BI 0 0 8 6\nVPR BH 0 0 0 0a0b\n" % le8(0xA006), {"ra": 0})
check("an interior pointer's record keeps the block size, its offset and the bytes from it on",
      irec["ra"][0]["block"] == {"size": 8, "off": 6, "hex": "0a0b"}, irec)
r3 = [dict(r) for r in regs]
rid = capture.callee_block_region(r3, {"region_lo": 0xA000}, irec)
check("an interior pointer's block at the report's region is the target, from the block's start",
      rid == 1 and r3[1]["size"] == 8 and r3[1]["_bytes_hex"] == "000000000000" + "0a0b", r3)
ci = materialize.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": 1,
                        "pointer_bytes": 8, "crash": {}, "args": [],
                        "regions": [{"id": 0, "size": 64, "base_addr": "4096", "bytes_inline": "00" * 64},
                                    dict(r3[1], bytes_inline=r3[1]["_bytes_hex"])],
                        "calls": {"records": irec}}, "/nonexistent")
txt = "\n".join(materialize.replay_runtime(ci)[0])
check("the replay hands back the same offset into the target region",
      "case 0: return (unsigned long long)(unsigned long)(vp_rr_reg[1] + 6);" in txt, txt[-400:])
cn = materialize.Carve(dict(ci.d, regions=ci.d["regions"][:1], target_region=0), "/nonexistent")
txt = "\n".join(materialize.replay_runtime(cn)[0])
check("elsewhere the pointer 6 bytes into a copy of the whole 8-byte block, its unrecorded first bytes zero",
      "vp_rr_iblock(0, 6, vp_rr_b0_0, sizeof vp_rr_b0_0, 8)" in txt and "0x0a, 0x0b" in txt, txt[-400:])
# the report names a neighbouring allocation (ASan: 1 byte left of a 27-byte string) and the
# criteria carved the access's own buffer whole: that buffer is the object, of its own size
def _reg(i, role, base, size, kind="heap", own=True):
    return {"id": i, "role": role, "base_addr": str(base), "size": size, "alloc_size": size if own else None,
            "alloc_kind": kind, "ownership": own, "shadow_span": size, "global_name": None,
            "_bytes_hex": "00" * size, "pointers": [], "unresolved_pointers": []}
nb = capture.build_carve_json("t", "f", "x.c", "img", "14", {"kind": "heap-buffer-overflow", "object_size": 27,
                              "region_lo": 0x5000, "region_hi": 0x5000 + 27, "fault_addr": 0x5000 - 1},
                              [_reg(0, "arg", 0x1000, 216), _reg(1, "target", 0x5100, 64)], [], 1,
                              criteria=[{"role": "target"}])
check("a report naming a neighbouring chunk: the access's own buffer is the object, of its size",
      nb["target_region"] == 1 and nb["crash"]["object_size"] == 64
      and nb["crash"]["reported_object"] == {"size": 27, "region_lo": str(0x5000)}, nb["crash"])
same = capture.build_carve_json("t", "f", "x.c", "img", "14", {"kind": "heap-buffer-overflow", "object_size": 64,
                                "region_lo": 0x5100, "region_hi": 0x5100 + 64, "fault_addr": 0x5100 + 64},
                                [_reg(0, "arg", 0x1000, 216), _reg(1, "target", 0x5100, 64)], [], 1,
                                criteria=[{"role": "target"}])
check("the report's own chunk carved: the report's size stands",
      same["crash"]["object_size"] == 64 and "reported_object" not in same["crash"], same["crash"])
check("no block when a carved region holds the reported object",
      capture.callee_block_region([dict(r) for r in regs], {"region_lo": 4096}, recs) is None)
c = materialize.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": 1,
                       "pointer_bytes": 8, "crash": {}, "args": [],
                       "regions": [{"id": 0, "size": 64, "base_addr": "4096", "bytes_inline": "00" * 64},
                                   dict(r2[1], bytes_inline="0102030405")],
                       "calls": {"records": recs}}, "/nonexistent")
defs, _regs, names = materialize.replay_runtime(c)
txt = "\n".join(defs)
check("the replay writes the target region, not a copy, through the out-parameter",
      "void *q = vp_rr_reg[1] + 0;" in txt, txt[-600:])
check("the other callee's block stays a copy, and only it is a block of the carve",
      "vp_rr_block(vp_rr_b0_0" in txt and list(c.blocks) == ["rr:mk:0"], list(c.blocks))

print("\n[the sink is a local of F: no region is the engine's object]")
r3 = [{"id": 0, "base_addr": "4096", "size": 64, "role": "target", "alloc_kind": "heap", "alloc_size": 64,
       "ownership": True, "shadow_span": None, "global_name": None, "_bytes_hex": "00" * 64,
       "pointers": [], "unresolved_pointers": []}]
d3 = capture.build_carve_json("t", "f", "f.c", "img", "10", {"kind": "stack-buffer-overflow"}, r3, [], 1,
                              criteria=[])
check("a stack overflow's object is never a heap region the criteria carved", d3["target_region"] is None,
      d3["target_region"])
crit = [{"root": {"param": 0}, "hops": [], "role": "target", "why": "index"}]
import copy
d3h = capture.build_carve_json("t", "f", "f.c", "img", "10", {"kind": "stack-buffer-overflow"},
                               copy.deepcopy(r3), [], 1, criteria=crit)
r3u = copy.deepcopy(r3); r3u[0].update(alloc_kind="unknown", alloc_size=None, ownership=False)
d3u = capture.build_carve_json("t", "f", "f.c", "img", "10", {"kind": "stack-buffer-overflow"},
                               r3u, [], 1, criteria=crit)
check("with criteria too: a heap region is not the stack overflow's object, an unclassified one "
      "(a caller's stack buffer) is", d3h["target_region"] is None
      and d3u["target_region"] == 0, (d3h["target_region"], d3u["target_region"]))
r3g = copy.deepcopy(r3) + [dict(copy.deepcopy(r3u[0]), id=1, base_addr="8192", size=17)]
d3g = capture.build_carve_json("t", "f", "f.c", "img", "10", {"kind": "global-buffer-overflow"},
                               r3g, [], 1, criteria=crit)
check("a global overflow with a heap and an unclassified target: the unclassified one",
      d3g["target_region"] == 1, d3g["target_region"])
c3 = materialize.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": None,
                        "pointer_bytes": 8, "crash": {"object_size": 16},
                        "args": [{"index": 0, "kind": "ptr", "to_region": 0, "to_off": 0}],
                        "regions": [{"id": 0, "size": 8, "base_addr": "4096", "bytes_inline": "00" * 8}]},
                       "/nonexistent")
h3 = materialize.emit_harness(c3, {"n": 1, "parts": [{"kind": "region", "region": 0, "off": 2}]}, "",
                              {"ret": "int", "params": [["char *", "p"]], "tags": []})
check("the harness declares the engine's object, fills no carve into it, and carves every region",
      "vp_sink_object();" in h3 and "vp_obj_bytes" not in h3 and "vp_a0 = (void *)((char *)vp_r0 + 0);" in h3
      and "((unsigned char *)vp_r0)[2] = vp_in[0];" in h3, h3[-900:])

print("\n[a wrapped call standing as a statement builds under -Werror]")
HAVE_CLANG = bool(shutil.which("clang-14") and shutil.which("opt-14"))
if HAVE_CLANG:
    d = tempfile.mkdtemp(prefix="vp_cb_")
    p = os.path.join(d, "w.c")
    open(p, "w").write("int g(int);\n" + capture.RR_DECL.replace("static ", "")
                       + "int h(int y) { ({ int vpr = g(y); vpr; }); return 0; }\n")
    r = subprocess.run(["clang-14", "-c", "-Werror", "-Wall", p, "-o", os.devnull],
                       capture_output=True, text=True)
    check("the unused value of a wrapped call is no error", r.returncode == 0, r.stderr[:300])
    # MsSetError(code, "%s",...) wrapped: the format is a variable (-Werror=format-security)
    src = ("int pr(const char *fmt, ...) __attribute__((format(printf, 1, 2)));\n"
           "int F(int x) {\n  pr(\"%d\", x);\n  return pr(\"none\");\n}\n")
    w, _ids = capture.wrap_calls(src, src.index("int F"), len(src),
                                 {"pr": {"void": False, "ptr_bytes": [0]}})
    open(p, "w").write(capture.RR_DECL.replace("static ", "") + "\n" + w)
    r = subprocess.run(["clang-14", "-fsyntax-only", "-Werror", "-Wall", "-Wformat-security",
                        "-Wformat-nonliteral", p], capture_output=True, text=True)
    check("a wrapped printf-like call builds under -Werror=format-security",
          r.returncode == 0 and w.count("vpc_rr(") == 2, r.stderr[:400] + w)
    src = "int a(int); int b(int); int c(int, int);\nint F(int x) {\n  return c(a(b(x)), b(x + 1)) + a(2);\n}\n"
    w, _ids = capture.wrap_calls(src, src.index("int F"), len(src),
                                 {n: {"void": False, "ptr_bytes": [0, 0]} for n in "abc"})
    open(p, "w").write("#define vpc_rr(a, b, c, d) ((void)0)\n" + w)
    r = subprocess.run(["clang-14", "-fsyntax-only", "-Wno-everything", p], capture_output=True, text=True)
    check("calls nested in another call's arguments are wrapped in place, the outer one whole",
          r.returncode == 0 and w.count("vpc_rr(") == 5, r.stderr[:300] + w)

MOD = """
#include <string.h>
struct pix { int w; int h; int wpl; };
struct path { unsigned char value[16]; unsigned long len; };
struct st { struct path path; char *s; };
extern struct pix *mk(int);
extern int rd(int, char **out);
extern void use(struct pix **);
static long num(const char *s) { long v = 0; while (*s >= '0' && *s <= '9') v = v * 10 + (*s++ - '0'); return v; }
char f_ret(char *buf) { struct pix *p = mk(1); use(&p); return buf[p->wpl]; }
char f_out(char *buf) { char *b = 0; rd(1, &b); return buf[b[3]]; }
char f_local(struct st *x, char *buf) { struct path q; q = x->path; q.len += 2; return buf[q.len]; }
char f_walk(struct st *x, char *buf) { char t[8]; memcpy(t, x->s, 4); return buf[num(t)]; }
"""
if HAVE_CLANG:
    c_ = os.path.join(d, "m.c")
    open(c_, "w").write(MOD)
    subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-O0", c_, "-o", c_[:-2] + ".ll"], check=True)
    ssa = vp_slice.ssa_form(open(c_[:-2] + ".ll").read())
    fns = materialize._functions(ssa)
    lay = materialize.Layout(materialize.parse_structs(ssa))
    materialize._CUR_SSA = ssa
    line = {fn: next(int(m.group(1)) for m in [__import__("re").search(
        r"call [^\n]*@%s\([^\n]*!dbg !(\d+)" % g, "\n".join(fns[fn][1]))] if m)
            for fn, g in (("f_ret", "mk"), ("f_out", "rd"))}

    def dline(dbg):
        import re
        return int(re.search(r"^!%d = !DILocation\(line: (\d+)" % dbg, ssa, re.M).group(1))
    path_raw = bytes(range(16)) + (7).to_bytes(8, "little")
    cv = materialize.Carve({
        "format": "carve/v1", "target": "t", "function": "f", "target_region": 1, "pointer_bytes": 8,
        "crash": {}, "args": [{"index": 0, "kind": "ptr", "to_region": 0, "to_off": 0},
                              {"index": 1, "kind": "ptr", "to_region": 1, "to_off": 0}],
        "regions": [{"id": 0, "size": 40, "base_addr": "4096", "bytes_inline": (path_raw + bytes(16)).hex(),
                     "pointers": [{"off": 24, "to_region": 2, "to_off": 0}]},
                    {"id": 1, "size": 64, "base_addr": "8192", "bytes_inline": "00" * 64},
                    {"id": 2, "size": 8, "base_addr": "12288", "bytes_inline": b"12345678".hex()}],
        "calls": {"records": {
            "mk": [{"seq": 0, "line": dline(line["f_ret"]), "ret": le8(0x7000), "writes": [],
                    "block": {"size": 12, "hex": "0100000002000000" + "03000000"}}],
            "rd": [{"seq": 0, "line": dline(line["f_out"]), "ret": "00000000",
                    "writes": [{"arg": 1, "off": 0, "hex": le8(0x9000)}],
                    "blocks": [{"arg": 1, "off": 0, "size": 4, "hex": "0a0b0c0d"}]}]}}},
        "/nonexistent")

    def leaves(fn):
        params, lines, _t, defs = fns[fn]
        rets = [vp_slice._value(materialize._DBGRX.sub("", ln.strip())[4:]) for ln in lines
                if ln.strip().startswith("ret ")]
        v = rets[0]
        while not materialize._rhs(defs, v).startswith("load"):
            v = materialize._VAR.findall(materialize._rhs(defs, v))[0]
        ptr = materialize._LOADRX.match(materialize._rhs(defs, v)).group(2)
        got = materialize.access_leaves(fns, lay, cv, fn, [ptr])
        return sorted(set(tuple(g) for g in got if g[0] != "argptr")), ptr
    got, ptr = leaves("f_ret")
    check("a pointer kept in a local slot, set from a recorded call, reads its block's field",
          got == [("load", "rr:mk:0", 8, 4)], got)
    params, lines, types_, defs = fns["f_ret"]
    plan = materialize.leaves_plan({"layout": "OWN", "n": 2}, cv, ssa, lay, "f_ret", params, types_, defs,
                                   (0, "load", ptr, "i8"), 1, 2, "the index is not a load")
    check("the plan deals the block's bytes, the PoC the recorded ones",
          [(p_["region"], p_["off"]) for p_ in plan["parts"]] == [("rr:mk:0", 8), ("rr:mk:0", 9)]
          and plan["poc"] == [3, 0], plan)
    h = materialize.emit_harness(cv, plan, "", {"ret": "char", "params": [["char *", "buf"]], "tags": []})
    check("the harness writes them into the replay's block, left writable",
          "static unsigned char vp_rr_b0_0[]" in h and "vp_rr_b0_0[8] = vp_in[0];" in h, h[-1500:])
    got, _ = leaves("f_out")
    check("a block a recorded call wrote through an out-parameter holds the leaf",
          got == [("load", "rr:rd:0:1:0", 3, 1)], got)
    cv.d["regions"].append({"id": 3, "size": 4, "base_addr": str(0x9000), "bytes_inline": "0a0b0c0d"})
    cv.regions[3] = cv.d["regions"][-1]
    cv.blocks = cv._blocks()
    got, _ = leaves("f_out")
    check("and in the carved region where that block is the reported object",
          got == [("load", 3, 3, 1)] and "rr:rd:0:1:0" not in cv.blocks, got)
    got, _ = leaves("f_local")
    check("a field of a local struct copied from the carve: the carved field it copies",
          got == [("load", 0, 16, 8)], got)
    got, _ = leaves("f_walk")
    check("a pointer walked over a local copied from the carve starts at the carved string",
          got == [("load", 2, 0, 1)], got)
    check("a constant index into an array type steps by its element",
          lay.offsetof("[4 x i32]", 3) == (12, "i32"))
    shutil.rmtree(d, ignore_errors=True)
else:
    print("  SKIPPED: no clang-14/opt-14")

print("\nALL TESTS PASSED" if not fails else "\n%d FAILED:\n  %s" % (len(fails), "\n  ".join(fails)))
sys.exit(1 if fails else 0)
