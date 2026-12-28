#!/usr/bin/env python3
"""The deciding bytes of an access that is not one loaded index over the array (leaves), and
the assertion M on accesses based on the target object.

  pointer arithmetic (0 dynamic indices): p = s->buf; p += s->len; *p   -> s->len
  a computed index:                       s->buf[s->i * 2 + s->j]        -> s->i, s->j
  two indices:                            s->t[s->i][s->j]               -> s->i, s->j
  a same-file callee's return:            s->buf[next(s)]                -> what next reads
  an integer argument:                    s->buf[k + 1]                  -> argument k
  a pointer a call returns keeps its value; an undefined callee's return is an input of F,
  returned by a definition in the harness under the redirect name (never the real one)
  the plan deals the input low-order byte first over the leaves, the PoC is the captured
  bytes, and the harness writes each input byte where F reads it
  the runtime, natively: an access based on the object that leaves it fails M however far it
  lands; an access with no such base is the object's only by address; nothing is excluded
  KLEE: the gate's failed assertion and a pointer error based on the object are violations,
  another object's pointer error is not; a refused shape is named

clang-14 and opt-14 for the IR parts and a C compiler for the runtime (skipped without them).
Ends with ALL TESTS PASSED.
"""
import os, re, shutil, subprocess, sys, tempfile, types
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import materialize, contract as contract_mod                          # noqa: E402
import slice as vp_slice                                               # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name)
    if not ok:
        fails.append(f"{name}: {detail}")


HAVE_CLANG = bool(shutil.which("clang-14") and shutil.which("opt-14"))

MOD = """
struct s { int i; int j; int len; char buf[16]; char t[4][4]; };
static int next(struct s *s) { return s->i + 1; }
char f_arith(struct s *s) { char *p = s->buf; p += s->len; return *p; }
char f_comp(struct s *s) { return s->buf[s->i * 2 + s->j]; }
char f_two(struct s *s) { return s->t[s->i][s->j]; }
char f_call(struct s *s) { return s->buf[next(s)]; }
char f_arg(struct s *s, int k) { return s->buf[k + 1]; }
char f_argl(struct s *s, unsigned long k) { return s->buf[k + 1]; }
extern int undefined_offset(struct s *s);
static void adv(char **pp, int k) { *pp = *pp + k; }
char f_out(struct s *s) { char *p = s->buf; adv(&p, s->len); return *p; }
char f_undef(struct s *s) { return s->buf[undefined_offset(s)]; }
void *malloc(unsigned long); void free(void *);
char f_alloc(struct s *s, int k) { char *b = malloc(8 + k); char c = s->buf[s->i + k]; free(b); return c; }
extern char *find_(struct s *s);
char f_found(struct s *s) { char *p = find_(s); return p[0]; }
"""


def carve(i=1, j=2, ln=3, tr=9):
    import struct
    raw = struct.pack("<iii", i, j, ln) + bytes(16 + 16)
    return materialize.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": tr,
                              "pointer_bytes": 8, "crash": {"line": 1, "past_bytes": 2, "access_bytes": 1},
                              "args": [{"index": 0, "kind": "ptr", "to_region": 0, "to_off": 0},
                                       {"index": 1, "kind": "int", "value": 5}],
                              "regions": [{"id": 0, "size": len(raw), "role": "target" if tr == 0 else "arg",
                                           "bytes_inline": raw.hex()},
                                          {"id": 9, "size": 8, "role": "target", "bytes_inline": "00" * 8}]},
                             "/nonexistent")


def leaves_of(ssa, fn, cv):
    fns = materialize._functions(ssa)
    lay = materialize.Layout(materialize.parse_structs(ssa))
    params, lines, _t, defs = fns[fn]
    ret = next(ln.strip() for ln in lines if ln.strip().startswith("ret "))
    v = vp_slice._value(materialize._DBGRX.sub("", ret)[len("ret "):])
    # the access: the load the returned char comes from
    rhs = materialize._rhs(defs, v)
    while rhs.startswith(("sext", "zext", "trunc")):
        v = rhs.split()[2]
        rhs = materialize._rhs(defs, v)
    ptr = materialize._LOADRX.match(rhs).group(2)
    return sorted(set(map(tuple, materialize.access_leaves(fns, lay, cv, fn, [ptr])))), (fns, lay, defs, ptr)


print("[the integer leaves of the access's address]")
if HAVE_CLANG:
    d = tempfile.mkdtemp(prefix="vp_lv_")
    c = os.path.join(d, "m.c")
    open(c, "w").write(MOD)
    subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-O0", c, "-o", c[:-2] + ".ll"], check=True)
    ssa = vp_slice.ssa_form(open(c[:-2] + ".ll").read())
    cv = carve()
    got, _ = leaves_of(ssa, "f_arith", cv)
    check("pointer arithmetic: p += s->len names s->len (offset 8)", got == [("load", 0, 8, 4)], got)
    got, _ = leaves_of(ssa, "f_comp", cv)
    check("a computed index names both loads it is computed from", got == [("load", 0, 0, 4), ("load", 0, 4, 4)], got)
    got, _ = leaves_of(ssa, "f_two", cv)
    check("two indices name both", got == [("load", 0, 0, 4), ("load", 0, 4, 4)], got)
    got, _ = leaves_of(ssa, "f_call", cv)
    check("a same-file callee's return is followed into the callee, to s->i", got == [("load", 0, 0, 4)], got)
    got, _ = leaves_of(ssa, "f_arg", cv)
    check("an integer argument is a leaf of its own", got == [("arg", 1, 4)], got)
    got, _ = leaves_of(ssa, "f_undef", cv)
    check("an undefined callee's return is a leaf of its own (the callee-return rule)",
          [(g[0], g[1], g[-1]) for g in got] == [("ret", "undefined_offset", 4)], got)
    got, _ = leaves_of(ssa, "f_out", cv)
    check("a local a same-file callee advances through its address: what the callee stores "
          "there, to s->len (a task's _conv_num(&bp, ...))", got == [("load", 0, 8, 4)], got)
    got, _ = leaves_of(ssa, "f_arith", carve(tr=0))
    check("a pointer argument into the target object is a leaf too (where it points)",
          ("argptr", 0, 0) in got and ("load", 0, 8, 4) in got, got)
    print("\n[the plan and the harness]")
    fns = materialize._functions(ssa)
    lay = materialize.Layout(materialize.parse_structs(ssa))
    params, lines, types_, defs = fns["f_comp"]
    _g, (_f, _l, _d, ptr) = leaves_of(ssa, "f_comp", cv)
    plan = materialize.leaves_plan({"layout": "OWN", "n": 3}, cv, ssa, lay, "f_comp", params, types_, defs,
                                   (0, "load", ptr, "i8"), 1, 3, "the index is not a load")
    check("the input is dealt low-order byte first, in turn over the leaves",
          [(p_["region"], p_["off"]) for p_ in plan["parts"]] == [(0, 0), (0, 4), (0, 1)], plan["parts"])
    check("the PoC is the captured bytes there", plan["poc"] == [1, 2, 0], plan["poc"])
    check("nothing bounds the domain: no exclusion, no assume, the default redzone",
          not plan.get("dynamic_bound") and plan["rz"] == materialize._vp_rz()
          and plan.get("assume") is None, plan)
    sig = {"ret": "char", "params": [["struct s *", "s"]], "tags": ["struct s;"]}
    cv.d["args"] = cv.d["args"][:1]
    h = materialize.emit_harness(cv, plan, "", sig)
    check("the harness writes each input byte where F reads it and excludes nothing",
          "((unsigned char *)vp_r0)[4] = vp_in[1];" in h and "vp_dynamic_bound();" not in h
          and "memcpy((char *)vp_obj" not in h, h[-1500:])
    params, lines, types_, defs = fns["f_arith"]
    cv2 = carve(tr=0)
    cv2.d["args"][0]["to_off"] = 2                       # a cursor the caller left past the base
    _g, (_f, _l, _d, ptr) = leaves_of(ssa, "f_arith", cv2)
    pl = materialize.leaves_plan({"n": 2}, cv2, ssa, lay, "f_arith", params, types_, defs,
                                 (0, "load", ptr, "i8"), 1, 2, "w")
    hp = materialize.emit_harness(cv2, pl, "", {"ret": "char", "params": [["struct s *", "s"]],
                                                "tags": ["struct s;"]})
    check("a pointer leaf moves the argument within the object by the input's bytes",
          "vp_a0 = (void *)((char *)vp_obj + vp_po); }" in hp and "((unsigned char *)&vp_po)[0] = vp_in[" in hp, hp[-700:])
    lim = max(3, cv2.size(0))
    check("and folds it into the object, its captured place kept",
          "vp_po = (long)((unsigned long)vp_po %% %dUL);" % lim in hp
          and hp.index("vp_po % ") < hp.index("vp_a0 = (void *)((char *)vp_obj + vp_po)"), hp[-700:])
    cv3 = carve(ln=44, tr=0)                             # s->len is the object's measured size
    _g, (_f, _l, _d, ptr) = leaves_of(ssa, "f_arith", cv3)
    p3 = materialize.leaves_plan({"n": 2}, cv3, ssa, lay, "f_arith", params, types_, defs,
                                 (0, "load", ptr, "i8"), 1, 2, "w")
    check("determined leaves stay captured (a length equal to the object's size, a pointer at its "
          "base); the deciding bytes are then the bytes the access reads from the object",
          [(p_["region"], p_["off"]) for p_ in p3["parts"]] == [(0, 0), (0, 1)]
          and len(p3["determined_leaves"]) == 2 and "bytes read from the object" in p3["reason"], p3)
    def shifted(ln):                                     # struct s at offset 2 of a 44-byte object
        import struct
        raw = bytes(2) + struct.pack("<iii", 1, 2, ln) + bytes(30)
        cv_ = carve(tr=0)
        cv_.d["regions"][0].update(size=len(raw), bytes_inline=raw.hex())
        cv_.d["args"][0]["to_off"] = 2
        return materialize.Carve(cv_.d, "/nonexistent")
    cvt = shifted(42)                                    # the pointer at 2 and a length to the end
    _g, (_f, _l, _d, ptr) = leaves_of(ssa, "f_arith", cvt)
    pt = materialize.leaves_plan({"n": 2}, cvt, ssa, lay, "f_arith", params, types_, defs,
                                 (0, "load", ptr, "i8"), 1, 2, "w")
    check("a pointer into the object and a length from it to the object's end (the tail the "
          "caller passed) stay captured; the bytes from the pointer decide",
          [(p_.get("region"), p_.get("off")) for p_ in pt["parts"]] == [(0, 2), (0, 3)]
          and sorted(lf[0] for lf in pt["determined_leaves"]) == ["argptr", "load"], pt)
    cvn = shifted(41)                                    # a length short of the end stays free
    pn = materialize.leaves_plan({"n": 2}, cvn, ssa, lay, "f_arith", params, types_, defs,
                                 (0, "load", ptr, "i8"), 1, 2, "w")
    check("a length that does not reach the object's end from the pointer stays a leaf",
          ["load", 0, 10, 4] in [list(lf) for lf in pn.get("leaves") or []], pn)
    # the object is F's own local: the bytes F reads through its pointer argument
    cv4 = carve(ln=8, tr=9)                              # s->len is the 8-byte target's size
    _g, (_f, _l, _d, ptr) = leaves_of(ssa, "f_arith", cv4)
    p4 = materialize.leaves_plan({"n": 2}, cv4, ssa, lay, "f_arith", params, types_, defs,
                                 (0, "load", ptr, "i8"), 1, 2, "w")
    check("otherwise the bytes read from the target object, at its base",
          [(p_["region"], p_["off"]) for p_ in p4["parts"]] == [(9, 0), (9, 1)], p4)
    p4 = materialize.leaves_plan({"n": 2, "sink_local": True,
                                  "reads_through": [{"kind": "param", "index": 0, "name": "s"}]},
                                 cv4, ssa, lay, "f_arith", params, types_, defs,
                                 (0, "load", ptr, "i8"), 1, 2, "w")
    check("a local sink: the deciding bytes are where the pointer argument F reads through points",
          [(p_["region"], p_["off"]) for p_ in p4["parts"]] == [(0, 0), (0, 1)]
          and "read through an argument" in p4["reason"], p4)
    # the capture names no target for F's own local (target_region None): the same plan
    cvl = carve(ln=8, tr=9)
    cvl.d["target_region"] = None
    cvl = materialize.Carve(cvl.d, "/nonexistent")
    pl_ = materialize.leaves_plan({"n": 2, "sink_local": True,
                                   "reads_through": [{"kind": "param", "index": 0, "name": "s"}]},
                                  cvl, ssa, lay, "f_arith", params, types_, defs,
                                  (0, "load", "%nonesuch", "i8"), 1, 2, "w")
    check("a local sink with no carved target: still the bytes the pointer "
          "argument F reads through points to",
          cvl.target_region is None
          and [(p_["region"], p_["off"]) for p_ in pl_["parts"]] == [(0, 0), (0, 1)], pl_)
    try:
        materialize.leaves_plan({"n": 2}, cvl, ssa, lay, "f_arith", params, types_, defs,
                                (0, "load", "%nonesuch", "i8"), 1, 2, "w")
        check("no target and no local sink: still refused", False)
    except RuntimeError:
        check("no target and no local sink: still refused", True)
    # through a pointer word: the bytes it points to
    cv5 = carve(ln=8, tr=9)
    cv5.d["regions"].append({"id": 4, "size": 8, "role": "arg", "bytes_inline": "00" * 8,
                             "pointers": [{"off": 0, "to_region": 0, "to_off": 12}]})
    cv5.regions = {r["id"]: r for r in cv5.d["regions"]}
    cv5.d["args"][0] = {"index": 0, "kind": "ptr", "to_region": 4, "to_off": 0}
    p5 = materialize.leaves_plan({"n": 2, "sink_local": True,
                                  "reads_through": [{"kind": "param", "index": 0, "name": "s"}]},
                                 cv5, ssa, lay, "f_arith", params, types_, defs,
                                 (0, "load", ptr, "i8"), 1, 2, "w")
    check("a local sink read through a pointer word: the bytes it points to, never the word",
          [(p_["region"], p_["off"]) for p_ in p5["parts"]] == [(0, 12), (0, 13)], p5)
    cv4 = carve(ln=44, tr=0)
    cv4.d["args"][0]["to_off"] = 12
    p4 = materialize.leaves_plan({"n": 2, "sink_local": True}, cv4, ssa, lay, "f_arith", params, types_, defs,
                                 (0, "load", "%nonesuch", "i8"), 1, 2, "w")
    check("the object is F's local: the bytes read from the target region start where the "
          "argument points into it", [p_["off"] for p_ in p4.get("parts", [])] == [12, 13], p4)
    params, lines, types_, defs = fns["f_arg"]
    _g, (_f, _l, _d, ptr) = leaves_of(ssa, "f_arg", carve())
    plan = materialize.leaves_plan({"layout": "OWN", "n": 2}, carve(), ssa, lay, "f_arg", params, types_, defs,
                                   (0, "load", ptr, "i8"), 1, 2, "w")
    h = materialize.emit_harness(carve(), plan, "", {"ret": "char", "params": [["struct s *", "s"], ["int", "k"]],
                                                    "tags": ["struct s;"]})
    check("an argument leaf takes its bytes from the input over its captured value",
          "uint64_t vp_v = (uint64_t)(5ULL);" in h and "((unsigned char *)&vp_v)[1] = vp_in[1];" in h, h[-600:])
    params, lines, types_, defs = fns["f_undef"]
    _g, (_f, _l, _d, ptr) = leaves_of(ssa, "f_undef", carve())
    plan = materialize.leaves_plan({"n": 2}, carve(), ssa, lay, "f_undef", params, types_, defs,
                                   (0, "load", ptr, "i8"), 1, 2, "w")
    h = materialize.emit_harness(carve(), plan, "", {"ret": "char", "params": [["struct s *", "s"]],
                                                    "tags": ["struct s;"]})
    params, lines, types_, defs = fns["f_alloc"]
    _ln = next(ln for ln in lines if "getelementptr" in ln and "[16 x i8]" in ln)
    aptr = materialize._DBGRX.sub("", _ln).split("=")[0].strip()
    pa = materialize.leaves_plan({"n": 2}, carve(), ssa, lay, "f_alloc", params, types_, defs,
                                 (0, "load", aptr, "i8"), 1, 2, "w")
    check("a leaf that also sizes an allocation keeps its captured value (the engine "
          "concretizes a symbolic size)", pa["leaves"] == [["load", 0, 0, 4]]
          and ["arg", 1, 4] in pa["determined_leaves"], pa)
    import stubs                                                       # noqa: E402 (common/, on the path)
    check("the harness defines the callee under the redirect name, returning the input's bytes, and never "
          "defines the real external name; the PoC is left to the search",
          "unsigned int %sundefined_offset() {" % stubs.RR_DEFINED in h
          and not re.search(r"^\w[\w ]* undefined_offset\s*\(", h, re.M)
          and "vp_ret_undefined_offset[1] = vp_in[1];" in h
          and plan["poc"] is None, h[-900:])
    # A length above what its low N bytes reach varies its top bytes up to its
    # highest nonzero byte, so the domain holds values below the captured magnitude too
    params, lines, types_, defs = fns["f_arg"]
    cvb = carve()
    cvb.d["args"][1]["value"] = 0x10002
    _g, (_f, _l, _d, ptr) = leaves_of(ssa, "f_arg", cvb)
    pb_ = materialize.leaves_plan({"n": 2}, cvb, ssa, lay, "f_arg", params, types_, defs,
                                  (0, "load", ptr, "i8"), 1, 2, "w")
    check("a large captured length gets its top bytes (1 and 2), keeping its low byte",
          [(p_["kind"], p_["byte"]) for p_ in pb_["parts"]] == [("arg", 1), ("arg", 2)]
          and pb_["poc"] == [0, 1], pb_)
    pc_ = materialize.leaves_plan({"n": 2}, carve(), ssa, lay, "f_arg", params, types_, defs,
                                  (0, "load", ptr, "i8"), 1, 2, "w")
    check("a small captured value keeps the low-order bytes",
          [p_["byte"] for p_ in pc_["parts"]] == [0, 1], pc_)
    # (unsigned long)-7 as int is 0xfffffff9, a sign pattern, not a magnitude
    params, lines, types_, defs = fns["f_argl"]
    cvn = carve()
    cvn.d["args"][1]["value"] = 0xFFFFFFF9
    _g, (_f, _l, _d, ptr) = leaves_of(ssa, "f_argl", cvn)
    pn_ = materialize.leaves_plan({"n": 2}, cvn, ssa, lay, "f_argl", params, types_, defs,
                                  (0, "load", ptr, "i8"), 1, 2, "w")
    check("a widened narrow negative keeps the low-order bytes",
          [p_["byte"] for p_ in pn_["parts"]] == [0, 1], pn_)
    # No integer leaf, and the access's base is a recorded call's result 20 bytes
    # into the object: the bytes read from the object start there, not at its base
    params, lines, types_, defs = fns["f_found"]
    cvf = carve(tr=0)
    cvf.d["regions"][0]["base_addr"] = "4096"
    cvf.d["regions"][1]["base_addr"] = "65536"
    cvf.d["calls"] = {"records": {"find_": [{"seq": 0, "line": None, "ret": (4096 + 20).to_bytes(8, "little").hex(),
                                             "writes": []}]}}
    cvf = materialize.Carve(cvf.d, "/nonexistent")
    _g, (_f, _l, _d, ptr) = leaves_of(ssa, "f_found", cvf)
    pf_ = materialize.leaves_plan({"n": 2}, cvf, ssa, lay, "f_found", params, types_, defs,
                                  (0, "load", ptr, "i8"), 1, 2, "w")
    check("the bytes read from the object start where the access's base pointer points (a "
          "recorded call's result)", [p_.get("off") for p_ in pf_.get("parts") or []] == [20, 21], pf_)
    params, lines, types_, defs = fns["f_arg"]
    _g, (_f, _l, _d, ptr) = leaves_of(ssa, "f_arg", carve())
    # the object is F's local and the carved target region another object: a count equal to
    # the region's size is not the local's size, so it stays a leaf
    cvs = carve(); cvs.d["args"][1]["value"] = 7          # s->buf[k + 1] with k + 1 == 8
    ps_ = materialize.leaves_plan({"n": 2}, cvs, ssa, lay, "f_arg", params, types_, defs,
                                  (0, "load", ptr, "i8"), 1, 2, "w")
    cvs.d["args"][1]["value"] = 8                         # equal to region 9's 8 bytes
    pd_ = materialize.leaves_plan({"n": 2}, cvs, ssa, lay, "f_arg", params, types_, defs,
                                  (0, "load", ptr, "i8"), 1, 2, "w")
    pl2 = materialize.leaves_plan({"n": 2, "sink_local": True, "local_size": 1014}, cvs, ssa, lay,
                                  "f_arg", params, types_, defs, (0, "load", ptr, "i8"), 1, 2, "w")
    check("a count equal to the target region's size is determined; for a local sink of another "
          "size it stays a leaf",
          ps_.get("leaves") == [["arg", 1, 4]] and ["arg", 1, 4] in pd_["determined_leaves"]
          and pl2.get("leaves") == [["arg", 1, 4]], (ps_, pd_, pl2))
    shutil.rmtree(d, ignore_errors=True)
else:
    print("  skip: clang-14/opt-14 not found")

print("\n[the runtime: an access based on the object that leaves it fails M, natively]")
cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang-14")
if cc:
    d = tempfile.mkdtemp(prefix="vp_rt_")
    drv = os.path.join(d, "drv.c")
    open(drv, "w").write(r"""
#include <stdio.h>
#include <stdint.h>
#include <stddef.h>
void vp__pin(const void *p, size_t n) { (void)p; (void)n; }
void vp_sink_configure(size_t, size_t); void *vp_sink_object(void); void vp_base(const void *);
void vp_bound_check_w(int, const void *, uint64_t); void vp_probe_running(int);
int vp_probe_viol(int); void vp_probe_clear_viol(void);
static int at(unsigned char *b, unsigned char *a) {
    vp_probe_clear_viol(); if (b) vp_base(b); vp_bound_check_w(0, a, 1); return vp_probe_viol(0);
}
int main(void) {
    vp_sink_configure(16, 8);
    unsigned char *o = vp_sink_object();
    vp_probe_running(0);
    printf("%d %d %d %d %d %d\n", at(o, o + 3), at(o, o + 100), at(o, o + (1 << 20)),
           at(0, o + (1 << 20)), at(o + 4, o - 2), at(0, o + 20));
    return 0;
}
""")
    exe = os.path.join(d, "drv")
    r = subprocess.run([cc, "-DVP_SINK_OBJECT", drv, os.path.join(SRC, "runtime", "vp_probes.c"), "-o", exe],
                       capture_output=True, text=True)
    if r.returncode:
        check("the runtime driver builds", False, r.stderr[-600:])
    else:
        on = subprocess.run([exe], capture_output=True, text=True).stdout.split()
        check("inside the object: no violation", on[0] == "0", on)
        check("based on the object, past it: a violation however far", on[1:3] == ["1", "1"], on)
        check("far away with no base in the object: another object's access", on[3] == "0", on)
        check("based on the object, below it: a violation", on[4] == "1", on)
        check("in the allocation past the object: a violation by address", on[5] == "1", on)
    shutil.rmtree(d, ignore_errors=True)
else:
    print("  skip: no C compiler")

print("\n[KLEE: which errors fail M]")
from common import engine  # noqa: E402
log = "vp_sink_object:(w64 1000)\nvp_sink_object_end:1032\n"
sink = engine.sink_span(log)
check("the object's allocation is read from the log", sink == (1000, 1032), sink)
based = "Error: memory error: out of bound pointer\n\taddress: (Add w64 1008\n  (ReadLSB w16 16 vp_input))\n"
other = "Error: memory error: out of bound pointer\n\taddress: (Add w64 5000\n  (ReadLSB w16 16 vp_input))\n"
stack = "Stack: \n\t#000000001 in f_vul(1) at f.c:3\n"
p_, w_ = engine.attribute_error(based + stack, [], "f", "t1", "ptr", sink)
check("a pointer error based on the object, in f: a violation of f", w_ == "vulnerable" and p_.viol_v, w_)
p_, w_ = engine.attribute_error(other + stack, [], "f", "t2", "ptr", sink)
check("another object's pointer error: not a violation", w_ == "unattributed" and p_ is None, w_)
p_, w_ = engine.attribute_error("Error: the access fails the assertion M\n" + stack.replace("f_vul", "f_patched"),
                                [], "f", "t3", "vpm", sink)
check("the gate's failed assertion in f_p: a violation of f_p, f not run",
      w_ == "candidate" and p_.viol_p and not p_.v_ran, w_)
# an out-parameter written whole is followed; one written a byte at a time (as in
# from_big(&offset, p, 4)) is not, and says so
check("a store through the out-parameter itself is followed",
      materialize._stores_through(["  %5 = load i8*, i8** %0", "  %6 = getelementptr inbounds i8, i8* %5, i64 1",
                                   "  store i8* %6, i8** %0, align 8"], "%0") == (["%6"], False))
check("a store through a pointer computed from it is a partial write",
      materialize._stores_through(["  %3 = getelementptr inbounds i8, i8* %0, i64 %i",
                                   "  store i8 %v, i8* %3, align 1"], "%0") == ([], True))
# A sink pointer at its object's end reads no byte of it, so its position decides
_sl = {"sink": {"origin": {"kind": "param", "index": 0}}}
_end = carve(tr=0); _end.d["args"][0]["to_off"] = _end.regions[0]["size"]
check("a sink pointer one past its object is at the end", materialize.sink_at_end(_end, _sl))
check("a sink pointer at its object's base is not", not materialize.sink_at_end(carve(tr=0), _sl))
esrc = open(os.path.join(SRC, "common", "engine.py")).read()
check("no input is excluded at run time", 'notes["excluded"] += 1' not in esrc)

if HAVE_CLANG:
    # md4c's ctx->text + beg: the integer is the cursor, the stored pointer the base it stays
    print("\n[a pointer word beside an integer index stays where the capture found it]")
    d2 = tempfile.mkdtemp(prefix="vp_lv_")
    c2 = os.path.join(d2, "t.c")
    open(c2, "w").write("struct c { char *text; int size; };\n"
                        "char f_text(struct c *c, int k) { return c->text[k]; }\n")
    subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-O0", c2, "-o", c2[:-2] + ".ll"], check=True)
    ssa2 = vp_slice.ssa_form(open(c2[:-2] + ".ll").read())
    cvt = materialize.Carve({"format": "carve/v1", "target": "t", "function": "f_text", "target_region": 1,
                             "pointer_bytes": 8, "crash": {"line": 1, "past_bytes": 0, "access_bytes": 1},
                             "args": [{"index": 0, "kind": "ptr", "to_region": 0, "to_off": 0},
                                      {"index": 1, "kind": "int", "value": 0}],
                             "regions": [{"id": 0, "size": 16, "role": "arg", "bytes_inline": "00" * 16,
                                          "pointers": [{"off": 0, "to_region": 1, "to_off": 8}]},
                                         {"id": 1, "size": 9, "role": "target", "bytes_inline": "20" * 8 + "31"}]},
                            "/nonexistent")
    _g, (fns2, lay2, defs2, ptr2) = leaves_of(ssa2, "f_text", cvt)
    p2_, l2_, t2_, d2_ = fns2["f_text"]
    pt = materialize.leaves_plan({"n": 4}, cvt, ssa2, lay2, "f_text", p2_, t2_, d2_,
                                 (0, "load", ptr2, "i8"), 1, 4, "w")
    check("the index k is the leaf, ctx->text keeps its captured offset",
          pt["leaves"] == [["arg", 1, 4]] and [lf[0] for lf in pt["determined_leaves"]] == ["ptr"], pt)

if HAVE_CLANG:
    # a copy loop's store: its address has no integer leaf, and once the bytes it writes
    # crashed on every input (DOMAIN_ALL_CRASHING), the loop's count decides
    print("\n[after the object's bytes crash on every input, the guards' integers decide]")
    d3 = tempfile.mkdtemp(prefix="vp_lv_")
    c3 = os.path.join(d3, "t.c")
    open(c3, "w").write("struct n { int pad; int count; };\n"
                        "void f_copy(struct n *s, char *d) { int i; for (i = 0; i < s->count; i++) d[i] = 1; }\n")
    subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-O0", c3, "-o", c3[:-2] + ".ll"], check=True)
    ssa3 = vp_slice.ssa_form(open(c3[:-2] + ".ll").read())
    cvc = materialize.Carve({"format": "carve/v1", "target": "t", "function": "f_copy", "target_region": 1,
                             "pointer_bytes": 8, "crash": {"line": 1, "past_bytes": 0, "access_bytes": 1},
                             "args": [{"index": 0, "kind": "ptr", "to_region": 0, "to_off": 0},
                                      {"index": 1, "kind": "ptr", "to_region": 1, "to_off": 0}],
                             "regions": [{"id": 0, "size": 8, "role": "arg", "bytes_inline": "0000000009000000"},
                                         {"id": 1, "size": 8, "role": "target", "bytes_inline": "00" * 8}]},
                            "/nonexistent")
    fns3 = materialize._functions(ssa3)
    lay3 = materialize.Layout(materialize.parse_structs(ssa3))
    p3_, l3_, t3_, d3_ = fns3["f_copy"]
    st = next(i for i, ln in enumerate(l3_) if ln.strip().startswith("store i8 1"))
    sptr = vp_slice._value(materialize._DBGRX.sub("", l3_[st].strip()).split(",")[1])
    acc3 = (st, "store", sptr, "i8")
    pa = materialize.leaves_plan({"n": 2}, cvc, ssa3, lay3, "f_copy", p3_, t3_, d3_, acc3, 1, 2, "w")
    pb = materialize.leaves_plan({"n": 2}, cvc, ssa3, lay3, "f_copy", p3_, t3_, d3_, acc3, 1, 2, "w",
                                 avoid={(1, 0), (1, 1)})
    check("the bytes written first, then the loop's count s->count",
          "bytes read from the object" in pa["reason"] and pb.get("leaves") == [["load", 0, 4, 4]], pb)
    # Of the guards' integers, one that also sizes an allocation stays captured
    c5 = os.path.join(d3, "a.c")
    open(c5, "w").write("void *malloc(unsigned long); void free(void *);\n"
                        "struct n { int pad; int count; };\n"
                        "void f_sz(struct n *s, char *d) { char *b = malloc(s->pad); int i;\n"
                        "  for (i = 0; i < s->count && i < s->pad; i++) d[i] = 1; free(b); }\n")
    subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-O0", c5, "-o", c5[:-2] + ".ll"], check=True)
    ssa5 = vp_slice.ssa_form(open(c5[:-2] + ".ll").read())
    cvc.d["function"] = "f_sz"
    fns5 = materialize._functions(ssa5)
    lay5 = materialize.Layout(materialize.parse_structs(ssa5))
    p5_, l5_, t5_, d5_ = fns5["f_sz"]
    st5 = next(i for i, ln in enumerate(l5_) if ln.strip().startswith("store i8 1"))
    acc5 = (st5, "store", vp_slice._value(materialize._DBGRX.sub("", l5_[st5].strip()).split(",")[1]), "i8")
    pz = materialize.leaves_plan({"n": 2}, cvc, ssa5, lay5, "f_sz", p5_, t5_, d5_, acc5, 1, 2, "w",
                                 avoid={(1, 0), (1, 1)})
    check("the guards' count decides; the one that sizes malloc stays captured",
          pz.get("leaves") == [["load", 0, 4, 4]] and ["load", 0, 0, 4] in pz.get("determined_leaves", []), pz)
    # A count beside the pointer to the target array describes the array, so it
    # stays captured (varied alone, every patch "still crashes" past the array)
    c6 = os.path.join(d3, "c.c")
    open(c6, "w").write("struct e { int count; char *arr; };\n"
                        "char f_cnt(struct e *s, int k) { if (k > s->count) return 0; return s->arr[k * 2]; }\n")
    subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-O0", c6, "-o", c6[:-2] + ".ll"], check=True)
    ssa6 = vp_slice.ssa_form(open(c6[:-2] + ".ll").read())
    cve = materialize.Carve({"format": "carve/v1", "target": "t", "function": "f_cnt", "target_region": 1,
                             "pointer_bytes": 8, "crash": {"line": 1, "past_bytes": 0, "access_bytes": 1},
                             "args": [{"index": 0, "kind": "ptr", "to_region": 0, "to_off": 0},
                                      {"index": 1, "kind": "int", "value": 4}],
                             "regions": [{"id": 0, "size": 16, "role": "arg", "bytes_inline": "04" + "00" * 15,
                                          "pointers": [{"off": 8, "to_region": 1, "to_off": 0}]},
                                         {"id": 1, "size": 8, "role": "target", "bytes_inline": "00" * 8}]},
                            "/nonexistent")
    check("the region holding the pointer to the target is its holder",
          materialize.target_holders(cve) == {0}, materialize.target_holders(cve))
    fns6 = materialize._functions(ssa6)
    lay6 = materialize.Layout(materialize.parse_structs(ssa6))
    p6_, l6_, t6_, d6_ = fns6["f_cnt"]
    _ld6 = next(materialize._DBGRX.sub("", ln.strip()) for ln in l6_ if re.search(r"= load i8, i8\* ", ln))
    ptr6 = materialize._LOADRX.match(_ld6.split(" = ", 1)[1]).group(2)
    pc6 = materialize.leaves_plan({"n": 2}, cve, ssa6, lay6, "f_cnt", p6_, t6_, d6_, (0, "load", ptr6, "i8"),
                                  1, 2, "w", avoid={("arg", 1), (1, 0), (1, 1)})
    check("after the index crashed on every input, the guard's count beside the array's pointer "
          "stays captured", ["load", 0, 0, 4] not in (pc6.get("leaves") or []), pc6)
    # The loop's guards read a string argument through a same-file scan, so no
    # integer of theirs is in the captured state: the string's bytes decide, its NUL concrete
    c4 = os.path.join(d3, "h.c")
    open(c4, "w").write("static unsigned long len_(const char *p) { unsigned long k = 0; while (p[k]) k++; return k; }\n"
                        "static int is0(const char *p) { return p[0] == '0' && p[1] == '0'; }\n"
                        "void f_hex(const char *h, char *bin) { unsigned long i; int s = 0;\n"
                        "  for (i = 0; i < len_(h); i += 2) { if (is0(h + i)) bin[s++] = 0; else break; } }\n")
    subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-O0", c4, "-o", c4[:-2] + ".ll"], check=True)
    ssa4 = vp_slice.ssa_form(open(c4[:-2] + ".ll").read())
    cvh = materialize.Carve({"format": "carve/v1", "target": "t", "function": "f_hex", "target_region": 1,
                             "pointer_bytes": 8, "crash": {"line": 1, "past_bytes": 0, "access_bytes": 1},
                             "args": [{"index": 0, "kind": "ptr", "to_region": 0, "to_off": 0},
                                      {"index": 1, "kind": "ptr", "to_region": 1, "to_off": 0}],
                             "regions": [{"id": 0, "size": 8, "role": "arg", "bytes_inline": b"000000\0x".hex()},
                                         {"id": 1, "size": 2, "role": "target", "bytes_inline": "0000"}]},
                            "/nonexistent")
    fns4 = materialize._functions(ssa4)
    lay4 = materialize.Layout(materialize.parse_structs(ssa4))
    p4_, l4_, t4_, d4_ = fns4["f_hex"]
    st4 = next(i for i, ln in enumerate(l4_) if ln.strip().startswith("store i8 0"))
    acc4 = (st4, "store", vp_slice._value(materialize._DBGRX.sub("", l4_[st4].strip()).split(",")[1]), "i8")
    ph = materialize.leaves_plan({"n": 4}, cvh, ssa4, lay4, "f_hex", p4_, t4_, d4_, acc4, 1, 4, "w",
                                 avoid={(1, 0), (1, 1)})
    check("the bytes the guards read through the string argument, from where it points",
          [(p_["region"], p_["off"]) for p_ in ph.get("parts") or []] == [(0, 0), (0, 1), (0, 2), (0, 3)]
          and "guards" in ph.get("reason", ""), ph)
    ph8 = materialize.leaves_plan({"n": 8}, cvh, ssa4, lay4, "f_hex", p4_, t4_, d4_, acc4, 1, 8, "w",
                                  avoid={(1, 0), (1, 1)})
    check("never the string's terminator", [p_["off"] for p_ in ph8.get("parts") or []] == list(range(6)), ph8)

print("FAILURES" if fails else "ALL TESTS PASSED")
for f in fails:
    print(" -", f)
sys.exit(1 if fails else 0)
