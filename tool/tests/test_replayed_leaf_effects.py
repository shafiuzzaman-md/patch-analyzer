#!/usr/bin/env python3
"""test_replayed_leaf_effects.py -- a replayed leaf callee keeps its call's recorded effects, and no address is compared.

The capture records each callee's IR argument types (calls.params). A leaf whose return is an input of F
(idn2_lookup_u8 here) takes those parameters and applies vp_rr_out and vp_rr_arg as a replay stub does, so the
PoC run's recorded write through its argument happens. vp_rr_arg has no case for an address, since a run's
addresses differ from the recorded ones. The feedback lists an unexplored path as that, and
POC_NOT_REPRODUCED names the unexplored paths. Ends with ALL TESTS PASSED.
"""
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common"))
import vp_layout as L                                                     # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import capture, materialize, stubs, synthesize, klee_feedback, ktest      # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name + ("" if ok else "\n        " + str(detail)[:600]))
    if not ok:
        fails.append(name)


def le(v, n=8):
    return int(v).to_bytes(n, "little").hex()


print("\n[1.] call_sites keeps each callee's IR argument types, by IR index")

LL = """\
define dso_local i32 @f(i32* noundef %input, i64 noundef %inlen, i8* noundef %output, i32 noundef %flags) #0 {
entry:
  %o = alloca i8*, align 8
  %u = alloca i8*, align 8
  %r = call i32 @idn2_lookup_u8(i8* noundef %output, i8** noundef %o, i32 noundef %flags)
  %p = call i32 (i8*, ...) @printf(i8* noundef %output, i32 noundef %r)
  call void @mkpair(%struct.pair* sret(%struct.pair) align 8 %u, i64 noundef %inlen)
  ret i32 %r
}
declare i32 @idn2_lookup_u8(i8* noundef, i8** noundef, i32 noundef)
declare i32 @printf(i8* noundef, ...)
declare void @mkpair(%struct.pair* sret(%struct.pair) align 8, i64 noundef)
"""
cs = capture.call_sites(LL, "f")
check("a callee's argument types, as F's call passes them", cs.get("idn2_lookup_u8", {}).get("types")
      == ["i8*", "i8**", "i32"], cs.get("idn2_lookup_u8"))
check("none for a varargs callee, whose calls differ", "printf" in cs and cs["printf"].get("types") is None,
      cs.get("printf"))
check("a struct returned through a hidden argument keeps it at index 0 (VPR A's k)",
      cs.get("mkpair", {}).get("types") == ["%struct.pair*", "i64"], cs.get("mkpair"))

print("\n[2.] vp_rr_arg has no case for an address")

REC = {"idn2_lookup_u8": [{"seq": 0, "line": 611, "ret": "00000000",
                           "writes": [{"arg": 1, "off": 0, "hex": le(0x606000000380)}],
                           "args": {"0": le(0x6040000006d0), "1": le(0x7fa9c1a38c30), "2": "04000000"}}]}
PARAMS = {"idn2_lookup_u8": ["i8*", "i8**", "i32"]}
old = "\n".join(materialize.rr_arg_check(REC, ["idn2_lookup_u8"]))
new = "\n".join(materialize.rr_arg_check(REC, ["idn2_lookup_u8"], PARAMS))
check("without the types every recorded argument has a case, as before",
      all(("case %d: vp_r" % k) in old for k in (0, 1, 2)), old)
check("with them the two addresses have none", "case 0: vp_r" not in new and "case 1: vp_r" not in new, new)
check("and the integer argument keeps its case", "case 2: vp_r = 0x4ULL; vp_rn = 4; break;" in new, new)
check("a callee the types do not name keeps every case",
      materialize.rr_arg_check(REC, ["idn2_lookup_u8"], {"other": ["i8*"]})
      == materialize.rr_arg_check(REC, ["idn2_lookup_u8"]))


print("\n[3.] the leaf takes the callee's arguments and makes its call's recorded effects")


def emit(params, rec=REC, ret_bounds=None):
    calls = {"records": rec, **({"params": params} if params is not None else {})}
    cv = materialize.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": 0,
                            "pointer_bytes": 8, "crash": {"line": 621},
                            "args": [{"index": 2, "kind": "ptr", "to_region": 0, "to_off": 0}],
                            "regions": [{"id": 0, "base_addr": "4096", "size": 64, "role": "target",
                                         "bytes_inline": "00" * 64}],
                            "calls": calls}, "/nonexistent")
    plan = {"layout": "OWN", "n": 4, "assume": None, "rz": 8,
            "callee_returns": {"idn2_lookup_u8": 32}, "callee_return_seq": {"idn2_lookup_u8": 0},
            "parts": [{"kind": "ret", "callee": "idn2_lookup_u8", "byte": b} for b in range(4)],
            "poc": [0] * 4, "decide_region": 0, "decide_off": 0, "decide_len": 0, "reason": "t",
            **({"ret_bounds": ret_bounds} if ret_bounds else {})}
    return materialize.emit_harness(cv, plan, "", {"ret": "int", "params": [["unsigned int *", "input"],
                                                                           ["unsigned long", "inlen"],
                                                                           ["char *", "output"], ["int", "flags"]]})


def leaf(h):
    return [ln for ln in h.splitlines() if ln.startswith("unsigned int vprr__idn2_lookup_u8(")]


h0, h1 = emit(None), emit(PARAMS)
check("without recorded types the leaf is the old one", leaf(h0) == [
    "unsigned int vprr__idn2_lookup_u8() { unsigned vp_k = vp_rr_seq[0]; unsigned int vp_v = (unsigned int)"
    "vp_rr_ret(0); if (vp_k == 0u) { memcpy(&vp_v, vp_ret_idn2_lookup_u8, sizeof vp_v); } return vp_v; }"], leaf(h0))
check("with them it takes the callee's three arguments",
      len(leaf(h1)) == 1 and leaf(h1)[0].startswith(
          "unsigned int vprr__idn2_lookup_u8(void *vp_p0, void *vp_p1, unsigned int vp_p2) { "), leaf(h1))
check("it writes through argument 1 as recorded, before it takes the result",
      re.search(r"vp_rr_out\(0, 1, vp_p1\);.*vp_rr_ret\(0\)", "".join(leaf(h1))) is not None, leaf(h1))
check("it checks the integer argument and no address",
      "vp_rr_arg(0, 2, (unsigned long long)vp_p2, 4);" in "".join(leaf(h1))
      and "vp_rr_arg(0, 0," not in "".join(leaf(h1)) and "vp_rr_arg(0, 1," not in "".join(leaf(h1)), leaf(h1))
check("the leaf call's own result is still the input",
      "if (vp_k == 0u) { memcpy(&vp_v, vp_ret_idn2_lookup_u8, sizeof vp_v); } return vp_v; }" in "".join(leaf(h1)))
# the length leaf: the pointer it measures alone where no call wrote, its first parameter where one did
EXT = [{"callee": "idn2_lookup_u8", "kind": "str", "rule": "extent"}]
check("a length callee's leaf whose calls wrote nothing keeps the form",
      leaf(emit(PARAMS, {"idn2_lookup_u8": [{"seq": 0, "line": 611, "ret": "00000000", "writes": []}]}, EXT))[0]
      .startswith("unsigned int vprr__idn2_lookup_u8(const void *vp_p) { unsigned vp_k")
      and "vp_extent_str(vp_p, (unsigned long long)vp_v);" in leaf(emit(PARAMS, {"idn2_lookup_u8": [
          {"seq": 0, "line": 611, "ret": "00000000", "writes": []}]}, EXT))[0])
hx = "".join(leaf(emit(PARAMS, REC, EXT)))
check("one whose call wrote takes the callee's parameters and bounds through the first",
      hx.startswith("unsigned int vprr__idn2_lookup_u8(void *vp_p0, void *vp_p1, unsigned int vp_p2) { vp_rr_out(0, 1, vp_p1);")
      and "{ memcpy(&vp_v, vp_ret_idn2_lookup_u8, sizeof vp_v); vp_extent_str(vp_p0, (unsigned long long)vp_v); }" in hx,
      hx)
check("an argument neither an address nor an integer keeps the old leaf",
      leaf(emit({"idn2_lookup_u8": ["i8*", "double", "i32"]})) == leaf(h0))
check("a callee with nothing recorded to make keeps the old leaf",
      leaf(emit(PARAMS, {"idn2_lookup_u8": [{"seq": 0, "line": 611, "ret": "00000000", "writes": []}]}))[0]
      .startswith("unsigned int vprr__idn2_lookup_u8() {"))
# a call that wrote nothing hands back its result alone (30 calls, no write)
check("a callee whose calls wrote nothing keeps the old leaf, its integer argument unchecked",
      leaf(emit(PARAMS, {"idn2_lookup_u8": [{"seq": 0, "line": 611, "ret": "00000000", "writes": [],
                                             "args": {"2": "04000000"}}]}))[0]
      .startswith("unsigned int vprr__idn2_lookup_u8() {"))
TWO = {"idn2_lookup_u8": REC["idn2_lookup_u8"] + [{"seq": 1, "line": 611, "ret": "01000000", "writes": [],
                                                    "args": {"2": "04000000"}}]}
check("where only some calls wrote, the argument is checked on those calls alone",
      "vp_rr_out(0, 1, vp_p1); switch (vp_rr_seq[0]) { case 0u: vp_rr_arg(0, 2, (unsigned long long)vp_p2, 4); "
      "break; default: break; }" in "".join(leaf(emit(PARAMS, TWO))), leaf(emit(PARAMS, TWO)))

# a stub klee.h, as test_materialize.py has, so the emitted harness type-checks beside the tool's vp_harness.h
CLANG = shutil.which("clang-14") or shutil.which("clang")
if CLANG:
    d = tempfile.mkdtemp(prefix="vp_replayed_leaf_effects_")
    os.makedirs(os.path.join(d, "klee"))
    with open(os.path.join(d, "klee", "klee.h"), "w") as fh:
        fh.write("#include <stddef.h>\n#include <stdint.h>\nvoid klee_make_symbolic(void *, size_t, const char *);\n"
                 "void klee_assume(uintptr_t);\nunsigned klee_is_symbolic(uintptr_t);\n")
    for tag, text in (("the new leaf", h1), ("a length leaf that takes the callee's parameters", emit(PARAMS, REC, EXT))):
        p = os.path.join(d, "h.c")
        with open(p, "w") as fh:
            fh.write(text)
        r = subprocess.run([CLANG, "-fsyntax-only", "-w", "-DVP_SINK_OBJECT=1", "-DVP_N=4", "-I", d,
                            "-I", L.CONTRACT_SYNTHESIS, p], capture_output=True, text=True)
        check("the harness with %s compiles" % tag, r.returncode == 0, (r.stderr or r.stdout)[-800:])
else:
    print("  skip: no clang")

print("\n[4.] F's calls go to a leaf defined with its parameters")

d = tempfile.mkdtemp(prefix="vp_replayed_leaf_effects_")
hp = os.path.join(d, "harness.c")
with open(hp, "w") as fh:
    fh.write("unsigned int vprr__a() { return 0; }\n"
             "unsigned int vprr__b(void *vp_p0, void *vp_p1, unsigned int vp_p2) { return 0; }\n"
             "unsigned int vprr__c(const unsigned char *vp_src, unsigned char **vp_out, int vp_flags)\n{\n return 0;\n}\n"
             "int g(int x) { if (vprr__d(x)) { return 1; } return 0; }\n"
             "unsigned int vprr__e(void *);\n")
check("a leaf with or without parameters is a redirect; a call or a declaration is not",
      stubs.harness_redirects([hp]) == ["a", "b", "c"], stubs.harness_redirects([hp]))

print("\n[5.] the feedback and the signal name the paths the engine left unexplored")


def ktest_file(path, objs):
    b = b"KTEST" + struct.pack(">I", 3) + struct.pack(">I", 0) + struct.pack(">II", 0, 0) + struct.pack(">I", len(objs))
    for nm, data in objs:
        b += struct.pack(">I", len(nm)) + nm.encode() + struct.pack(">I", len(data)) + data
    with open(path, "wb") as fh:
        fh.write(b)


rec = struct.pack("<I8B", ktest.VP_MAGIC, 0, 1, 0, 0, 0, 86, 1, 0)
ko = tempfile.mkdtemp(prefix="vp_replayed_leaf_effects_kleeout_")
open(os.path.join(ko, "stderr.txt"), "w").close()
ktest_file(os.path.join(ko, "test000001.ktest"), [("vp_input", bytes(12)), ("vp_mismatch", b"\x01"),
                                                  ("vp_mfail", b"\x01"), ("vp_rec", rec)])
ktest_file(os.path.join(ko, "test000002.ktest"), [("vp_input", bytes(12)), ("vp_mfail", b"\x01"), ("vp_rec", rec)])
check("mismatched lists the path that carries vp_mismatch", klee_feedback.mismatched(ko) == ["test000001"],
      klee_feedback.mismatched(ko))
v, _e, total = klee_feedback.violations(ko, {"poc": {"n": 12}})
check("and the violations do not count it", [x["ktest"] for x in v] == ["test000002"] and total == 1, v)

D = {"build": {"ok": True, "stubbed": [], "replayed": ["u32_cpy"]},
     "run": {"stopped_by": "completed", "time_s": 1, "completed": 2, "partial": 0, "exhaustive": True,
             "queries": 9, "solver_s": 0.1, "memory_mb": 20},
     "hot": {"lines": [], "functions": []}, "halted_at": [], "large_arrays": [], "violations": [],
     "violations_total": 0, "errors": [],
     "coverage": {"slice": {"covered": 1, "total": 1, "missing": [], "absent": []}, "impacted": {}},
     "mismatched": [{"ktest": "test000001", "input": "00" * 12}]}
txt = klee_feedback.render(D, {"poc": {"n": 12, "input": "00" * 12}})
check("the rendered feedback names the unexplored path and marks the reported input",
      "UNEXPLORED, A REPLAYED CALL GIVEN OTHER ARGUMENTS: 1 path(s)" in txt
      and "test000001, input " + "00" * 12 + "  (the reported input)" in txt, txt)

C = {"function": "f", "sink_object": {"enabled": True, "E_is_object_end": True}, "poc": {
        "bytes": [0] * 12, "in_domain": True, "faulted": True, "declared": True, "checks_in_function": 3},
     "domain": {"input_bytes": 12}, "escapes_v": [],
     "bound_validation": {"checked": True, "missed": 0, "spurious": 0, "per_path_mismatch": 0,
                          "sanitizer": {"reproduced": True, "assertion_failed": True, "got": {}, "want": {}}},
     "violation": {"present": True, "paths": 0}}
FACTS = {"queries": 36, "exploration_completed": True, "reasons": []}
sig = synthesize.diagnose(C, FACTS, [], {"unsound": False, "replay_mismatch": 6})
check("POC_NOT_REPRODUCED names the unexplored paths and the addresses",
      sig[0] == "POC_NOT_REPRODUCED" and "on 6 path(s) a replayed call got other arguments" in sig[1]
      and "no other path ran" in sig[1] and "never pass it an address" in sig[1] and len(sig[1]) <= 600, sig)
sig0 = synthesize.diagnose(C, FACTS, [], {"unsound": False})
check("without unexplored paths the signal is as before",
      sig0 == ("POC_NOT_REPRODUCED", "reproduced natively, but no symbolic path violates the bound: the symbolic "
                                     "setup excludes the crash"), sig0)

print()
if fails:
    print("FAILED: " + ", ".join(fails))
    sys.exit(1)
print("ALL TESTS PASSED")
