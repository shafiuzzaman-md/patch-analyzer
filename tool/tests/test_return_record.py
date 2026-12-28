#!/usr/bin/env python3
"""The witness of an unexplained difference is read out, and an aligned block pair the strict comparison tells
apart refuses the run. The differential run's epilogue writes vp_ret (both returns
and hit flags), ktest.ret_record reads it, engine.unexplained_detail renders it with the input and the havoc values,
regiondiff.aligned_differences follows the two versions' blocks from the entry by shape and run.py notes the pairs
that differ unprobed (or that none do) beside the signal.
Host only (clang-14 for a syntax check of the composed callee where present). Ends with ALL TESTS PASSED."""
import json, os, shutil, struct, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import ktest, regiondiff as rd, signals as SIG, classify as C, targetspec, wrapper, engine   # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:500]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


def write_ktest(path, objs):
    out = [b"KTEST", struct.pack(">I", 3), struct.pack(">I", 0), struct.pack(">I", 0), struct.pack(">I", 0),
           struct.pack(">I", len(objs))]
    for name, data in objs:
        nb = name.encode()
        out += [struct.pack(">I", len(nb)), nb, struct.pack(">I", len(data)), data]
    with open(path, "wb") as fh:
        fh.write(b"".join(out))


print("[1] the record object and its reader")
check("vp_ret is one of the engine's own objects (a count projects it out)", "vp_ret" in ktest.RECORD_OBJECTS)
ret = bytes([1, 8, 0, 1]) + (0).to_bytes(8, "little") + (0xffffffffffffffff).to_bytes(8, "little")
rr = ktest.ret_record([("vp_input", b"\0" * 64), ("vp_ret", ret)])
check("ret_record reads have, width, both hits and both returns",
      rr == {"have": True, "width": 8, "hit_v": False, "hit_p": True, "ret_v": 0, "ret_p": 0xffffffffffffffff}, rr)
rr4 = ktest.ret_record([("vp_ret", bytes([1, 4, 1, 1]) + (7).to_bytes(8, "little") + (9).to_bytes(8, "little"))])
check("a 4-byte return is read at its width", rr4["width"] == 4 and rr4["ret_v"] == 7 and rr4["ret_p"] == 9, rr4)
rrv = ktest.ret_record([("vp_ret", bytes([0, 0, 1, 0]) + bytes(16))])
check("a void function records no returns and keeps the hits", rrv["have"] is False and rrv["ret_v"] is None
      and rrv["hit_v"] and not rrv["hit_p"], rrv)
check("a run without the object (an earlier tree) reads None", ktest.ret_record([("vp_rec", bytes(12))]) is None)

print("[2] the composed callee writes it")
d = tempfile.mkdtemp(prefix="return_record_")
os.makedirs(os.path.join(d, "t"))
for nm, ret_t in (("rs", "long"), ("rp", "char *"), ("rv", "void"), ("rb", "struct pair")):
    json.dump({"name": nm, "function": "f", "ret": ret_t, "sink_arg": 0, "dir": "t",
               "params": [["int *", "p"]], "headers": []}, open(os.path.join(d, nm + ".json"), "w"))
ts = targetspec.load_targets(d, root=d)
saved = os.environ.pop("VP_SINK_OBJECT", None)
try:
    for sink in ("", "1"):
        if sink:
            os.environ["VP_SINK_OBJECT"] = sink
        tag = " (object-gated)" if sink else ""
        for nm, want in (("rs", "vp__emit_ret(1, sizeof rv, &rv, &rp, vp_probe_hit(0), vp_probe_hit(1));"),
                         ("rp", "vp__emit_ret(1, sizeof rv, &rv, &rp, vp_probe_hit(0), vp_probe_hit(1));"),
                         ("rb", "vp__emit_ret(1, sizeof rv, &rv, &rp, vp_probe_hit(0), vp_probe_hit(1));"),
                         ("rv", "vp__emit_ret(0, 0, 0, 0, vp_probe_hit(0), vp_probe_hit(1));")):
            w = wrapper.generate(ts[nm], "diff")
            body = w[w.index("then the vulnerable version"):]
            check(f"{nm}: the epilogue writes vp_ret after the record and before the cut{tag}",
                  0 <= body.find("vp__emit(&r);") < body.find(want) < body.find('"vp_cut"'), body[:400])
            check(f"{nm}: the object is named vp_ret and pinned byte by byte{tag}",
                  '"vp_ret"' in w and "klee_assume(ob[i] == tb[i])" in w)
        w = wrapper.generate(ts["rs"], "spec")
        check(f"the specification run writes no vp_ret{tag}", "vp__emit_ret(" not in w.split("struct vp_ret", 1)[-1]
              .split("}\n", 1)[-1] or "vp__emit_ret(1" not in w)
    os.environ.pop("VP_SINK_OBJECT", None)
    # a frontier target (exits): the frontier's end writes it too
    json.dump({"name": "rf", "function": "f", "ret": "int", "sink_arg": 0, "dir": "t", "params": [["int *", "p"]],
               "headers": [], "frontier": True}, open(os.path.join(d, "rf.json"), "w"))
    ts2 = targetspec.load_targets(d, root=d)
    wf = wrapper.generate(ts2["rf"], "diff", exits=True)
    check("the frontier's end records the hits (no returns to compare there)",
          wf.count("vp__emit_ret(0, 0, 0, 0, vp_probe_hit(0), vp_probe_hit(1));") >= 1 and "vp__frontier_end" in wf)
    clang = shutil.which("clang-14") or shutil.which("clang")
    if clang:
        inc = os.path.join(d, "klee")
        os.makedirs(inc)
        open(os.path.join(inc, "klee.h"), "w").write(
            "#include <stdint.h>\n#include <stddef.h>\nvoid klee_make_symbolic(void *, size_t, const char *);\n"
            "void klee_assume(uintptr_t);\nvoid klee_report_error(const char *, int, const char *, const char *);\n"
            "void klee_warning(const char *);\nunsigned klee_is_symbolic(uintptr_t);\n")
        for nm in ("rs", "rp", "rv", "rb"):
            src = os.path.join(d, f"w_{nm}.c")
            open(src, "w").write(("struct pair { long a, b; };\n" if nm == "rb" else "") + wrapper.generate(ts[nm], "diff"))
            r = subprocess.run([clang, "-fsyntax-only", "-w", f"-I{d}", f"-I{os.path.join(SRC, 'runtime')}", src],
                               capture_output=True, text=True)
            check(f"{nm}: the composed callee with vp_ret is well-formed C (clang -fsyntax-only)", r.returncode == 0,
                  r.stderr[:500])
    else:
        print("  -    no clang on the host: the syntax check is the gate's")
finally:
    if saved is not None:
        os.environ["VP_SINK_OBJECT"] = saved

print("[3] the detail of an unexplained difference")
out = os.path.join(d, "kleeout")
os.makedirs(out)
rec = struct.pack("<I8B", ktest.VP_MAGIC, 0, 0, 0, 0, 0, 4, 0, 1)
win = struct.pack("<I8B", ktest.VP_WIN_MAGIC, 0, 0, 0, 0, 0, 4, 0, 0)
inp = bytes(8) + bytes(range(1, 49)) + bytes(8)
hvr = struct.pack("<I", 1 | (0 << 8) | (3846 << 16))
write_ktest(os.path.join(out, "test000004.ktest"),
            [("vp_input", inp), ("vp_win", win), ("vp_hvr", hvr), ("vp_hv_3846_0_0", bytes(4)), ("vp_rec", rec),
             ("vp_cut", b"\0"), ("vp_ret", ret)])
os.environ["VP_SINK_OBJECT"] = "1"
try:
    txt = engine.unexplained_detail(out, "test000004", 48, {}, None)
finally:
    os.environ.pop("VP_SINK_OBJECT", None)
    if saved is not None:
        os.environ["VP_SINK_OBJECT"] = saved
check("the detail names the witness and its input", txt.startswith("; witness test000004: input " + bytes(range(1, 49)).hex()), txt)
check("it names both returns at the recorded width",
      "the vulnerable version returned 0x0 and the candidate 0xffffffffffffffff (8-byte return)" in txt, txt)
check("it says which version ran a changed block", "a changed block ran in the candidate only" in txt, txt)
check("it carries the record's comparison bits", "return differs, memory effects agree" in txt, txt)
check("it names the havoc value, its key and its reader",
      "havoc values vp_hv_3846_0_0 = 00000000 (callee 3846 read by the vulnerable version)" in txt, txt)
txt2 = engine.unexplained_detail(out, "test000004", 48, {}, ["shim_memcmp"] * 3847)
check("a known key is named by its callee", "(shim_memcmp read by the vulnerable version)" in txt2, txt2)
write_ktest(os.path.join(out, "test000005.ktest"), [("vp_input", inp), ("vp_rec", rec)])
txt3 = engine.unexplained_detail(out, "test000005", 48)
check("a run without vp_ret says so instead of guessing", "the two returns were not recorded by this run" in txt3, txt3)
check("a missing witness file gives an empty detail", engine.unexplained_detail(out, "test000099", 48) == "")
src_run = open(os.path.join(SRC, "differential_analysis", "run.py")).read()
check("run.py appends the detail to MEASUREMENT_INCONSISTENT",
      'v.signal == "MEASUREMENT_INCONSISTENT" and v.witness' in src_run and "engine.unexplained_detail(out, v.witness, N" in src_run)
src_eng = open(os.path.join(SRC, "common", "engine.py")).read()
check("the engine keeps each path's vp_ret in its notes", 'notes.setdefault("ret", {})[stem] = rr' in src_eng)

print("[4] the strict comparison of aligned blocks")
HEAD = "define i32 @f(i32 %0) {\nentry:\n  %1 = alloca i32\n  store i32 %0, i32* %1\n  %2 = load i32, i32* %1\n  %3 = icmp sgt i32 %2, 4\n"
TAIL = "5:\n  br label %11\n7:\n  br label %11\n9:\n  store i32 1, i32* %1\n  br label %11\n11:\n  %12 = phi i32 [ 1, %5 ], [ 2, %7 ], [ 3, %9 ]\n  ret i32 %12\n}\n"
vul = HEAD + "  br i1 %3, label %5, label %7\n" + TAIL
same = HEAD + "  br i1 %3, label %5, label %7\n" + TAIL
retarget = HEAD + "  br i1 %3, label %5, label %9\n" + TAIL
to_new = HEAD + "  br i1 %3, label %5, label %13\n" + TAIL[:-2] + "13:\n  br label %11\n}\n"
dv = rd.region(vul, same, "f")
check("identical modules: every block aligned, nothing to report", len(dv.R_v) == 0 and len(dv.R_p) == 0
      and rd.aligned_differences(vul, same, "f", dv) == [])
dr = rd.region(vul, retarget, "f")
# Region() probes the pair the bisimulation names; the bisimulation itself is checked on the alignment alone
_al = rd._lcs_align(rd.blocks_of_ll(vul, "f"), rd.blocks_of_ll(retarget, "f"))
ad = rd.aligned_differences(vul, retarget, "f", rd.RegionDiff(fn="f", R_v=[], R_p=[], matched=_al, set_diff_added=0))
check("a branch retargeted to another aligned block is probed at the pair",
      [b.label for b in dr.R_v] == ["7"] and [b.label for b in dr.R_p] == ["9"]
      and rd.aligned_differences(vul, retarget, "f", dr) == [], ([b.label for b in dr.R_v], [b.label for b in dr.R_p]))
check("the bisimulation from the entry names the pair the retargeted edge reaches (a block of another shape)",
      len(ad) == 1 and ad[0]["kind"] == "branch target" and (ad[0]["vul_label"], ad[0]["cnd_label"]) == ("7", "9"), ad)
dn = rd.region(vul, to_new, "f")
check("a branch retargeted to a new block is probed there (R_p holds it) and not reported",
      len(dn.R_p) == 1 and rd.aligned_differences(vul, to_new, "f", dn) == [], (len(dn.R_p),))
# a retarget behind a probed block is covered; two shape-equal blocks paired inconsistently by the alignment are not a
# difference (the successors are followed by shape, not by the alignment's index)
dup_v = HEAD + "  br i1 %3, label %5, label %7\n5:\n  br label %11\n7:\n  br label %11\n9:\n  br label %11\n11:\n  ret i32 0\n}\n"
dup_p = HEAD + "  br i1 %3, label %7, label %9\n5:\n  br label %11\n7:\n  br label %11\n9:\n  br label %11\n11:\n  ret i32 0\n}\n"
dd = rd.region(dup_v, dup_p, "f")
check("a retarget among blocks of one shape and one successor is no difference (the code behind is the same)",
      rd.aligned_differences(dup_v, dup_p, "f", dd) == [], rd.aligned_differences(dup_v, dup_p, "f", dd))
# the candidate declares a local the vulnerable version does not: the entry block's allocas are no difference
loc_p = HEAD.replace("  %1 = alloca i32\n", "  %1 = alloca i32\n  %13 = alloca i64\n") + "  br i1 %3, label %5, label %7\n" + TAIL
dl = rd.region(vul, loc_p, "f")
check("an added local's alloca in the entry block is no difference", rd.aligned_differences(vul, loc_p, "f", dl) == [])
txt = rd.unprobed_note("f", ad)
check("the note names the candidate's block, where the vulnerable version is instead, and that they differ",
      "block %9 of f" in txt and "reaches block %7" in txt and "the two differ" in txt, txt)
none = rd.unprobed_note("f", [])
check("with nothing unprobed the note says so and where the difference must then lie",
      none.startswith("unprobed blocks of f: none differ") and "pre-state or the environment" in none, none)
check("the note is a transcript line beside MEASUREMENT_INCONSISTENT, never a refusal",
      "_rd.unprobed_note(target.function, info.get(\"unprobed\") or [])" in src_run and "PROBES_INCOMPLETE" not in src_run
      and "PROBES_INCOMPLETE" not in open(os.path.join(SRC, "common", "signals.py")).read())
check("build_diff computes the unprobed pairs on the diff it probes",
      "unprobed = rd.aligned_differences(vul_ll, cnd_ll, target.function, diff)" in src_eng and src_eng.count('"unprobed": list(unprobed)') == 2)
nat = open(os.path.join(SRC, "runtime", "vp_native_klee.c")).read()
check("the native twin knows the carrier", '"vp_ret", 0};' in nat)

shutil.rmtree(d, ignore_errors=True)
print("\nFAILED: " + str(fails) if fails else "\nALL TESTS PASSED")
sys.exit(1 if fails else 0)
