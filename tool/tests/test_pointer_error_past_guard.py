#!/usr/bin/env python3
"""A KLEE pointer error at the target object plus an offset read from the domain, past the guard page, is
bounded by the tool at the guard page (ea_buf + (uint32_t)(4 + val_off), val_off big-endian), on a
harness the domain agent's plan produced. The C check needs a compiler. Ends with ALL TESTS PASSED."""
import json, os, shutil, subprocess, sys, tempfile, types
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import widen as WD                                                                # noqa: E402
import loop as LOOP                                                               # noqa: E402
import harness_check as HC                                                        # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


# a KLEE pointer error as printed; the allocation is 8 + 439 + 8 and ea_buf is at 160 of the object
SINK, RZ, N, EXTENT = (22186306326528, 22186306326983), 8, 8, 439
BE = ("(Add w32 (Add w32 (Add w32 (Shl w32 (ZExt w32 (Read w8 11 vp_input)) 0) (Shl w32 (ZExt w32 (Read w8 10 "
      "vp_input)) 8)) (Shl w32 (ZExt w32 (Read w8 9 vp_input)) 16)) (Shl w32 (ZExt w32 (Read w8 8 vp_input)) 24))")
def err(expr, example=22190601293987, base=22186306326696):
    return ("Error: memory error: out of bound pointer\nFile: shim.h\nLine: 123\nStack:\n\t#0 shim_memcpy\nInfo:\n"
            f"\taddress: (Add w64 {base} {expr})\n\texample: {example}\n\trange: [22190601293285, 22190601293991]\n")
ERR = err(f"(ZExt w64 (Add w32 4 {BE}))")
POC = bytes.fromhex("0000000affffffff")

r = WD.offset_rule(ERR, SINK, EXTENT, RZ, N, POC)
check("the big-endian offset gives a rule", bool(r), str(r))
check("it reads domain bytes 0 to 3", r and r["bytes"] == [0, 1, 2, 3], str(r))
check("the base is 160 into the object and the limit is extent + window - 160",
      r and r["at"] == 160 and r["limit"] == 439 + WD.GUARD_WINDOW - 160, str(r))
check("the object's extent is read from the allocation where no carve gives it",
      (WD.offset_rule(ERR, SINK, 0, RZ, N, POC) or {}).get("limit") == r["limit"])

cc = shutil.which("clang-14") or shutil.which("clang") or shutil.which("gcc") or shutil.which("cc")
check("a C compiler is at hand", bool(cc))
if cc and r:
    tmp = tempfile.mkdtemp(prefix="vp_pointer_error_past_guard_")
    src = os.path.join(tmp, "t.c")
    with open(src, "w") as fh:
        fh.write('#include <stdint.h>\n#include <stdio.h>\n#include <stdlib.h>\nint main(int c, char **v) {\n'
                 '    unsigned char vp_in[8];\n    for (int i = 0; i < 8; i++) vp_in[i] = (unsigned char)strtoul(v[1 + i], 0, 16);\n'
                 f'    printf("%d\\n", (int)({r["assume"]}));\n    return 0;\n}}\n')
    ok = subprocess.run([cc, "-Wall", "-Werror", "-o", os.path.join(tmp, "t"), src], capture_output=True, text=True)
    check("the assume compiles as C", ok.returncode == 0, ok.stderr[:300])
    def native(b):
        return subprocess.run([os.path.join(tmp, "t")] + ["%02x" % x for x in b], capture_output=True,
                              text=True).stdout.strip()
    for name, b, want in (("the PoC (val_off 10)", POC, "1"),
                          ("val_off at the last admitted value", (r["limit"] - 5).to_bytes(4, "big") + bytes(4), "1"),
                          ("val_off one past it", (r["limit"] - 4).to_bytes(4, "big") + bytes(4), "0"),
                          ("KLEE's witness (val_off 0xfffffd3b)", bytes.fromhex("fffffd3b00000000"), "0"),
                          ("val_off 0xfffffffc, where 4 + val_off wraps to 0", bytes.fromhex("fffffffc00000000"), "1")):
        check(f"in C, {name} gives {want}", native(b) == want, native(b))
    shutil.rmtree(tmp, ignore_errors=True)

check("a PoC the bound would exclude gives no rule",
      WD.offset_rule(ERR, SINK, EXTENT, RZ, N, bytes.fromhex("fffffd3b00000000")) is None)
check("an access the guard page already holds gives no rule",
      WD.offset_rule(err(f"(ZExt w64 (Add w32 4 {BE}))", example=SINK[0] + RZ + 439 + 100), SINK, EXTENT, RZ, N, POC) is None)
check("a base outside the target object gives no rule",
      WD.offset_rule(err(f"(ZExt w64 (Add w32 4 {BE}))", base=SINK[1] + 4096), SINK, EXTENT, RZ, N, POC) is None)
check("a signed extension is refused",
      WD.offset_rule(err("(SExt w64 (ReadLSB w32 8 vp_input))"), SINK, EXTENT, RZ, N, POC) is None)
check("a byte outside the domain is refused",
      WD.offset_rule(err("(ZExt w64 (ReadLSB w32 3 vp_input))"), SINK, EXTENT, RZ, N, POC) is None
      and WD.offset_rule(err("(ZExt w64 (ReadLSB w32 14 vp_input))"), SINK, EXTENT, RZ, N, POC) is None)
check("another array is refused",
      WD.offset_rule(err("(ZExt w64 (ReadLSB w32 8 vp_sink))"), SINK, EXTENT, RZ, N, POC) is None)
check("no sink span gives no rule", WD.offset_rule(ERR, None, EXTENT, RZ, N, POC) is None)
check("text with no address gives no rule", WD.offset_rule("Error: abort\n", SINK, EXTENT, RZ, N, POC) is None)
le = WD.offset_rule(err("(Mul w64 4 (ZExt w64 N0:(ReadLSB w32 8 vp_input)))"), SINK, EXTENT, RZ, N, bytes(8))
check("a little-endian read under a stride, with a label, gives a rule",
      bool(le) and le["bytes"] == [0, 1, 2, 3] and "<< 24" in le["assume"] and "* (uint64_t)" in le["assume"], str(le))
check("an unclosed expression does not parse", WD._kexpr("(Add w64 1 (ZExt w64") is None)

HARNESS = ("#include <stdint.h>\nint F(unsigned char *p);\nvoid vp_harness_call(void) {\n"
           "    unsigned char *vp_obj = (unsigned char *)vp_sink_object();\n"
           "    unsigned char *vp_in = (unsigned char *)vp_input();\n"
           "    vp_obj[166] = vp_in[0];\n    F(vp_obj);\n}\n")
new = WD.with_rules(HARNESS, [r])
lines = new.split("\n")
i = next(k for k, l in enumerate(lines) if "vp_in =" in l)
check("the assume follows the vp_in line and names its rule",
      lines[i + 1].startswith("    klee_assume(") and f"/* vp_domain_rule: {WD.OFFSET_RULE} */" in lines[i + 1], lines[i + 1])
check("the rest of the harness is unchanged", "\n".join(lines[:i + 1] + lines[i + 2:]) == HARNESS)
check("the domain lock passes when the draft carries the same rule", HC.locked_check(new, new, "F") == [],
      str(HC.locked_check(new, new, "F"))[:300])
check("and still refuses the assume where only the agent's harness has it",
      any("klee_assume" in x for x in HC.locked_check(HARNESS, new, "F")))
try:
    WD.with_rules("int main(void) { return 0; }\n", [r]); raised = False
except RuntimeError:
    raised = True
check("a harness with no vp_in is refused", raised)

# offset_rules reads one round's VAL record and KLEE's errors
rd = tempfile.mkdtemp(prefix="vp_pointer_error_past_guard_rd_")
ko = os.path.join(rd, "spec", "kleeout"); os.makedirs(ko)
open(os.path.join(ko, "stderr.txt"), "w").write(f"KLEE: output\nvp_sink_object:{SINK[0]}\nvp_sink_object_end:{SINK[1]}\n")
for stem in ("test000002", "test000003", "test000007"):
    open(os.path.join(ko, stem + ".ptr.err"), "w").write(ERR)
got = lambda m, ok=False, ex=False: {"M": m, "faulted": True, "at_object": False, "line": 674, "excluded": ex}
json.dump({"replayed": 4, "confirmed": 1, "inputs": [
    {"ktest": "test000001", "ok": True, "got": got(True)},
    {"ktest": "test000002", "ok": False, "got": got(False)},
    {"ktest": "test000003", "ok": False, "got": got(False)},
    {"ktest": "test000007", "ok": False, "got": got(True)},
    {"ktest": "test000009", "ok": False, "got": got(False)}]}, open(os.path.join(rd, "loop_val.json"), "w"))
rs = WD.offset_rules(rd, EXTENT, RZ, N, POC)
check("one rule for the two unconfirmed inputs with the same offset", len(rs) == 1 and rs[0]["ktest"] == "test000002", str(rs))
check("a round with no VAL record gives no rule", WD.offset_rules(os.path.join(rd, "none"), EXTENT, RZ, N, POC) == [])

# the proposer's tool round
import synthesize as S                                                            # noqa: E402
root = tempfile.mkdtemp(prefix="vp_pointer_error_past_guard_root_")
shutil.copytree(rd, os.path.join(root, "round4"))
P = object.__new__(S.CarveProposer)
P.target, P.last, P.g_draft, P.g_poc = types.SimpleNamespace(name="t"), HARNESS, HARNESS.replace("vp_obj[166]", "vp_obj[166] /* draft */"), POC
P.g_dir, P.g_log, P.g_prev = os.path.join(root, "agent_edit"), [], HARNESS
os.makedirs(P.g_dir)
P.g_admit = {"round": 4, "dir": "x", "checks": {}}
P.loop = types.SimpleNamespace(edits={4: [{"kind": "widen", "at": "a"}]}, locs={4: ["a"]})
wd = os.path.join(root, "agent"); os.makedirs(wd)
out = P.offset_bound(4, N, wd)
check("the tool round returns the harness", out == os.path.join(wd, "harness_agent.c") and os.path.exists(out), str(out))
if out:
    text = open(out).read()
    check("with the assume", text == WD.with_rules(HARNESS, rs))
    check("the draft carries it too", open(os.path.join(P.g_dir, "harness_draft.c")).read() == P.g_draft
          and WD.OFFSET_RULE in P.g_draft and "/* draft */" in P.g_draft)
    check("the lock passes on the pair", HC.locked_check(P.g_draft, P.last, "F") == [])
    check("the admit record moves to the new round", P.g_admit["round"] == 5 and P.g_admit["dir"] == "x")
    check("the loop record keeps the agent's edits and adds the bound",
          [e["kind"] for e in P.loop.edits[5]] == ["widen", "offset bound"] and P.loop.locs[5] == ["a"])
    check("the round is logged with no tool calls", P.g_log[-1]["round"] == 5 and P.g_log[-1]["tool_calls"] is None)
    check("the same failure again adds nothing", P.offset_bound(4, N, wd) is None)
P.last = None
shutil.rmtree(root, ignore_errors=True); shutil.rmtree(rd, ignore_errors=True)

v = {"replayed": 2, "confirmed": 1, "capped": False, "want": {}, "by": "y", "inputs": [
    {"ktest": "test000002", "ok": False, "got": got(False),
     "klee": {"error": "out of bound pointer", "at": "shim.h:123", "function": "shim_memcpy",
              "address_reads": [["vp_input", 8, 8], ["vp_input", 9, 9]]}}]}
try:
    txt = LOOP.val_text(v)
except Exception as e:
    txt = f"{type(e).__name__}: {e}"
check("VAL's detail names the unbounded offset", "nothing bounds that offset to the object" in txt, txt[:300])
check("and no longer asks the agent for an assume", "klee_assume" not in txt, txt[:300])

print("ALL TESTS PASSED" if not fails else f"{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
