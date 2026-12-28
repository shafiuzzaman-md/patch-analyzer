#!/usr/bin/env python3
"""The bytes F's replayed calls hand back by value are deciding bytes a plan and the probe can vary.

  an integer a replayed call returned ("rv:callee:seq") and the bytes it wrote through an
  argument ("ww:callee:seq:k") are pseudo-regions of the carve (Carve.outs); a pointer-like
  result, a write relocated into a carved region and a block's pointer word are not
  the replay keeps them in writable arrays where a plan's parts name them, so the harness's
  setup deals input bytes into them (natively checked: vp_rr_ret and vp_rr_out hand back what
  the setup wrote, the other calls their recorded bytes)
  the probe varies the replay's blocks and outputs and a window of a large region where an
  argument points into it, never the PoC's own value, and records how far each clean run got
  after an all-crashing round with no byte both failing M and returning cleanly, the probe
  takes the bytes on which only the PoC's value fails M, furthest-reaching first, never an
  integer that sizes an allocation; a failed round over probed bytes moves to the next ones

Host only (cc). Ends with ALL TESTS PASSED.
"""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import synthesize, materialize, contract  # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name)
    if not ok:
        fails.append(f"{name}: {detail}")


def le(v, n=8):
    return v.to_bytes(n, "little").hex()


regions = [{"id": 0, "base_addr": "4096", "size": 16, "role": "target", "bytes_inline": "00" * 16,
            "pointers": [{"off": 8, "to_region": 1, "to_off": 4600}]},
           {"id": 1, "base_addr": "65536", "size": 5000, "role": "arg", "bytes_inline": "11" * 5000}]
records = {
    "lex": [{"seq": 0, "line": 3, "ret": le(0x7d2, 4), "writes": []},
            {"seq": 1, "line": 3, "ret": le(0x7d2, 4), "writes": []}],
    "rd": [{"seq": 0, "line": 5, "ret": le(0, 4),
            "writes": [{"arg": 1, "off": 0, "hex": "0100000004000000"},
                       {"arg": 2, "off": 0, "hex": le(4096 + 4)}]}],
    "mk": [{"seq": 0, "line": 7, "ret": le(0x606000001000), "writes": [],
            "block": {"size": 6, "hex": "616263646500"}}],
    "gp": [{"seq": 0, "line": 9, "ret": le(0x7ffd12345678), "writes": []}],
    "gb": [{"seq": 0, "line": 11, "ret": le(0), "writes": [{"arg": 0, "off": 0, "hex": le(0x9000)}],
            "blocks": [{"arg": 0, "off": 0, "size": 4, "hex": "01020304"}]}]}
cv = materialize.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": 0,
                        "pointer_bytes": 8, "crash": {"line": 1},
                        "args": [{"index": 0, "kind": "ptr", "to_region": 1, "to_off": 4500}],
                        "regions": regions, "calls": {"records": records}}, "/nonexistent")

print("[the outputs of replayed calls]")
check("an integer result and bytes written through an argument are outputs",
      {"rv:lex:0", "rv:lex:1", "rv:rd:0", "ww:rd:0:0"} <= set(cv.outs), sorted(cv.outs))
check("a pointer-like result, a write relocated into a region and a block's pointer word are not",
      not {"rv:gp:0", "ww:rd:0:1", "ww:gb:0:0", "rv:mk:0"} & set(cv.outs), sorted(cv.outs))
check("an output's bytes and size are its recorded ones",
      cv.region_bytes("ww:rd:0:0") == bytes.fromhex("0100000004000000") and cv.size("rv:lex:1") == 4)
check("two 32-bit counts side by side are not an address; a heap address is",
      not materialize._pointer_like(bytes.fromhex("0100000004000000"))
      and materialize._pointer_like(bytes.fromhex(le(0x606000001000))))

print("[the replay hands back what the setup wrote]")
defs, _regs, names = materialize.replay_runtime(cv, writable={"rv:lex:1", "ww:rd:0:0"})
text = "\n".join(defs)
v_lex, o_rd = materialize._out_var(cv, "rv:lex:1", names), materialize._out_var(cv, "ww:rd:0:0", names)
check("the writable outputs are non-const arrays", ("static unsigned char %s[]" % v_lex) in text
      and ("static unsigned char %s[]" % o_rd) in text, text[:400])
cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
if cc:
    d = tempfile.mkdtemp(prefix="vp_rrout_")
    c_lex, c_rd = names.index("lex"), names.index("rd")
    prog = ("#include <string.h>\n#include <stdlib.h>\n#include <stdio.h>\n" + text + "\n"
            "int main(void) {\n"
            "  %s[0] = 0x05; %s[4] = 0x09;\n"
            "  unsigned char buf[8] = {0}; unsigned char err[8] = {0};\n"
            "  vp_rr_out(%d, 1, buf); vp_rr_out(%d, 2, err); (void)vp_rr_ret(%d);\n"
            "  unsigned long long a = vp_rr_ret(%d), b = vp_rr_ret(%d);\n"
            "  printf(\"%%llx %%llx %%d %%d %%d\\n\", a, b, buf[0], buf[4], err[0]);\n"
            "  return 0; }\n") % (v_lex, o_rd, c_rd, c_rd, c_rd, c_lex, c_lex)
    open(os.path.join(d, "t.c"), "w").write(prog)
    r = subprocess.run([cc, "-w", "-o", os.path.join(d, "t"), os.path.join(d, "t.c")],
                       capture_output=True, text=True)
    out = subprocess.run([os.path.join(d, "t")], capture_output=True, text=True).stdout.split() \
        if r.returncode == 0 else r.stderr[-300:]
    # call 0 of lex keeps its recorded 0x7d2, call 1 returns the written 0x705; rd's bytes
    # through arg 1 are the written ones; the write relocated into a region is no output
    # (vp_rr_reg is null here, so its relocated pointer's low byte is 4)
    check("vp_rr_ret: the recorded result, then the written one", out[:2] == ["7d2", "705"], out)
    check("vp_rr_out: the written bytes through the argument", out[2:4] == ["1", "9"], out)
    pass                                        # the work stays (nothing is deleted)
else:
    print("  skip: no C compiler")

print("[the harness deals input bytes into the outputs]")
plan = {"layout": "OWN", "n": 2, "assume": None, "rz": 8, "callee_returns": {},
        "parts": [{"kind": "region", "region": "rv:lex:1", "off": 0},
                  {"kind": "region", "region": "ww:rd:0:0", "off": 4}], "poc": [0xd2, 4],
        "decide_region": "rv:lex:1", "decide_off": 0, "decide_len": 0, "reason": "t"}
h = materialize.emit_harness(cv, plan, "", {"ret": "int", "params": [["char *", "p"]]})
check("input byte k goes into the k-th output's array",
      ("%s[0] = vp_in[0];" % v_lex) in h and ("%s[4] = vp_in[1];" % o_rd) in h, h[-1500:])

print("[the probe's locations]")
locs = synthesize.probe_locations(cv)
check("the blocks and the outputs of the replay are probed", ("rr:mk:0", 0) in locs and ("rv:lex:1", 3) in locs
      and ("ww:rd:0:0", 0) in locs, locs[-40:])
check("a region above the cap: a window from where an argument or a pointer word points into it",
      (1, 4500) in locs and (1, 4600 + synthesize.PROBE_WINDOW - 1) in locs and (1, 4499) not in locs
      and (1, 4600 + synthesize.PROBE_WINDOW) not in locs and (1, 0) not in locs, [l for l in locs if l[0] == 1][:3])
check("the order: carved regions first, then the replay's by callee and call",
      locs.index((0, 0)) < locs.index((1, 4500)) < locs.index(("rr:mk:0", 0)) < locs.index(("rv:lex:0", 0))
      < locs.index(("rv:lex:1", 0)) < locs.index(("rv:rd:0", 0)))

print("[the probe's runs]")
fed = {}


def fake_build(target, hpath, S, work):
    fed["harness"] = open(hpath).read()
    return "bin", None


def fake_lines(binary, lines, work, full=False):
    # F: M fails only on the PoC's value of ("rv:lex:1", 0) (clean runs: 40 checked accesses) and
    # of ("rr:mk:0", 0) (7 accesses); byte (0, 3) returns cleanly on 0x20 and fails M otherwise
    ix = {l: k for k, l in enumerate(locs)}
    fed["lines"] = list(lines)
    for ln in lines:
        b = bytes.fromhex(ln)
        if b[ix[("rv:lex:1", 0)]] != 0xd2:
            yield contract.FullRec(0, 0, 0, 0, -1, 0, [], 0, 40)
        elif b[ix[("rr:mk:0", 0)]] != 0x61:
            yield contract.FullRec(0, 0, 0, 0, -1, 0, [], 0, 7)
        elif b[ix[(0, 3)]] == 0x20:
            yield contract.FullRec(0, 0, 0, 0, -1, 0, [], 0, 3)
        else:
            yield contract.FullRec(1, 1, 0, 0, 16, 1, [], 1, 50)


saved = contract._build_replay_sink, contract._replay_lines
contract._build_replay_sink, contract._replay_lines = fake_build, fake_lines
try:
    w = tempfile.mkdtemp(prefix="vp_probe_")
    sc = synthesize.probe_bytes(None, cv, "", {"ret": "int", "params": [["char *", "p"]]}, w)
finally:
    contract._build_replay_sink, contract._replay_lines = saved
check("the PoC's own value is never among the varied values",
      fed["lines"][0] not in fed["lines"][1:], [k for k, l in enumerate(fed["lines"]) if l == fed["lines"][0]][:5])
check("a byte some values of which fail M and others not: score, clean values, reach",
      sc.get((0, 3))[:3] == (1, 1, 3) and sc.get(("rv:lex:1", 0))[:3] == (0, 16, 40)
      and sc.get(("rr:mk:0", 0))[:3] == (0, 16, 7),
      {k: v for k, v in sc.items() if v[1]})

print("[the probe's pick]")
cp = synthesize.CarveProposer.__new__(synthesize.CarveProposer)
cp.avoid, cp.last_plan, cp.alloc_sized = set(), {"n": 1, "decide_region": 0, "decide_off": 0}, []
cp.probe_scores = {k: v for k, v in sc.items() if k != (0, 3)}
p = cp.probed(cv, None, 2, "", "/nonexistent")
check("no byte both fails M and returns cleanly: the PoC-only bytes, furthest-reaching first",
      p is not None and [(x["region"], x["off"]) for x in p["parts"]] == [("rv:lex:1", 0), ("rr:mk:0", 0)]
      and p["poc"] == [0xd2, 0x61] and p.get("probed"), p)
cp.probe_scores = dict(sc)
p = cp.probed(cv, None, 1, "", "/nonexistent")
check("a byte that fails M on some probe values and not on others comes first",
      [(x["region"], x["off"]) for x in p["parts"]] == [(0, 3)], p)
cp.probe_scores = {(0, 3): (1, 1, 3, 0), ("rv:lex:1", 0): (5, 5, 40, 0), (1, 4500): (6, 6, 9, 0)}
check("a byte of a carved region within the cap comes before a window's or the replay's, as before",
      [(x["region"], x["off"]) for x in cp.probed(cv, None, 2, "", "/x")["parts"]] == [(0, 3)])
cp.probe_scores = {("rv:lex:1", 0): (5, 5, 40, 0), (1, 4500): (6, 6, 9, 0)}
check("then the best of the windows and the replay's",
      [(x["region"], x["off"]) for x in cp.probed(cv, None, 1, "", "/x")["parts"]] == [(1, 4500)])
cp.probe_scores = dict(sc)
cp.alloc_sized = [[0, 0, 8]]
check("never the bytes of an integer that sizes an allocation",
      [(x["region"], x["off"]) for x in cp.probed(cv, None, 1, "", "/x")["parts"]] == [("rv:lex:1", 0)])
cp.last_plan = p
nxt = cp.next_probed("NO_VIOLATION", cv, 1, "", "/x")
check("a failed round over probed bytes: those are spent and the next ones are taken",
      nxt is not None and (0, 3) in cp.avoid and [(x["region"], x["off"]) for x in nxt["parts"]] == [("rv:lex:1", 0)],
      nxt)
cp.last_plan = {"n": 1, "decide_region": 0, "decide_off": 5}
check("after a plan the probe did not make, the analysis's plan comes first",
      cp.next_probed("DOMAIN_ALL_CRASHING", cv, 1, "", "/x") is None)

print("FAILURES" if fails else "ALL TESTS PASSED")
for f in fails:
    print(" -", f)
sys.exit(1 if fails else 0)
