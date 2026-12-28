#!/usr/bin/env python3
"""test_contract_vulnerable_paths.py -- the contract carries its vulnerable paths one by one, by reference, with their own coverage.

The staged differential analysis needs per path: the condition, a witness, whether M failed, and the blocks it ran.

The conditions go in by reference, because inline texts can run to megabytes.
Blocks are None where the path recorded none, never zero, because an error path's witness file carries the input
alone and zero would read as "ran no blocks". And nothing is counted here, because the model counter needs its own
interpreter and 600 s a path by default.

1. a path's own coverage survives: classify.Path carries it, appended last with a default so the other
   constructors and the positional constructions keep working.
2. the engine records each path's own bitmap beside the OR it already kept.
3. the partition carries the stem, whether M failed, a witness, the condition by reference, and the blocks.
4. blocks are the indices the bitmap sets, and None where there is no bitmap.
5. the cap is honoured and what it dropped is counted, so a capped partition says it is capped.
6. a violating path the partition did not reach is named, never left to be inferred.
7. the contract carries it, and a failure to build it does not fail the contract.
Ends with ALL TESTS PASSED.
"""
import inspect, os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import classify, contract as CT, engine                                        # noqa: E402
fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

print("[1. a path carries its own coverage]")
p = classify.Path(hit=True, viol_v=True, viol_p=False, eq=False, ktest="test000001", cov="0300")
check("the field is there", p.cov == "0300", p)
check("it defaults to empty", classify.Path(hit=True, viol_v=True, viol_p=False, eq=False, ktest="t").cov == "")
check("a positional construction still works, so it was appended last",
      classify.Path(1, 1, 1, 0, ktest="t").cov == "")
import dataclasses                                                            # noqa: E402
check("dataclasses.replace still works", dataclasses.replace(p, hv=(1, 2, 3)).cov == "0300")
check("the comment says why the per-path bitmap is needed",
      "staged analysis" in inspect.getsource(classify.Path), inspect.getsource(classify.Path)[-400:])

print("[2. the engine keeps it beside the OR]")
esrc = inspect.getsource(engine)
check("the path's own bitmap is taken", 'path_cov = bytes(b).hex()' in esrc,
      [l.strip() for l in esrc.splitlines() if "path_cov" in l][:3])
check("the OR it already kept is untouched",
      'notes["cov"] = bytes(x | y for x, y in' in esrc, "absent")
check("and the path is built with it", "ktest=stem, cov=path_cov" in esrc,
      [l.strip() for l in esrc.splitlines() if "cov=path_cov" in l])

print("[3. the partition's entries]")
out = tempfile.mkdtemp()
for stem, size in (("test000001", 120), ("test000002", 4000)):
    open(os.path.join(out, stem + ".smt2"), "w").write("x" * size)
P1 = classify.Path(hit=True, viol_v=True, viol_p=False, eq=False, ktest="test000001", cov="0300")
P2 = classify.Path(hit=False, viol_v=False, viol_p=False, eq=True, ktest="test000002", cov="")
part = CT.path_partition(out, [P1, P2], [P1], {}, 4)
check("one entry per path", part["kept"] == 2 and part["n"] == 2, part)
r1 = part["paths"][0]
check("the stem is carried", r1["stem"] == "test000001", r1)
check("whether M failed is carried", r1["violated"] is True and part["paths"][1]["violated"] is False, part["paths"])
check("the condition is a reference, not text",
      r1["condition"] == {"file": "test000001.smt2", "bytes": 120} and "text" not in r1, r1)
check("and the other's size is its own", part["paths"][1]["condition"]["bytes"] == 4000, part["paths"][1])
check("no SMT-LIB text is inlined anywhere",
      not any("assert" in str(v) for row in part["paths"] for v in row.values()), part["paths"])
check("hit and eq are carried, which is what the staged tiers read",
      {"hit", "eq"} <= set(r1), sorted(r1))

print("[4. blocks]")
# the runtime sets bit id&7 of byte id>>3 (runtime/vp_probes.c), so hex "0300" is byte 0 = 0x03 = blocks 0, 1
check("the bitmap becomes block indices, byte 0 first", r1["blocks"] == [0, 1], r1["blocks"])
check("and the second byte's bits are blocks 8 and up", CT._blocks_of("0003") == [8, 9], CT._blocks_of("0003"))
check("which is the convention the runtime writes and the contract's own popcount reads",
      sum(len(CT._blocks_of(h) or []) for h in ("0300", "0003")) == 4)
check("a path with no bitmap has None, not an empty list", part["paths"][1]["blocks"] is None,
      part["paths"][1]["blocks"])
check("and that difference is counted", part["with_blocks"] == 1, part)
check("a malformed bitmap is None rather than an error", CT._blocks_of("zz") is None)
check("an empty one is None", CT._blocks_of("") is None)
check("bit zero is block zero", CT._blocks_of("01") == [0], CT._blocks_of("01"))

print("[5. the cap]")
many = [classify.Path(hit=True, viol_v=False, viol_p=False, eq=True, ktest="t%06d" % i) for i in range(10)]
cp = CT.path_partition(out, many, [], {}, 4, cap=3)
check("it keeps no more than the cap", cp["kept"] == 3, cp)
check("counts what it dropped", cp["dropped"] == 7, cp)
check("reports the total it saw", cp["n"] == 10, cp)
check("says it is not complete", cp["complete"] is False, cp)
check("and names the cap it used", cp["cap"] == 3, cp)
check("an uncapped, fully readable partition says complete", part["complete"] is True, part)
check("the cap is settable", "VP_PARTITION_CAP" in inspect.getsource(CT)[:4000]
      or "VP_PARTITION_CAP" in inspect.getsource(CT), "absent")

print("[6. a violating path the partition did not reach]")
V = classify.Path(hit=True, viol_v=True, viol_p=False, eq=False, ktest="t000099")
cp2 = CT.path_partition(out, many, [V], {}, 4, cap=3)
check("it is named", cp2["violating_not_kept"] == ["t000099"], cp2["violating_not_kept"])
check("and when every violating path is kept the list is empty",
      part["violating_not_kept"] == [], part["violating_not_kept"])
check("the violating count is of the entries kept", part["violating"] == 1, part)

print("[7. the contract carries it]")
csrc = inspect.getsource(CT._contract)
check("it is built at the end of the contract", 'c["path_partition"] = path_partition(out, paths, viol, notes, N)'
      in csrc, csrc[-600:])
check("after spec_split, which it does not extend", csrc.index('c["spec_split"]') < csrc.index('c["path_partition"]'))
check("a failure to build it is recorded, not raised", 'c["path_partition"] = {"error"' in csrc, csrc[-400:])
check("no counting is attempted here",
      "count" not in inspect.getsource(CT.path_partition).lower().replace("counted", "").replace("counts", "")
      .replace("count is", "").replace("counting", "").replace("counter", ""),
      [l.strip() for l in inspect.getsource(CT.path_partition).splitlines() if "count" in l.lower()][:3])
check("no path condition is read into memory",
      "read_text" not in inspect.getsource(CT.path_partition), inspect.getsource(CT.path_partition)[:200])
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
