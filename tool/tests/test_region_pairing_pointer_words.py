#!/usr/bin/env python3
"""A region the capture named in one run only pairs by the pointer words that reach it.

1. Named in the vulnerable run only, pointed at by the same word in both: aligned, with a note.
2. Named in the candidate's run only: aligned alike.
3. Two different names: refused.
4. Named in one run only and pointed at from another word: refused.
5. Named in one run only and no pointer word points at it: refused.
6. Equal names: aligned with no note.

Ends with ALL TESTS PASSED.
"""
import json, os, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
TMP = tempfile.mkdtemp(prefix="vp_test_region_pairing_pointer_words_")
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
import materialize, own_harness as OH                                   # noqa: E402

fails = []
A0, A1, A2 = 0x602000000010, 0x603000000020, 0x604000000040


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:900]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


def word(v):
    return int(v).to_bytes(8, "little").hex()


def region(rid, role, base, hexb, name, pointers=()):
    n = len(hexb) // 2
    return {"id": rid, "role": role, "base_addr": str(base), "size": n, "alloc_size": n, "alloc_kind": "heap",
            "ownership": True, "shadow_span": n, "truncated": False, "global_name": name, "read_only": False,
            "bytes_inline": hexb, "bytes_file": None, "unresolved_pointers": [], "functions": [],
            "pointers": [{"off": o, "to_region": r, "to_off": t} for o, r, t in pointers]}


def carve(name2, at=8, linked=True):
    """F(c): c (region 1, 32 bytes) holds a pointer to region 2 (16 bytes) in its word at `at`; region 0 is
    the 8-byte object the report names."""
    words = [word(0)] * 4
    if linked:
        words[at // 8] = word(A2)
    return {"format": "carve/v1", "target": "t181", "function": "F", "pointer_bytes": 8, "calls_before_fault": 1,
            "crash": {"kind": "heap-buffer-overflow", "object_size": 8},
            "regions": [region(0, "target", A0, "11" * 8, "buf"),
                        region(1, "arg", A1, "".join(words), "c", [(at, 2, 0)] if linked else []),
                        region(2, "path", A2, "22" * 16, name2)],
            "args": [{"index": 0, "name": "buf", "kind": "ptr", "to_region": 0, "to_off": 0},
                     {"index": 1, "name": "c", "kind": "ptr", "to_region": 1, "to_off": 0}],
            "target_region": 0, "faulting": {"fault_addr": str(A0 + 8), "in_region": None, "in_region_off": None},
            "calls": {"ids": {}, "records": {}}}


def run(tag, vul, cand):
    d = os.path.join(TMP, tag)
    for sub, c in (("", vul), ("own_cand", cand)):
        os.makedirs(os.path.join(d, sub), exist_ok=True)
        with open(os.path.join(d, sub, "carve.json"), "w") as fh:
            json.dump(c, fh)
    try:
        return OH.align(materialize.Carve.load(d), os.path.join(d, "own_cand")), None
    except OH.NotOwn as e:
        return None, str(e)


NOTE = "named c in one run only"
print("[named in one run only, the same pointer word reaches it]")
pc, err = run("vul_named", carve("c"), carve(None))
check("named in the vulnerable run only: aligned", pc is not None and sorted(pc.regions) == [0, 1, 2], err)
check("the note says so", pc is not None and any(NOTE in n for n in pc.own_notes), pc and pc.own_notes)
check("the region keeps the candidate's bytes", pc is not None and pc.region_bytes(2) == bytes([0x22]) * 16)
pc, err = run("cand_named", carve(None), carve("c"))
check("named in the candidate's run only: aligned", pc is not None and any(NOTE in n for n in pc.own_notes), err)

print("\n[refused as before]")
pc, err = run("two_names", carve("c"), carve("b"))
check("two different names", pc is None and "region 2 is b in the candidate's run, c in the vulnerable one" in err, err)
pc, err = run("other_word", carve("c", at=8), carve(None, at=16))
check("named in one run only, pointed at from another word", pc is None and "region 2 is None" in err, err)
pc, err = run("no_word", carve("c", linked=False), carve(None, linked=False))
check("named in one run only, no pointer word points at it", pc is None and "region 2 is None" in err, err)

print("\n[equal names]")
pc, err = run("same", carve("c"), carve("c"))
check("aligned with no note", pc is not None and not any("one run only" in n for n in pc.own_notes), err)

print("\nALL TESTS PASSED" if not fails else f"\nFAILED: {fails}")
sys.exit(1 if fails else 0)
