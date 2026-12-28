#!/usr/bin/env python3
"""test_checker_object.py -- the checker's base and the report's object are the same thing.

A reported line can hold more than one access. Where the report names a stack object of
the function's own frame, a reading through a parameter has taken the wrong access, as
in `blcount[bitlen[bits]]++`, and is rejected.
"""
import os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
VP = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(VP, "common"), os.path.join(VP, "contract_synthesis")]
import oracle                                                    # noqa: E402

BLCOUNT = {"kind": "stack", "size": 60, "name": "blcount", "line": 245,
           "frame": "huffman_tree_create_lengths", "at": None}
REPORT = {"kind": "stack-buffer-overflow", "access": "READ of size 4",
          "function": "huffman_tree_create_lengths", "object": BLCOUNT}


def slice_through(origin):
    return {"access": {"kind": "load", "line": 253, "type": 4, "write": False},
            "sink": {"origin": origin, "index_params": [], "index_constants": [],
                     "index_loop": True},
            "input": {"calls": [], "loads_through": []}, "length": [], "guards": [],
            "params": ["%0", "%1"], "param_names": ["tree", "bitlen"]}


def main():
    fail = 0

    def check(name, cond, detail=""):
        nonlocal fail
        print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
        if not cond:
            fail += 1

    through_param = oracle.sink(REPORT, slice_through(
        {"kind": "param", "index": 1, "name": "bitlen", "ssa": "%1"}))
    check("a parameter cannot be the local the report names",
          through_param["status"] != "READY", str(through_param)[:200])
    check("and the refusal says both names",
          "blcount" in through_param.get("reason", "") and "bitlen" in through_param.get("reason", ""),
          through_param.get("reason", ""))
    check("the checker refuses with it",
          oracle.checker(REPORT, None, through_param)["status"] != "READY")

    right = oracle.sink(REPORT, slice_through({"kind": "local", "name": "blcount", "ssa": "%5"}))
    check("the local the report names is still READY", right["status"] == "READY", str(right)[:200])
    check("and the checker bounds it", oracle.checker(REPORT, None, right)["size"] == 60)

    # a heap object names no frame, so a parameter is the ordinary reading and stands
    heap = dict(REPORT, object={"kind": "heap", "size": 21, "name": None, "frame": None,
                                "at": {"bytes": 0, "side": "right"}})
    hs = oracle.sink(heap, slice_through({"kind": "param", "index": 0, "name": "uri", "ssa": "%0"}))
    check("a heap object through a parameter is untouched", hs["status"] == "READY", str(hs)[:200])

    # a stack object of another frame is the caller's, so a parameter is right there too
    other = dict(REPORT, object=dict(BLCOUNT, frame="huffman_tree_init", name="tmp"))
    os_ = oracle.sink(other, slice_through({"kind": "param", "index": 1, "name": "bitlen", "ssa": "%1"}))
    check("a stack object of another frame reaches this one as an argument",
          os_["status"] == "READY", str(os_)[:200])

    # the report's object and the slice's are different objects: the size is not the bound's
    named = dict(REPORT, object={"kind": "global", "size": 27, "name": "<string literal>",
                                 "frame": None, "at": {"bytes": 48, "side": "left"}})
    ns = oracle.sink(named, slice_through({"kind": "global", "name": "LL_bits"}))
    check("a size belonging to another object is refused", ns["status"] != "READY", str(ns)[:180])
    check("and the refusal names both objects",
          "LL_bits" in ns.get("reason", "") and "string literal" in ns.get("reason", ""),
          ns.get("reason", ""))
    same = dict(REPORT, object={"kind": "global", "size": 144, "name": "LL_bits",
                                "frame": None, "at": None})
    ss = oracle.sink(same, slice_through({"kind": "global", "name": "LL_bits"}))
    check("the same object named twice is still READY", ss["status"] == "READY", str(ss)[:180])

    print("the checker's base and the report's object agree" if not fail
          else f"{fail} check(s) failed")
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())
