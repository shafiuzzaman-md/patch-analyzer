#!/usr/bin/env python3
"""The derived hint on whether the input is the reported object's bytes, which the synthesis
prompt shows and the harness's VP_INPUT_LAYOUT decides, follows the slice, READY or not. It
is only where the function reads the object itself as its input: the index or a guard
loaded through the object, and no other parameter driving the index. An object that is
a local, a callee's result, or reached through a parameter the function does not read
leaves the input its own memory, and so does an index read through another pointer.
Where the slice did not follow the access back to the object and a parameter is read
through, it says nothing. The cases are read off targets.
"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import oracle as O                                                                # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


def sl(origin, drivers=(), loads=(), names=("a0", "a1", "a2", "a3", "a4"), write=False, loop=False):
    return {"sink": {"origin": origin, "index_params": [f"%{i}" for i in drivers],
                     "index_constants": [], "index_loop": loop},
            "access": {"line": 10, "kind": "store" if write else "load", "write": write},
            "input": {"calls": [], "loads_through": list(loads)}, "length": [], "guards": [],
            "params": [f"%{i}" for i in range(len(names))], "param_names": list(names)}


def P(i, name=None):
    return {"kind": "param", "index": i, "name": name or f"a{i}"}


HEAP = {"kind": "heap-buffer-overflow", "access": "READ of size 1",
        "object": {"kind": "heap", "size": 184, "name": None, "line": None, "frame": None}}
SEGV = {"kind": "SEGV", "access": "READ of size 8", "object": None}


def own(env, N=2):
    """The oracle's hint as a layout: 1 its own memory, 0 the object's prefix."""
    return 0 if (env.get("domain") or {}).get("sink_is_input", True) else 1


print("[the index is read through a pointer other than the object's]")
# allocator_block_array: ctx->buf read at an index loaded through `entry`, argument 4
field = {"kind": "field", "of": P(0, "ctx")}
s = sl(field, drivers=[4], loads=[P(4, "entry"), field, P(0, "ctx")],
       names=("ctx", "a1", "a2", "a3", "entry"))
e = O.environment(dict(HEAP, object=dict(HEAP["object"], size=65584)), s,
                  ["struct ctx *", "int", "int", "int", "struct entry *"])
check("allocator_block_array: the input is its own memory", e["domain"].get("sink_is_input") is False, str(e["domain"]))
check("and the index stays driven by that argument", e["domain"].get("index") == "param", str(e["domain"]))
check("and no length is made up for it", e["status"] == O.UNKNOWN and e["domain"].get("n") is None,
      str(e["domain"]))
check("the hint is the input apart", own(e) == 1)

print("\n[the object is not the input the function reads]")
e = O.environment(HEAP, sl({"kind": "call", "callee": "coap_pdu_init"}, loads=[P(0, "ctx")]))
check("recentlibcoapdynload: a callee's result", e["domain"].get("sink_is_input") is False and own(e) == 1,
      str(e["domain"]))
e = O.environment(dict(HEAP, object=dict(HEAP["object"], size=16384)),
                  sl({"kind": "local", "name": "bx", "ssa": "%6"},
                     loads=[{"kind": "local", "name": "bh", "ssa": "%9"}]))
check("A local the report does not name", e["domain"].get("sink_is_input") is False and own(e) == 1,
      str(e["domain"]))
e = O.environment(HEAP, sl({"kind": "local", "name": "0", "ssa": "0"}, write=False))
check("A bulk read the slice cannot follow back", own(e) == 1, str(e["domain"]))
e = O.environment(SEGV, sl(P(0, "x")))
check("A parameter the function reads nothing through", own(e) == 1, str(e["domain"]))
stack = {"kind": "stack-buffer-overflow", "access": "WRITE of size 5575", "function": "f",
         "object": {"kind": "stack", "size": 4096, "name": "fontfname", "line": 171, "frame": "f"}}
e = O.environment(stack, sl({"kind": "call", "callee": "vp_sink_local"},
                            loads=[{"kind": "local", "name": "cidname", "ssa": "%9"}], write=True, loop=True))
check("A local taken through vp_sink_local", own(e) == 1, str(e["domain"]))

print("\n[the function reads the object's own bytes as its input]")
e = O.environment(dict(HEAP, object=dict(HEAP["object"], size=130)),
                  sl(P(0, "str_table_base"), loads=[P(0, "str_table_base")]), ["char *"])
check("READY, the object read past is the input",
      e["status"] == O.READY and e["domain"]["sink_is_input"] is True and own(e) == 0, str(e["domain"]))
e = O.environment(HEAP, sl(field, loads=[{"kind": "field", "of": P(0, "ctx")}]), ["struct ctx *"])
check("an UNKNOWN domain over a field read through itself keeps the object",
      e["status"] == O.UNKNOWN and e["domain"].get("sink_is_input") is True and own(e) == 0, str(e["domain"]))
e = O.environment(HEAP, sl(P(0), drivers=[0], loads=[P(0)]), ["const char *"])
check("the object's own pointer driving the index is still the object (strlen(s), s[n - 1])",
      e["domain"].get("sink_is_input") is True and own(e) == 0, str(e["domain"]))

print("\n[where the slice lost the object, a parameter read through leaves it open]")
# The access was followed to the local content_len, read out of `header`
e = O.environment(dict(HEAP, object=dict(HEAP["object"], size=173)),
                  sl({"kind": "local", "name": "content_len", "ssa": "%8"},
                     loads=[P(2, "header"), {"kind": "local", "name": "content_len", "ssa": "%8"}],
                     names=("a0", "a1", "header", "header_len")))
check("nothing is said, and the default stands", "sink_is_input" not in e["domain"] and own(e) == 0,
      str(e["domain"]))

print("\n[without a slice nothing is said, and the default stands]")
e = O.environment(HEAP, None)
check("no key is written", "sink_is_input" not in e["domain"], str(e["domain"]))
check("and the input is the object's first bytes", own(e) == 0)

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
