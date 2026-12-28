"""The gtoy target of tests/test_guided.py as a fixture: F reads s->buf[s->len + *s->ext] through a carved struct, ext a
frontier word (null in the draft), helper's call recorded; patched.c guards the read. make(tmp) builds the target
directory and returns (targets dir, target dir, carve, draft harness, the draft with ext set, the PoC, N, plan)."""
import json, os

SHIM = """#ifndef VP_SHIM_H
#define VP_SHIM_H
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
struct S { long len; unsigned char *buf; long *ext; };
#endif
"""
VUL = """#include "shim.h"
long helper(long x);
int F(struct S *s)
{
    long k = s->len;
    long h = helper(k);
    if (!s->ext)
        return (int)h;
    return s->buf[k + *s->ext] + (int)h;
}
"""
LINE = 9
PATCHED = VUL.replace("    if (!s->ext)\n", "    if (k + 2 >= 8) helper2(k);\n    if (!s->ext || k + *s->ext >= 8)\n").replace(
    "long helper(long x);", "long helper(long x);\nlong helper2(long x);")
REPORT = {"kind": "heap-buffer-overflow", "access": "READ of size 1", "file": "vul.c", "lines": [3, 10],
          "frame": [0, "F", "vul.c", LINE], "object": {"kind": "heap", "size": 8, "name": None, "line": None,
                                                       "frame": None, "at": {"bytes": 0, "side": "right"}}}
EXT_CONCRETE = "    { static long vp_ext = 2; *(long **)((char *)vp_r1 + 16) = &vp_ext; }\n"


def make(tmp, name="gtoy", extra_files=None):
    td = os.path.join(tmp, "targets")
    t = os.path.join(td, name)
    os.makedirs(os.path.join(t, "task"), exist_ok=True)
    files = {"shim.h": SHIM, "vul.c": VUL, "patched.c": PATCHED, "noop.c": VUL, "closure.h": "/* closure.h */\n"}
    files.update(extra_files or {})
    for f, text in files.items():
        with open(os.path.join(t, f), "w") as fh:
            fh.write(text)
    spec = {"name": name, "function": "F", "ret": "int", "params": [["struct S *", "a_s"]], "sink_arg": 0,
            "dir": name, "headers": ["shim.h"], "vulnerable": "vul.c", "runtime": "object-gated",
            "replay_call": "{ vp_obs = F_vul((struct S *)VPBUF); }", "truth_call": "{ vp_obs = FN((struct S *)buf); }",
            "expect": {}, "poc": {}, "report": REPORT,
            "environment": {"status": "READY", "sink": {"status": "READY", "origin": {"kind": "param", "index": 0,
                                                                                      "name": "s"},
                                                        "size": 8, "object": REPORT["object"], "measured": None,
                                                        "access": {"line": LINE, "kind": "load", "write": False}}}}
    with open(os.path.join(td, name + ".json"), "w") as fh:
        json.dump(spec, fh, indent=1)
    s1 = (6).to_bytes(8, "little") + (0x2000000).to_bytes(8, "little") + (0x7f0000002000).to_bytes(8, "little")
    carve = {"format": "carve/v1", "target": name, "function": "F", "file": "vul.c", "pointer_bytes": 8,
             "budget": {"total_bytes_carved": 32},
             "crash": {"kind": "heap-buffer-overflow", "file": "vul.c", "line": LINE, "access_bytes": 1, "write": False,
                       "side": "right", "object_size": 8, "past_bytes": 0},
             "regions": [
                 {"id": 0, "role": "target", "base_addr": str(0x2000000), "size": 8, "alloc_size": 8,
                  "alloc_kind": "heap", "bytes_inline": "0102030405060708", "pointers": [], "unresolved_pointers": [],
                  "functions": []},
                 {"id": 1, "role": "arg", "base_addr": str(0x3000000), "size": 24, "alloc_size": 24,
                  "alloc_kind": "heap", "bytes_inline": s1.hex(), "pointers": [{"off": 8, "to_region": 0, "to_off": 0}],
                  "unresolved_pointers": [{"off": 16}], "functions": []}],
             "args": [{"index": 0, "name": "s", "kind": "ptr", "to_region": 1, "to_off": 0}],
             "target_region": 0, "faulting": {}, "criteria": [],
             "calls": {"ids": {}, "records": {"helper": [{"seq": 0, "line": 6, "ret": "0600000000000000"}]},
                       "error": None}}
    with open(os.path.join(t, "carve.json"), "w") as fh:
        json.dump(carve, fh, indent=1)
    return td, t


PLAN = {"layout": "OWN", "n": 1, "assume": None, "rz": 8, "callee_returns": {},
        "parts": [{"kind": "region", "region": 1, "off": 0}], "poc": [6], "leaves": [], "determined_leaves": [],
        "unresolved_leaves": [], "decide_region": 1, "decide_off": 0, "decide_len": 0, "reason": "toy: len decides"}
SIG = {"ret": "int", "params": [["struct S *", "a_s"]], "tags": [], "headers": []}


def draft(carve):
    import materialize
    return materialize.emit_harness(carve, PLAN, "", SIG)


def with_ext(text):
    before = "    /* the deciding bytes"
    return text.replace(before, EXT_CONCRETE + before, 1)
