#!/usr/bin/env python3
"""Object-is-input where the slice names the object only as a field of a local (as in
`*(endp + 1)`, endp set through parse_decimal's out-parameter) and the leaves of the access
decide nothing (its offset is read at a dynamic index): the object is the report's, as the
carve located it (its allocation is the report's size), at the argument into it. Where the
carve did not locate it, analyse still refuses (CARVE_UNPLACED).

clang-14 and opt-14 (skipped without them). Ends with ALL TESTS PASSED.
"""
import os, shutil, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import materialize, targetspec                                         # noqa: E402
from targetspec import Target                                          # noqa: E402

fails = 0


def check(cond, msg):
    global fails
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        fails += 1


MODULE = """static long long parse_decimal(const char *str, const char *str_end, char **endp)
{
    *endp = (char *)str;
    while (*endp < str_end && **endp >= '0' && **endp <= '9')
        (*endp)++;
    return 0;
}

int parse_primitive(const char *js, const int *pos, int i)
{
    const char *str_val = js + pos[i];
    const char *str_end = js + pos[i + 1];
    char *endp = (char *)str_val;
    parse_decimal(str_val, str_end, &endp);
    if (endp < str_end && *(endp + 1) == 'e')
        return 1;
    return 0;
}
"""
FAULT = 1 + MODULE.split("\n").index("    if (endp < str_end && *(endp + 1) == 'e')")


def carve(alloc):
    return materialize.Carve({
        "format": "carve/v1", "target": "fixobj", "function": "parse_primitive", "pointer_bytes": 8,
        "crash": {"kind": "heap-buffer-overflow", "line": FAULT, "access_bytes": 1, "write": False,
                  "side": "right", "object_size": 2, "past_bytes": 0},
        "regions": [{"id": 0, "role": "target", "base_addr": "4096", "size": 2, "alloc_size": alloc,
                     "alloc_kind": "heap", "ownership": True, "bytes_inline": "3265",
                     "pointers": [], "unresolved_pointers": []},
                    {"id": 1, "role": "arg", "base_addr": "8192", "size": 8, "alloc_size": 8,
                     "alloc_kind": "heap", "ownership": True, "bytes_inline": "0000000001000000",
                     "pointers": [], "unresolved_pointers": []}],
        "args": [{"index": 0, "name": "js", "kind": "ptr", "to_region": 0, "to_off": 0},
                 {"index": 1, "name": "pos", "kind": "ptr", "to_region": 1, "to_off": 0},
                 {"index": 2, "name": "i", "kind": "int", "value": 0}],
        "target_region": 0, "faulting": {"fault_addr": "4098", "in_region": None, "in_region_off": None}},
        "/nonexistent")


if not (shutil.which("clang-14") and shutil.which("opt-14")):
    print("    (skipped: clang-14 and opt-14 are needed for analyse)")
else:
    d = tempfile.mkdtemp(prefix="vp_objrep_")
    with open(os.path.join(d, "vul.c"), "w") as fh:
        fh.write(MODULE)
    targetspec.TARGETS["fixobj"] = Target(
        name="fixobj", function="parse_primitive", ret="int",
        params=[("const char *", "a_js"), ("const int *", "a_pos"), ("int", "a_i")], sink_arg=0,
        directory=d, runtime="object-gated",
        report={"kind": "heap-buffer-overflow", "access": "READ of size 1", "file": "vul.c",
                "lines": [10, 18], "frame": [0, "parse_primitive", "vul.c", FAULT],
                "object": {"kind": "heap", "size": 2, "at": {"bytes": 0, "side": "right"}}})
    plan, env = materialize.analyse(d, carve(2), 2)
    origin = env["sink"].get("origin") or {}
    check(origin.get("kind") == "field" and (origin.get("of") or {}).get("kind") == "local",
          "the slice names the object as a field of the local endp")
    check(plan.get("decide_region") == 0 and plan.get("decide_off") == 0
          and plan.get("reason", "").startswith("object-is-input"),
          "object-is-input on the report's object as the carve located it: %r" % plan.get("reason"))
    try:
        materialize.analyse(d, carve(64), 2)
        got = "no error"
    except RuntimeError as e:
        got = str(e)
    check(got != "no error", "where the carve's allocation is not the report's, it is still "
          "refused: %s" % got)

print()
if fails:
    print("%d CHECK(S) FAILED" % fails)
    sys.exit(1)
print("ALL TESTS PASSED")
