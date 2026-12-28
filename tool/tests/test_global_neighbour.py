#!/usr/bin/env python3
"""test_global_neighbour.py -- a target data file that names the farther of the two globals the
sanitizer describes around the address is corrected at load (targetspec.refresh_global_object).

The read is 0 bytes right of a 1-byte "" and 31 bytes left of a 69-byte string. A target
that keeps 69 gives the engine a 69-byte object, on which the read stays in bounds.
"""
import json, os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
import targetspec                                                                  # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

CRASH = """==14==ERROR: AddressSanitizer: global-buffer-overflow on address 0x0000005cbb21
READ of size 1 at 0x0000005cbb21 thread T0
0x0000005cbb21 is located 31 bytes to the left of global variable '<string literal>' defined in '/src/d/dwarf_string.c:272:9' (0x5cbb40) of size 69
0x0000005cbb21 is located 0 bytes to the right of global variable '<string literal>' defined in '/src/d/dwarf_string.c:71:17' (0x5cbb20) of size 1
"""
def make(root, name, crash, obj):
    os.makedirs(os.path.join(root, name, "task"))
    with open(os.path.join(root, name, "task", "crash.txt"), "w") as fh:
        fh.write(crash)
    d = {"name": name, "function": "f", "ret": "int", "params": [["char *", "a_p"]], "sink_arg": 0,
         "dir": name, "report": {"kind": "global-buffer-overflow", "object": dict(obj)},
         "environment": {"sink": {"size": obj["size"], "object": dict(obj)}}}
    with open(os.path.join(root, name + ".json"), "w") as fh:
        json.dump(d, fh)

root = tempfile.mkdtemp(prefix="vp_glob_")
far = {"kind": "global", "size": 69, "name": "<string literal>", "frame": "/src/d/dwarf_string.c:272:9",
       "at": {"bytes": 31, "side": "left"}}
make(root, "t1", CRASH, far)
make(root, "t2", CRASH.split("\n0x0000005cbb21 is located 0")[0] + "\n", far)   # one global only
make(root, "t3", CRASH, {"kind": "heap", "size": 40})
T = targetspec.load_targets(root)
o = T["t1"].report["object"]
check("the nearer global is the object: 1 byte, 0 bytes to its right",
      o["size"] == 1 and o["at"] == {"bytes": 0, "side": "right"}, str(o))
check("the sink size taken from the report follows it", T["t1"].sink_bytes(2) == 1,
      str(T["t1"].environment))
check("a report describing one global is left as it is", T["t2"].report["object"]["size"] == 69)
check("a heap object is left as it is", T["t3"].report["object"]["size"] == 40)

print("\nFAILED: " + ", ".join(fails) if fails else "\nall passed")
sys.exit(1 if fails else 0)
