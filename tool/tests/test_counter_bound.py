#!/usr/bin/env python3
"""A counter F steps by one in place bounds the domain at its captured value.

  s->buf[s->i++] = 1 decides on s->i; counting up one at a time, s->i passes through every
  smaller value, and the captured one (the PoC run's) faults already, so a larger value is a
  pre-state no run produces. The harness assumes s->i <= captured.
  A location F sets from elsewhere (s->len = k) gets no such bound; nor does a step of 2.

clang-14 for the IR (skipped without it). Ends with ALL TESTS PASSED.
"""
import os, shutil, struct, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import materialize                                                     # noqa: E402
import slice as vp_slice                                               # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name)
    if not ok:
        fails.append(f"{name}: {detail}")


MOD = """
struct s { int i; int j; int len; char buf[16]; };
void f_ctr(struct s *s) { s->buf[s->i++] = 1; }
void f_set(struct s *s, int k) { s->len = k; s->buf[s->len] = 1; }
void f_two(struct s *s) { s->buf[s->j] = 1; s->j += 2; }
"""


def carve():
    raw = struct.pack("<iii", 1, 2, 3) + bytes(16)
    return materialize.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": 9,
                              "pointer_bytes": 8, "crash": {"line": 1, "past_bytes": 2, "access_bytes": 1},
                              "args": [{"index": 0, "kind": "ptr", "to_region": 0, "to_off": 0}],
                              "regions": [{"id": 0, "size": len(raw), "role": "arg", "bytes_inline": raw.hex()},
                                          {"id": 9, "size": 8, "role": "target", "bytes_inline": "00" * 8}]},
                             "/nonexistent")


def bounds(ssa, fn, leaves):
    fns = materialize._functions(ssa)
    lay = materialize.Layout(materialize.parse_structs(ssa))
    return materialize.counter_bounds(fns, lay, carve(), fn, leaves)


if shutil.which("clang-14"):
    d = tempfile.mkdtemp(prefix="vp_ctr_")
    c = os.path.join(d, "m.c")
    open(c, "w").write(MOD)
    subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-O0", c, "-o", c[:-2] + ".ll"], check=True)
    ssa = vp_slice.ssa_form(open(c[:-2] + ".ll").read())
    got = bounds(ssa, "f_ctr", [("load", 0, 0, 4)])
    check("s->buf[s->i++]: s->i is at most its captured value (1)",
          got == [{"region": 0, "off": 0, "width": 4, "max": 1}], got)
    check("s->len = k: no bound", bounds(ssa, "f_set", [("load", 0, 8, 4)]) == [])
    check("a step of 2: no bound", bounds(ssa, "f_two", [("load", 0, 4, 4)]) == [])
else:
    print("  skip: no clang-14")

print("\nALL TESTS PASSED" if not fails else "\nFAILURES:\n" + "\n".join(fails))
sys.exit(1 if fails else 0)
