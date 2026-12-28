#!/usr/bin/env python3
"""A counter F steps in place is a leaf at its captured value.

  s->buf[s->i++] = 1: F stores s->i + 1 back to s->i after reading it, so the location has a
  store of F's own; the read still sees the captured value, which decides the access.
  s->len = k; s->buf[s->len]: the value F writes before it reads it back decides (the
  argument k), not the captured s->len.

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
"""


def carve():
    raw = struct.pack("<iii", 1, 2, 3) + bytes(16)
    return materialize.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": 9,
                              "pointer_bytes": 8, "crash": {"line": 1, "past_bytes": 2, "access_bytes": 1},
                              "args": [{"index": 0, "kind": "ptr", "to_region": 0, "to_off": 0}],
                              "regions": [{"id": 0, "size": len(raw), "role": "arg", "bytes_inline": raw.hex()},
                                          {"id": 9, "size": 8, "role": "target", "bytes_inline": "00" * 8}]},
                             "/nonexistent")


def store_leaves(ssa, fn, cv):
    fns = materialize._functions(ssa)
    lay = materialize.Layout(materialize.parse_structs(ssa))
    _p, lines, _t, _d = fns[fn]
    st = [materialize._DBGRX.sub("", ln.strip()) for ln in lines
          if ln.strip().startswith("store i8 1,")][0]
    ptr = st.split(",")[1].split()[-1]
    return sorted(set(map(tuple, materialize.access_leaves(fns, lay, cv, fn, [ptr]))))


if shutil.which("clang-14"):
    d = tempfile.mkdtemp(prefix="vp_ctr_")
    c = os.path.join(d, "m.c")
    open(c, "w").write(MOD)
    subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-O0", c, "-o", c[:-2] + ".ll"], check=True)
    ssa = vp_slice.ssa_form(open(c[:-2] + ".ll").read())
    got = store_leaves(ssa, "f_ctr", carve())
    check("s->buf[s->i++]: the counter s->i (offset 0) is the leaf", got == [("load", 0, 0, 4)], got)
    got = store_leaves(ssa, "f_set", carve())
    check("s->len = k before the read: k decides, not the captured s->len", ("load", 0, 8, 4) not in got
          and ("arg", 1, 4) in got, got)
else:
    print("  skip: no clang-14")

print("\nALL TESTS PASSED" if not fails else "\nFAILURES:\n" + "\n".join(fails))
sys.exit(1 if fails else 0)
