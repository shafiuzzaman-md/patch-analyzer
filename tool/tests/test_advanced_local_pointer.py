#!/usr/bin/env python3
"""A pointer kept in a local that F advances in place is located where it starts, in linear time.

clang-14 and opt-14 for the IR (skipped without them). Ends with ALL TESTS PASSED.
"""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import materialize                                                     # noqa: E402
import slice as vp_slice                                               # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name)
    if not ok:
        fails.append(f"{name}: {detail}")


class TooMany(BaseException):
    pass


STEPS = 24
MOD = ("struct hd { unsigned char *data; unsigned long len; };\n"
       "extern void adv(unsigned char **);\n"
       "unsigned f_cur(struct hd *h) {\n  unsigned char *p = h->data;\n  unsigned v = 0;\n  adv(&p);\n"
       + "".join("  v += *p; p += %d;\n" % (1 + k % 4) for k in range(STEPS))
       + "  return v + *p;\n}\n"
       "unsigned f_two(struct hd *h, struct hd *g) {\n  unsigned char *p = h->data, *q = g->data;\n"
       "  adv(&p); adv(&q);\n  p = q + 1; q = p + 1;\n  return *p;\n}\n")

print("[a cursor kept in a local and advanced in place]")
if shutil.which("clang-14") and shutil.which("opt-14"):
    d = tempfile.mkdtemp(prefix="vp_advanced_local_pointer_")
    c_ = os.path.join(d, "m.c")
    open(c_, "w").write(MOD)
    subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-O0", c_, "-o", c_[:-2] + ".ll"], check=True)
    ssa = vp_slice.ssa_form(open(c_[:-2] + ".ll").read())
    fns = materialize._functions(ssa)
    lay = materialize.Layout(materialize.parse_structs(ssa))
    materialize._CUR_SSA = ssa
    hd = lambda to: {"size": 16, "bytes_inline": "00" * 16, "pointers": [{"off": 0, "to_region": to, "to_off": 0}]}
    cv = materialize.Carve({
        "format": "carve/v1", "target": "t", "function": "f", "target_region": 1, "pointer_bytes": 8, "crash": {},
        "args": [{"index": 0, "kind": "ptr", "to_region": 0, "to_off": 0},
                 {"index": 1, "kind": "ptr", "to_region": 2, "to_off": 0}],
        "regions": [dict(hd(1), id=0, base_addr="4096"),
                    {"id": 1, "size": 64, "base_addr": "8192", "bytes_inline": "00" * 64},
                    dict(hd(3), id=2, base_addr="12288"),
                    {"id": 3, "size": 64, "base_addr": "16384", "bytes_inline": "00" * 64}]}, "/nonexistent")

    def last_read(fn):
        params, lines, _t, defs = fns[fn]
        v = [vp_slice._value(materialize._DBGRX.sub("", ln.strip())[4:]) for ln in lines
             if ln.strip().startswith("ret ")][0]
        todo = [v]
        while todo:
            m = materialize._LOADRX.match(materialize._rhs(defs, todo[0]))
            if m and materialize._rhs(defs, m.group(2)).startswith("load"):
                return m.group(2)
            todo = todo[1:] + materialize._VAR.findall(materialize._rhs(defs, todo[0]))[::-1]

    walk, calls = materialize._locate_walk, [0]

    def counted(*a, **k):
        calls[0] += 1
        if calls[0] > 4000:
            raise TooMany()
        return walk(*a, **k)
    materialize._locate_walk = counted
    params, _l, _t, defs = fns["f_cur"]
    slot = [k[1] for k in defs if isinstance(k, tuple) and k[0] == "stores"
            and len([v for v in defs[k] if v.startswith("%")]) > STEPS]
    check("the cursor stays in memory, stored at every step", len(slot) == 1, slot)
    try:
        got = materialize._locate(fns, lay, cv, "f_cur", last_read("f_cur"), None)
    except TooMany:
        got = "more than 4000 walks"
    check("it is located where it starts, each stored value walked once",
          got == (1, 0) and calls[0] <= 4 * STEPS, (got, calls[0]))
    check("no local is left marked as being located", not materialize._OPEN_SLOTS, materialize._OPEN_SLOTS)
    calls[0] = 0
    try:
        got = materialize._locate(fns, lay, cv, "f_two", last_read("f_two"), None)
    except TooMany:
        got = "more than 4000 walks"
    except RuntimeError:
        got = "no one place"
    check("two cursors set from each other hold both starts, so no one place",
          got == "no one place" and calls[0] <= 8, (got, calls[0]))
    materialize._locate_walk = walk
    shutil.rmtree(d, ignore_errors=True)
else:
    print("  skipped: no clang-14 / opt-14")

print("\nALL TESTS PASSED" if not fails else "\nFAILED:\n  " + "\n  ".join(fails))
sys.exit(1 if fails else 0)
