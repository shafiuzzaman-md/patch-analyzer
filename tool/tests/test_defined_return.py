#!/usr/bin/env python3
"""A module-defined callee's recorded return as a leaf (an access whose length is a callee's return,
where nothing the callee reads is placed in the carve and the capture recorded its return).

  access_leaves: F's call to a defined callee whose own walk leaves only unresolved leaves, and
  whose recorded calls only returned, gives a "dret" leaf; a callee that writes through an
  argument, or a call the capture did not record, does not; a callee whose walk resolves keeps
  its leaves
  leaves_plan: the leaf is used only where no other leaf is free, and names the callee in
  defined_returns; the harness defines it as stubs.RR_DEFINED + name, which
  stubs.harness_redirects finds and engine.replay_redirect redirects F's calls to

clang-14 and opt-14 (skipped without them). Ends with ALL TESTS PASSED.
"""
import os, re, shutil, subprocess, sys, tempfile, types
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import materialize                                                     # noqa: E402
import slice as vp_slice                                               # noqa: E402
import stubs, engine                                                   # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name)
    if not ok:
        fails.append(f"{name}: {detail}")


MOD = """struct s { unsigned char *data; unsigned n; char buf[16]; int k; };
static unsigned long get16(const unsigned char *p) { return (p[0] << 8) | p[1]; }
static int known(struct s *s) { return s->k; }
extern void put(unsigned char *p);
static unsigned long get16w(unsigned char *p) { put(p); return p[0]; }
char f_dyn(struct s *s) {
  unsigned off = 0, i;
  for (i = 0; i < s->n; i++) off += 2;
  unsigned long len = get16(s->data + off);
  return s->buf[len];
}
char f_known(struct s *s) { return s->buf[known(s)]; }
char f_writes(struct s *s) {
  unsigned off = 0, i;
  for (i = 0; i < s->n; i++) off += 2;
  return s->buf[get16w(s->data + off)];
}
"""
LINE_DYN, LINE_KNOWN, LINE_WRITES = 9, 12, 16


def carve(records):
    raw = bytes(8) + (3).to_bytes(4, "little") + bytes(4) + bytes(16) + (2).to_bytes(4, "little") + bytes(4)
    return materialize.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": 9,
                              "pointer_bytes": 8, "crash": {"line": 1, "past_bytes": 2, "access_bytes": 1},
                              "args": [{"index": 0, "kind": "ptr", "to_region": 0, "to_off": 0}],
                              "calls": {"records": records},
                              "regions": [{"id": 0, "size": len(raw), "base_addr": "4096", "role": "arg", "bytes_inline": raw.hex()},
                                          {"id": 9, "size": 16, "base_addr": "8192", "role": "target", "bytes_inline": "00" * 16}]},
                             "/nonexistent")


def access(ssa, fn):
    fns = materialize._functions(ssa)
    params, lines, types_, defs = fns[fn]
    ret = next(ln.strip() for ln in lines if ln.strip().startswith("ret "))
    v = vp_slice._value(materialize._DBGRX.sub("", ret)[len("ret "):])
    rhs = materialize._rhs(defs, v)
    ptr = materialize._LOADRX.match(rhs).group(2)
    i = next(k for k, ln in enumerate(lines) if re.match(r"\s*" + re.escape(v) + r"\s*=", ln))
    return fns, params, types_, defs, (i, "load", ptr, "i8")


if not (shutil.which("clang-14") and shutil.which("opt-14")):
    print("    (skipped: no clang-14/opt-14)")
else:
    d = tempfile.mkdtemp(prefix="vp_dr_")
    c = os.path.join(d, "m.c")
    open(c, "w").write(MOD)
    subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-O0", c, "-o", c[:-2] + ".ll"], check=True)
    ll = open(c[:-2] + ".ll").read()
    ssa = vp_slice.ssa_form(ll)
    materialize._CUR_SSA = ssa
    lay = materialize.Layout(materialize.parse_structs(ssa))
    pure = {"get16": [{"seq": 0, "line": LINE_DYN, "ret": "0500000000000000", "writes": []}],
            "get16w": [{"seq": 0, "line": LINE_WRITES, "ret": "0500000000000000",
                        "writes": [{"arg": 0, "off": 0, "hex": "05"}]}]}

    fns, params, types_, defs, acc = access(ssa, "f_dyn")
    got = materialize.access_leaves(fns, lay, carve(pure), "f_dyn", [acc[2]])
    check("a defined callee reading at a dynamic offset, recorded: its return is a dret leaf",
          ("dret", "get16", LINE_DYN, 8) in got, got)
    got = materialize.access_leaves(fns, lay, carve({}), "f_dyn", [acc[2]])
    check("not where the capture recorded no call", not any(lf[0] == "dret" for lf in got), got)
    plan = materialize.leaves_plan({"n": 2}, carve(pure), ssa, lay, "f_dyn", params, types_, defs, acc,
                                   1, 2, "test")
    check("the plan takes it as a ret leaf and names the callee as defined",
          plan.get("defined_returns") == ["get16"] and plan.get("leaves") == [["ret", "get16", LINE_DYN, 8]]
          and plan.get("poc") == [5, 0], {k: plan.get(k) for k in ("defined_returns", "leaves", "poc")})

    fns, params, types_, defs, acc = access(ssa, "f_writes")
    got = materialize.access_leaves(fns, lay, carve(pure), "f_writes", [acc[2]])
    check("not for a callee whose recorded calls write through an argument",
          not any(lf[0] == "dret" for lf in got), got)

    fns, params, types_, defs, acc = access(ssa, "f_known")
    rec = {"known": [{"seq": 0, "line": LINE_KNOWN, "ret": "0200000000000000", "writes": []}]}
    got = materialize.access_leaves(fns, lay, carve(rec), "f_known", [acc[2]])
    check("a defined callee whose walk resolves keeps its own leaf (s->k), no dret",
          ("load", 0, 28, 4) in got and not any(lf[0] == "dret" for lf in got), got)

    # the harness side: the definition the plan's leaf gets, found and redirected by the engine
    hc = os.path.join(d, "h.c")
    open(hc, "w").write('static const char vp_rr_names[] = "get16";\n'
                        "unsigned long long %sget16() { return 0; }\n" % stubs.RR_DEFINED)
    check("stubs.harness_redirects finds the callee the harness defines",
          stubs.harness_redirects([hc]) == ["get16"], stubs.harness_redirects([hc]))
    tgt = types.SimpleNamespace(function="f_dyn", harness_callbacks=())
    out, chosen = engine.replay_redirect(tgt, ll, hc)
    body = re.search(r"^define[^\n]*@f_dyn\(.*?^\}", out, re.M | re.S).group(0)
    check("engine.replay_redirect redirects F's call to it, and only F's",
          "get16" in chosen and "@%sget16(" % stubs.RR_DEFINED in body and "@get16(" not in body
          and re.search(r"^define[^\n]*@get16\(", out, re.M) is not None, chosen)

print()
if fails:
    print("%d CHECK(S) FAILED" % len(fails))
    for f in fails:
        print("  " + f)
    sys.exit(1)
print("ALL TESTS PASSED")
