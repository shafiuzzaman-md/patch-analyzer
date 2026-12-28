"""test_escaping_store_feedback.py -- the escaping store reaches the agent's feedback as a fact.

The runtime emits the first escaping address of each state as the named objects vp_unsound_addr and
vp_unsound_size. Besides unsound_detail's sentence, the address belongs in the agent's structured feedback
(loop_feedback.json, beside build, coverage, errors, halted_at, hot, kleeout, large_arrays, run, violations
and warnings).

These pin the round trip on synthetic ktests: restore() finds the objects and reports the address, the
width and the ktest the path came from, and the rendered text names them under their own heading so the
agent sees which address to vp_track. A path with no such object contributes nothing, so the fourteen
capacity reasons stay silent.
"""
import os
import struct
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "t")
os.environ.setdefault("VP_HARNESS", "reference")
import ktest                                                                # noqa: E402
import klee_feedback as kf                                                  # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name + ("" if ok else "\n        " + str(detail)[:400]))
    if not ok:
        fails.append(name)


def write_ktest(path, objs):
    """A minimal v3 ktest: KTEST, version, no argv, no symArgv, then the named objects."""
    out = [b"KTEST", struct.pack(">I", 3), struct.pack(">I", 0),
           struct.pack(">I", 0), struct.pack(">I", 0), struct.pack(">I", len(objs))]
    for name, data in objs:
        nb = name.encode()
        out += [struct.pack(">I", len(nb)), nb, struct.pack(">I", len(data)), data]
    with open(path, "wb") as fh:
        fh.write(b"".join(out))


d = tempfile.mkdtemp(prefix="vp_escaping_store_feedback_")

print("\n[0.] the fixture is a ktest this tool can actually read")

p = os.path.join(d, "test000001.ktest")
write_ktest(p, [("vp_unsound_addr", (0x7FFD1234).to_bytes(8, "little")),
                ("vp_unsound_size", (8).to_bytes(4, "little"))])
try:
    objs = ktest.read(p)
    names = [n for n, _ in objs]
    check("ktest.read parses it", names == ["vp_unsound_addr", "vp_unsound_size"], names)
except Exception as e:
    check("ktest.read parses it", False, "%s: %s" % (type(e).__name__, e))

print("\n[1.] restore() reports the address, the width and the path")

write_ktest(os.path.join(d, "test000002.ktest"),
            [("vp_unsound_addr", (0x7FFD1240).to_bytes(8, "little")),
             ("vp_unsound_size", (1).to_bytes(4, "little"))])
write_ktest(os.path.join(d, "test000003.ktest"),
            [("vp_cov", b"\x01\x02")])            # a path with no escaping store
r = kf.restore(d)
check("it finds both escaping stores and only those", len(r) == 2, r)
by = {x["ktest"]: x for x in r}
check("the first address is reported", by.get("test000001", {}).get("addr") == 0x7FFD1234, r)
check("with its width", by.get("test000001", {}).get("width") == 8, r)
check("the second too", by.get("test000002", {}).get("addr") == 0x7FFD1240, r)
check("and the one-byte width of the bulk site", by.get("test000002", {}).get("width") == 1, r)
check("a path with no such object contributes nothing, so capacity reasons stay silent",
      "test000003" not in by, r)

print("\n[2.] it survives what it can be handed")

check("a missing directory gives an empty list", kf.restore(os.path.join(d, "nope")) == [])
bad = os.path.join(d, "test000004.ktest")
open(bad, "wb").write(b"not a ktest at all")
check("an unreadable ktest is skipped, not raised on", len(kf.restore(d)) == 2, kf.restore(d))
write_ktest(os.path.join(d, "test000005.ktest"),
            [("vp_unsound_addr", (0x55).to_bytes(8, "little"))])     # no width object
r2 = kf.restore(d)
check("an address with no width is still reported, with width None",
      any(x["ktest"] == "test000005" and x["addr"] == 0x55 and x["width"] is None for x in r2), r2)

print("\n[3.] the feedback dict carries it, and the text names it")

src = open(os.path.join(SRC, "contract_synthesis", "klee_feedback.py")).read()
check("the dict gains the key beside the other run facts",
      'd["restore"] = restore(kleeout)' in src)
i_w, i_r = src.index('d["warnings"] = warnings(kleeout)'), src.index('d["restore"] = restore(kleeout)')
check("assembled after the warnings, before the return", i_w < i_r < src.index("    return d", i_r))
check("and rendered under its own heading",
      "STORES OUTSIDE THE REGISTERED PRE-STATE" in src)
i_rend, i_large = src.index("STORES OUTSIDE THE REGISTERED PRE-STATE"), src.index("LARGE SYMBOLIC ARRAYS")
check("rendered before the large-arrays section, where the run's own faults are",
      i_rend < i_large)
check("the rendering tells the agent what to do about it",
      "vp_track in setup" in src and "no harness change reaches it" in src)
check("it is guarded, so a run with no escaping store prints no heading",
      'if d.get("restore"):' in src)

print()
if fails:
    print("%d FAILURE(S): %s" % (len(fails), ", ".join(fails)))
    sys.exit(1)
print("ALL TESTS PASSED")
