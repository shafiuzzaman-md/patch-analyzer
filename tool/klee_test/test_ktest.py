"""Reading a .ktest: the witness input and the path's own predicate record."""
import sys, os, struct, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "common"))
import ktest

fails = []
def check(cond, name, detail=""):
    print(("  ok:   " if cond else "  FAIL: ") + name + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

# Build a .ktest the way KLEE writes one: header, version, argv, then the objects.
def build(objs, header=b"KTEST", version=3, argv=("a.bc",)):
    b = header + struct.pack(">I", version) + struct.pack(">I", len(argv))
    for a in argv:                                            # every real file has one
        b += struct.pack(">I", len(a)) + a.encode()
    if version >= 2:
        b += struct.pack(">I", 0) + struct.pack(">I", 0)      # symArgvs, symArgvLen
    b += struct.pack(">I", len(objs))
    for name, data in objs:
        b += struct.pack(">I", len(name)) + name.encode()
        b += struct.pack(">I", len(data)) + data
    return b

def written(objs, **kw):
    fd, p = tempfile.mkstemp(suffix=".ktest")
    os.write(fd, build(objs, **kw)); os.close(fd)
    return p

print("[objects come back named, in order, with their bytes]")
p = written([("nptr", b"\x09\x2b"), ("vp_rec", b"\x00" * 12)])
got = ktest.read(p)
check([n for n, _ in got] == ["nptr", "vp_rec"], "both objects, in creation order")
check(got[0][1] == b"\x09\x2b", "the witness bytes are unchanged")
os.unlink(p)

# A name outside UTF-8, or NUL-padded, is a label the reader must not choke on.
raw = build([("ok", b"\x01")]).replace(b"\x00\x00\x00\x02ok", b"\x00\x00\x00\x04\xffa\x00\x00")
fd, p = tempfile.mkstemp(suffix=".ktest"); os.write(fd, raw); os.close(fd)
got = ktest.read(p)
check(len(got) == 1 and got[0][1] == b"\x01" and got[0][0].endswith("a") and "\x00" not in got[0][0],
      "a name with a stray byte and a NUL pad still yields its object", repr(got))

print("\n[the version decides the layout]")
# symArgvs and symArgvLen were added in version 2, so reading them from a version 1
# file walks two words that are not there. BOUT is the header those files carry.
p = written([("nptr", b"ab")], header=b"BOUT\n", version=1)
check(ktest.read(p)[0][1] == b"ab", "a version 1 file reads without the v2 words")
os.unlink(p)
p = written([("nptr", b"ab")], version=4)
try:
    ktest.read(p); ok = False
except ValueError:
    ok = True
check(ok, "a version this reader does not know is refused, not reinterpreted")
os.unlink(p)

print("\n[a declared length that runs past the file is malformed]")
raw = build([("nptr", b"abcdefgh")])[:-4]                     # lose half the object
fd, p = tempfile.mkstemp(suffix=".ktest"); os.write(fd, raw); os.close(fd)
try:
    ktest.read(p); ok = False
except ValueError:
    ok = True
check(ok, "a truncated file raises rather than returning short data")
os.unlink(p)

print("\n[anything else is refused rather than parsed]")
fd, p = tempfile.mkstemp(suffix=".ktest"); os.write(fd, b"NOTAKTEST" + b"\x00" * 32); os.close(fd)
try:
    ktest.read(p); ok = False
except ValueError:
    ok = True
check(ok, "a file that is not a ktest raises rather than returning garbage")
os.unlink(p)

print("\n[a record is read only when its magic is intact]")
# The driver constrains the magic last, so a path cut short mid-emission carries a
# record whose magic never got its value. Such a record must not be read.
good = struct.pack("<I", ktest.VP_MAGIC) + bytes([1, 0, 1, 1, 0, 4, 1, 1])
unobs = struct.pack("<I", ktest.VP_MAGIC) + bytes([1, 0, 0, 0, 0, 4, 2, 1])
check(ktest.record([("vp_rec", unobs)])["ret_eq"] == 2 and ktest.record([("vp_rec", unobs)])["eq"] is False,
      "ret_eq 2, a return the observation does not cover, survives decoding and is not equality")
check(ktest.record([("vp_rec", good)]) is not None, "an intact record is read")
bad = struct.pack("<I", ktest.VP_MAGIC ^ 0xFF) + good[4:]
check(ktest.record([("vp_rec", bad)]) is None, "a record with the wrong magic is not")
check(ktest.record([("nptr", good)]) is None, "and neither is one under another name")
check(ktest.record([("vp_rec", good[:6])]) is None, "nor one shorter than the record")
# The driver can emit a second record, so the last one is this path's. Falling back
# to an earlier one would answer with another call's measurement.
cut = struct.pack("<I", 0) + bytes(8)
check(ktest.record([("vp_rec", good), ("vp_rec", cut)]) is None,
      "a cut-short record is not answered from the one before it")

print(f"\n{'ALL TESTS PASSED' if not fails else 'FAILURES: ' + ', '.join(fails)} "
      f"({len(fails)} failures)")
sys.exit(1 if fails else 0)
