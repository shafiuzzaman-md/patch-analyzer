#!/usr/bin/env python3
"""test_dinames.py -- a dependency's source name and byte offset, and where both must decline.

patchdeps names a dependency structurally (`param 0.0.1`). From that come a source name
(`ctx->size`) and the offset and width the engine reads. Either may decline but neither
may be wrong. Bitfields are the hazard: clang merges them into one storage unit, so LLVM
element indices and the debug member list stop lining up.
"""
import os, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common"))
import dinames                                                                 # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(f"  {'ok:  ' if ok else 'FAIL:'} {name}"
          + (f"\n         {detail}" if detail and not ok else ""))
    if not ok:
        fails.append(name)


def compile_ll(src):
    with tempfile.TemporaryDirectory() as d:
        c, ll = os.path.join(d, "t.c"), os.path.join(d, "t.ll")
        with open(c, "w") as fh:
            fh.write(src)
        r = subprocess.run(["clang-14", "-O0", "-g", "-S", "-emit-llvm", c, "-o", ll],
                           capture_output=True, text=True)
        if r.returncode:
            return None
        with open(ll) as fh:
            return fh.read()


BITFIELDS = """
struct S { unsigned a : 3; unsigned b : 5; unsigned c; char arr[8]; };
unsigned f(struct S *s, int i) { return s->a + s->b + s->c + s->arr[i]; }
"""

print("[a struct whose bitfields make the indices disagree]")
ll = compile_ll(BITFIELDS)
if ll is None:
    print("  (clang-14 unavailable, skipped)")
else:
    d = dinames.Debug(ll)
    check("the LLVM type has three elements where the debug info lists four members",
          d.struct.get("%struct.S") == ["i8", "i32", "[8 x i8]"]
          and len(d._members(d._pointee(d.params("f")[0][1]))) == 4,
          str(d.struct.get("%struct.S")))
    # Index 1 is `c` in the LLVM type and `b` in the debug member list; the two must not be confused.
    check("the element after the bitfields is named by its LLVM index, not its "
          "member index", d.resolve("f", 0, ["0", "1"]) == "s->c",
          repr(d.resolve("f", 0, ["0", "1"])))
    check("and the one after that", d.resolve("f", 0, ["0", "2"]) == "s->arr",
          repr(d.resolve("f", 0, ["0", "2"])))
    check("a storage unit several bitfields share is declined, not guessed",
          d.resolve("f", 0, ["0", "0"]) is None, repr(d.resolve("f", 0, ["0", "0"])))
    check("an index past the end is declined", d.resolve("f", 0, ["0", "9"]) is None)
    check("no path names the parameter itself", d.resolve("f", 0, []) == "s")
    check("a second parameter is named", d.resolve("f", 1, []) == "i")
    check("render keeps the structural name as the key and leaves the undecided out",
          dinames.render(ll, "f", ["param 0.0.1", "param 0.0.0", "param 1"])
          == {"param 0.0.1": "s->c", "param 1": "i"},
          str(dinames.render(ll, "f", ["param 0.0.1", "param 0.0.0", "param 1"])))

NESTED = """
typedef struct Inner { int lo; int hi; } Inner;
struct Outer { int pad; Inner in; };
int g(struct Outer *o) { return o->in.hi + o->pad; }
"""

print("\n[a typedef and a nested struct]")
ll = compile_ll(NESTED)
if ll is None:
    print("  (clang-14 unavailable, skipped)")
else:
    d = dinames.Debug(ll)
    check("a nested member is spelled with a dot after the arrow",
          d.resolve("g", 0, ["0", "1", "1"]) == "o->in.hi",
          repr(d.resolve("g", 0, ["0", "1", "1"])))
    check("and the flat one keeps the arrow", d.resolve("g", 0, ["0", "0"]) == "o->pad",
          repr(d.resolve("g", 0, ["0", "0"])))

print("\n[a module with nothing to go on]")
check("a module without debug info yields no names, and does not raise",
      dinames.render("define i32 @f(i32 %0) {\\n  ret i32 %0\\n}\\n", "f", ["param 0"]) == {})
check("a name that is not a structural path is passed over",
      dinames.render(ll or "", "g", ["global @x", "local"]) == {})

print("\n[reading a dependency, which is done by offset and not by name]")
# The composed callee sees the program's structs only as incomplete types, so it reads
# through a char* cast at these offsets and widths.
ll = compile_ll(BITFIELDS)
if ll is None:
    print("  (clang-14 unavailable, skipped)")
else:
    d = dinames.Debug(ll)
    check("a member after a bitfield is at the offset the debug info records, "
          "not the one its index suggests", d.access("f", 0, ["0", "1"]) == (4, 4, True),
          str(d.access("f", 0, ["0", "1"])))
    check("an array member is declined: it is not one integer",
          d.access("f", 0, ["0", "2"]) is None)
    check("a bitfield is declined: its offset is not on a byte boundary",
          d.access("f", 0, ["0", "0"]) is None)
    # a pointer field and a load through it share a structural name, so a pointer gets no slot
    check("a pointer is declined, although it is scalar",
          d.access("f", 0, []) is None, str(d.access("f", 0, [])))
    check("and a plain integer parameter", d.access("f", 1, []) == (0, 4, False),
          str(d.access("f", 1, [])))

ll = compile_ll(NESTED)
if ll is None:
    print("  (clang-14 unavailable, skipped)")
else:
    d = dinames.Debug(ll)
    check("offsets add through a nested struct", d.access("g", 0, ["0", "1", "1"]) == (8, 4, True),
          str(d.access("g", 0, ["0", "1", "1"])))
    check("the first member is at zero", d.access("g", 0, ["0", "0"]) == (0, 4, True))
    check("a member that is itself a struct is declined",
          d.access("g", 0, ["0", "1"]) is None)

STRADDLE = """
typedef struct { unsigned a : 3; unsigned b : 30; unsigned c; unsigned d; } T;
struct N { unsigned a : 3; unsigned b : 30; unsigned c; unsigned d; };
int f(T *t) { return t->c + t->d + (int)t->a; }
int h(struct N *n) { return n->c + n->d + (int)n->a; }
"""

print("\n[a bitfield run that does not fit one storage unit]")
# `b` does not fit beside `a`, so clang starts a second storage unit. The element count
# cannot be checked for a tag-less `typedef struct`, so the answer is withheld.
ll = compile_ll(STRADDLE)
if ll is None:
    print("  (clang-14 unavailable, skipped)")
else:
    d = dinames.Debug(ll)
    anon = [d.resolve("f", 0, ["0", str(i)]) for i in range(4)]
    check("a tag-less typedef struct whose bitfields straddle is declined, not shifted",
          all(x is None for x in anon), str(anon))
    check("and nothing is offered to read either",
          all(d.access("f", 0, ["0", str(i)]) is None for i in range(4)))
    named = [d.resolve("h", 0, ["0", str(i)]) for i in range(4)]
    check("the identically laid out tagged struct is declined too, by the count check",
          all(x is None for x in named), str(named))

print("\n[the check the engine writes for the wrapper]")
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common"))
import types, tempfile                                                         # noqa: E402
import engine                                                                  # noqa: E402
ll = compile_ll(BITFIELDS)
if ll is None:
    print("  (clang-14 unavailable, skipped)")
else:
    t = types.SimpleNamespace(function="f", params=[("struct S *", "a_s"), ("int", "a_i")])
    with tempfile.TemporaryDirectory() as w:
        dd, ids, skip = engine.dep_header(t, ll, ["param 0.0.1"], w)
        body = open(os.path.join(w, "vp_deps.h")).read() if ids else ""
        check("a measurable dependency gets a slot and the build is told",
              ids == ["param 0.0.1"] and dd == ["VP_HAVE_DEPS=1"] and skip == [],
              str((ids, dd, skip)))
        check("the read goes through char* at the recorded offset, guarded on the pointer",
              "if (a_s) vp_dep_note(0," in body and "(const char *)(a_s) + 4" in body
              and "const uint32_t *" in body, body)
        check("the header fixes the same slot count the runtime has",
              f"#define VP_MAXDEP {engine.MAXDEP}" in body, body)
    # The runtime and the composed callee each declare VP_MAXDEP; the two must agree.
    import re as _re                                                           # noqa: E402
    rt = open(os.path.join(os.path.dirname(HERE), "runtime", "vp_probes.c")).read()
    m = _re.search(r"^#define VP_MAXDEP (\d+)$", rt, _re.M)
    check("and the runtime's own default is that same number",
          bool(m) and int(m.group(1)) == engine.MAXDEP,
          f"runtime says {m.group(1) if m else 'nothing'}, engine says {engine.MAXDEP}")
    with tempfile.TemporaryDirectory() as w:
        check("a bitfield is not measured, claims no slot, and is reported as skipped",
              engine.dep_header(t, ll, ["param 0.0.0"], w) == ([], [], ["param 0.0.0"]))
        check("nor is an array member",
              engine.dep_header(t, ll, ["param 0.0.2"], w) == ([], [], ["param 0.0.2"]))
        check("nothing to measure defines nothing, so the build is the one it was",
              engine.dep_header(t, ll, [], w) == ([], [], [])
              and not os.path.exists(os.path.join(w, "vp_deps.h")))

print(f"\n{'ALL TESTS PASSED' if not fails else str(len(fails)) + ' FAILURE(S)'}"
      f" ({len(fails)} failures)")
sys.exit(1 if fails else 0)
