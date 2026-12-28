#!/usr/bin/env python3
"""test_program_output.py -- what the program writes never stops the tool or reads as its answer.

The function under test and the harness share standard output with the native drivers the
tool reads: the replays, the admission run, the declaration probe and the crashing-input
search. They may write any bytes there, with or without a newline, and a line shaped like a
record, so the drivers answer on a stream of their own. KLEE's messages and the search under
the sanitizer carry the program's bytes too, and are read leniently, and what the program
writes to stderr in the default runtime's replay stays out of the phase's own output.

The answers are read one per input. A line the replay skips keeps its place, and the bound
validation refuses it by name. A program that ends a run part way, by an exit or a crash,
is refused by name too, in the replays and in the admission run alike.
"""
import os, shutil, stat, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
VP = os.path.dirname(HERE)
sys.path[:0] = [VP, os.path.join(VP, "common"), os.path.join(VP, "contract_synthesis")]
os.environ["VP_SINK_OBJECT"] = "1"
import targetspec, engine                                     # noqa: E402
import contract as C                                          # noqa: E402
import from_task                                              # noqa: E402

fails = 0


def check(what, ok, detail=""):
    global fails
    print(("  ok:   " if ok else "  FAIL: ") + what + (f"   {detail}" if detail and not ok else ""))
    fails += not ok


N = 2
# Reads in[in[0]], past the two-byte object once in[0] >= 2. On the way it writes to standard
# output as in[1] selects: digits with no newline, bytes that are not UTF-8, a line shaped
# like a record, two integers and then words, and the same past stdio.
VUL = r"""#include <stdio.h>
#include <unistd.h>
int peek(const unsigned char *a_in)
{
	switch (a_in[1]) {
	case 0: printf("%u", a_in[0] + 1u); break;
	case 1: fputs("\xff\xfe", stdout); break;
	case 2: fputs("1 1 0 0 0 0 0\n", stdout); break;
	case 3: fputs("1 2 three\n", stdout); break;
	case 4: if (write(1, "0 1", 3) < 0) return -1; break;
	}
	return a_in[a_in[0]];
}
"""
# The harness writes too, in its setup and around the call.
SINK_HARNESS = r"""#include <stdio.h>
#include "vp_harness.h"
int peek(const unsigned char *a_in);
static unsigned char *h;
void vp_harness_setup(void)
{
	printf("%d", 3);
	fputs("\xff\xfe", stdout);
	h = vp_sink_object();
	vp_bound_set(h, h + VP_S);
}
int vp_harness_call(void) { int r = peek(h); printf("%d", 7); return r; }
"""
EXITS = SINK_HARNESS.replace("vp_bound_set(h, h + VP_S);",
                             "vp_bound_set(h, h + VP_S);\n\tif (h[0] == 7)\n\t\tklee_silent_exit(0);")
PLAIN_HARNESS = r"""#include <stdio.h>
#include "vp_harness.h"
int peek(const unsigned char *a_in);
static unsigned char h[VP_N + 8];
void vp_harness_setup(void)
{
	fputs("\xff 1 2 3 4\n", stdout);
	klee_make_symbolic(h, sizeof h, "in");
	vp_bound_set(h, h + VP_N);
}
int vp_harness_call(void) { printf("%d", 9); return peek(h); }
"""
# For the admission run: a harness that ends the run on one input, one that also makes a
# second object symbolic (so the domain is sampled, not enumerated), and one that crashes.
ADMIT_EXITS = PLAIN_HARNESS.replace("vp_bound_set(h, h + VP_N);",
                                    "vp_bound_set(h, h + VP_N);\n\tif (h[0] == 7)\n\t\tklee_silent_exit(0);")
ADMIT_EXITS_SAMPLED = ADMIT_EXITS.replace("static unsigned char h[VP_N + 8];",
                                          "static unsigned char h[VP_N + 8];\nstatic int other;").replace(
    "klee_make_symbolic(h, sizeof h, \"in\");",
    "klee_make_symbolic(h, sizeof h, \"in\");\n\tklee_make_symbolic(&other, sizeof other, \"other\");")
ADMIT_ABORTS = "#include <stdlib.h>\n" + PLAIN_HARNESS.replace(
    "vp_bound_set(h, h + VP_N);", "vp_bound_set(h, h + VP_N);\n\tif (h[0] == 9)\n\t\tabort();")
# For the default runtime's replay: a function that writes bytes that are not UTF-8 to stderr
# on every call, and exits on an input whose second byte is 9.
VUL_STDERR = r"""#include <stdio.h>
#include <stdlib.h>
int peek(const unsigned char *a_in)
{
	fputs("\xff\xfe\n", stderr);
	if (a_in[1] == 9)
		exit(0);
	return a_in[a_in[0]];
}
"""


def write(path, text):
    with open(path, "w") as fh:
        fh.write(text)
    return path


def inputs():
    """Every selector, each with two reads inside the object and one past it."""
    return [bytes([k, sel]) for sel in range(5) for k in (0, 1, 5)]


tmp = tempfile.mkdtemp(prefix="vp_progout_")
try:
    tdir = os.path.join(tmp, "peek")
    os.makedirs(tdir)
    write(os.path.join(tdir, "vul.c"), VUL)
    spec = {"name": "peek", "function": "peek", "ret": "int",
            "params": [["const unsigned char *", "a_in"]], "sink_arg": 0, "dir": "peek",
            "headers": [], "vulnerable": "vul.c", "runtime": "object-gated",
            "replay_call": "{ vp_obs = peek_vul(VPBUF); }"}
    target = targetspec._from_dict(spec, tmp)

    print("[the object-gated replay, the function and the harness writing on every input]")
    harness = write(os.path.join(tdir, "harness.c"), SINK_HARNESS)
    binary, _ = C._build_replay_sink(target, harness, N, os.path.join(tmp, "sink"))
    ins = inputs()
    try:
        got = list(C._replay_lines(binary, [w.hex() for w in ins], os.path.join(tmp, "r1")))
    except Exception as e:                       # the decode or parse error this pins against
        got = e
    check("every input is answered, whatever the program printed",
          isinstance(got, list) and len(got) == len(ins), repr(got)[:300])
    if isinstance(got, list) and len(got) == len(ins):
        bad = [(w.hex(), r.declared, r.faulted) for w, r in zip(ins, got)
               if (r.declared, r.faulted) != ((w[0] >= 2),) * 2]
        check("and each answer is the driver's: the bound and the hardware fire past the object",
              not bad, str(bad[:4]))
    out = open(os.path.join(tmp, "r1", "out.txt"), "rb").read()
    check("nothing the program wrote reaches the answers",
          b"\xff" not in out and b"three" not in out and len(out.splitlines()) == len(ins), repr(out[:120]))
    try:
        got = list(C._replay_lines(binary, ["", "0000"], os.path.join(tmp, "r2")))
        check("an empty line is answered too, and keeps its place",
              len(got) == 2 and got[0] is None and got[1] is not None, repr(got))
    except engine.BuildError as e:
        check("an empty line is answered too, and keeps its place", False, str(e))

    print("\n[a witness line the replay cannot take: an object whose name holds whitespace]")
    def obj(k):
        """The engine's object as a path's ktest holds it, redzones and all, reading in[k]."""
        return ("vp_sink", bytes(engine.RZ) + bytes([k, 0]) + bytes(engine.RZ))
    spaced = [obj(0), ("my obj", b"\x01")]
    try:
        got = list(C._replay_lines(binary, [C._witness_line(spaced), C._witness_line([obj(5)])],
                                   os.path.join(tmp, "r4")))
        check("keeps its place, so the next witness's answer is not read as its own",
              len(got) == 2 and got[0] is None and (got[1].declared, got[1].faulted) == (1, 1), repr(got))
    except Exception as e:
        check("keeps its place, so the next witness's answer is not read as its own", False, repr(e)[:300])
    sink = {"other_symbolic": 1, "allocation_bytes": N + 2 * engine.RZ, "E_is_object_end": True}
    for where, order in (("first", (spaced, [obj(5)])), ("last", ([obj(5)], spaced))):
        what = f"the bound validation refuses it by name ({where}), not passing on what was left"
        ktests = [(objs, {"viol_v": objs is not spaced, "ktest": f"test00000{i + 1}"})
                  for i, objs in enumerate(order)]
        try:
            bv = C.validate_bound_sink(target, harness, N, ktests, os.path.join(tmp, "bv"), N, sink)
            check(what, False, f"replayed {bv['replayed']}, compared {bv['witness_replayed']}")
        except engine.BuildError as e:
            check(what, "could not take the line for input '0000'" in str(e), str(e))

    print("\n[a harness that ends the process part way through]")
    exits = write(os.path.join(tdir, "harness_exits.c"), EXITS)
    binary, _ = C._build_replay_sink(target, exits, N, os.path.join(tmp, "exits"))
    try:
        list(C._replay_lines(binary, ["0000", "0700", "0100"], os.path.join(tmp, "r3")))
        check("is refused by name", False)
    except engine.BuildError as e:
        msg = str(e)
        check("is refused by name, at the input it exited on",
              "1 record(s) for 3 input(s)" in msg and "input 2 of 3, '0700'" in msg, msg)
        check("and the refusal says what ends a replay", "klee_silent_exit" in msg, msg)

    print("\n[the declaration probe, the harness writing in its setup]")
    try:
        sink = C.declared_span(target, harness, N, os.path.join(tmp, "probe"))
        check("the probe's answer is read whole",
              sink["span"] == N and sink["decl_err"] == 0 and sink["declared"]["bytes"] == 0, str(sink)[:200])
    except Exception as e:
        check("the probe's answer is read whole", False, repr(e)[:300])

    print("\n[the replay and the admission run of the default runtime]")
    os.environ.pop("VP_SINK_OBJECT")
    try:
        binary, _ = C._build_replay(target, os.path.join(tmp, "plain"))
        got = list(C._replay(binary, ins, os.path.join(tmp, "plain"), N))
        check("the replay answers every input with its own two bits",
              got == [((w[0] >= 2),) * 2 for w in ins], str(got)[:300])
    except Exception as e:
        check("the replay answers every input with its own two bits", False, repr(e)[:300])
    plain = write(os.path.join(tdir, "harness_plain.c"), PLAIN_HARNESS)
    try:
        admit = C._build_admit(target, plain, N, os.path.join(tmp, "admit"))
        got = C._admit_lines(admit, ins[:3])
        check("the admission run answers every input", got == [(0, 0, 0, 0)] * 3, str(got))
        adm = C.admission(admit, N, os.path.join(tmp, "admit"), bytes(N))
        check("and counts the domain", adm["counted"] and adm["inputs"] == 1 << (8 * N), str(adm)[:300])
    except Exception as e:
        check("the admission run answers every input", False, repr(e)[:300])

    print("\n[the admission run, the harness ending it part way]")
    for i, (what, text, poc, words) in enumerate((
            ("an enumeration it ends is refused, not read as a count", ADMIT_EXITS, bytes(N),
             ("before every input of the domain", "klee_silent_exit")),
            ("a reported input it ends on is refused, naming it", ADMIT_EXITS, bytes([7, 0]),
             ("input 1 of 1, '0700'", "klee_silent_exit")),
            ("a sample it ends is refused, not read as free of assumes", ADMIT_EXITS_SAMPLED, bytes(N),
             ("of 4096", "klee_silent_exit")),
            ("an enumeration it crashes is refused, saying how", ADMIT_ABORTS, bytes(N), ("SIGABRT",)))):
        work = os.path.join(tmp, f"admit{i}")
        try:
            admit = C._build_admit(target, write(os.path.join(tdir, "h_admit.c"), text), N, work)
            adm = C.admission(admit, N, work, poc)
            check(what, False, str(adm)[:300])
        except engine.BuildError as e:
            check(what, all(w in str(e) for w in words), str(e)[:300])
        except Exception as e:
            check(what, False, f"{type(e).__name__}: {e}"[:300])

    print("\n[the default runtime's replay, the function writing to stderr and exiting]")
    tdir2 = os.path.join(tmp, "peek2")
    os.makedirs(tdir2)
    write(os.path.join(tdir2, "vul.c"), VUL_STDERR)
    target2 = targetspec._from_dict(dict(spec, name="peek2", dir="peek2"), tmp)
    work = os.path.join(tmp, "plain2")
    binary, _ = C._build_replay(target2, work)
    # a phase that replays two inputs, read as verify.run reads one: as text, strictly
    phase = ("import sys; sys.path[:0] = sys.argv[3:]; import contract; "
             "print(list(contract._replay(sys.argv[1], [bytes(2), bytes([5, 0])], sys.argv[2], 2)))")
    try:
        r = subprocess.run([sys.executable, "-c", phase, binary, work] + sys.path[:3],
                           capture_output=True, text=True)
        check("what it writes to stderr stays out of the phase's output",
              r.returncode == 0 and r.stdout.strip() == "[(0, 0), (1, 1)]", (r.stdout + r.stderr)[-300:])
    except UnicodeDecodeError as e:
        check("what it writes to stderr stays out of the phase's output", False, str(e))
    try:
        list(C._replay(binary, [bytes(2), bytes([0, 9]), bytes([1, 0])], work, 2))
        check("an input it exits on is refused, naming it", False)
    except engine.BuildError as e:
        check("an input it exits on is refused, naming it",
              "1 record(s) for 3 input(s)" in str(e) and "input 2 of 3, '0009'" in str(e), str(e))
    os.environ["VP_SINK_OBJECT"] = "1"

    print("\n[KLEE's own messages, which carry the program's text]")
    fake = write(os.path.join(tmp, "klee"), "#!/bin/sh\nprintf 'KLEE: ERROR: ASSERTION FAIL: c != \\377\\n' >&2\n")
    os.chmod(fake, os.stat(fake).st_mode | stat.S_IEXEC)
    real = engine.KLEE
    engine.KLEE = fake
    try:
        facts, paths, _ = engine.run_klee(os.path.join(tmp, "none.bc"), os.path.join(tmp, "kout"))
        check("a byte that is not UTF-8 is read, not raised", not paths and not facts["exploration_completed"])
    except Exception as e:
        check("a byte that is not UTF-8 is read, not raised", False, repr(e)[:300])
    finally:
        engine.KLEE = real

    print("\n[the crashing-input search, the function writing to standard error under the sanitizer]")
    module = ('#include <stdio.h>\n#line 100 "x.c"\nint f(const unsigned char *s)\n{\n'
              '    fputs("\\xff\\xfe\\n", stderr);\n    return s[2];\n}\n')
    try:
        found, _ = from_task.find_poc(tmp, "int", "f", [("const unsigned char *", "s")], 0, None,
                                      module, "x.c", at_line=103, lengths=(2,))
        check("the read past the object is found", 2 in found, str(found))
    except Exception as e:
        check("the read past the object is found", False, repr(e)[:300])
    # A flag line on every call, ahead of the driver's own; only the tenth candidate, 0002, reads past.
    module = ('#include <unistd.h>\n#line 100 "y.c"\nint f(const unsigned char *s)\n{\n'
              '    if (write(1, "1\\n", 2) < 0) return -1;\n    return s[0] == 0 && s[1] == 2 ? s[5] : 0;\n}\n')
    try:
        found, _ = from_task.find_poc(tmp, "int", "f", [("const unsigned char *", "s")], 0, None,
                                      module, "y.c", at_line=None, lengths=(2,))
        check("and what the function prints is not read as the driver's fault flag",
              found.get(2) == "0002", str(found))
    except Exception as e:
        check("and what the function prints is not read as the driver's fault flag", False, repr(e)[:300])
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("\n%s (%d failures)" % ("FAILURES" if fails else "ALL TESTS PASSED", fails))
sys.exit(1 if fails else 0)
