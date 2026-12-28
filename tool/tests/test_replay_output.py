"""The native replay tolerates what the function under test writes to standard output:
bytes that are not UTF-8 and lines that are not records. A record count that does not
match the inputs is refused by name rather than read out of line, and an input the driver
skips keeps its place. The same holds for the default runtime's replay and admission run;
a reported input the driver cannot take is outside the domain; a harness that makes more
symbolic than the search can span is refused before any run; and a domain's size is
written and read back however many digits it has."""
import os, subprocess, sys, stat, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, ".."), os.path.join(HERE, "..", "common"),
                os.path.join(HERE, "..", "contract_synthesis")]
import contract, engine

fails = 0
def check(what, ok):
    global fails
    print(("  ok:   " if ok else "  FAIL: ") + what)
    fails += not ok

def fake(body, head=b"cat > /dev/null\n"):
    d = tempfile.mkdtemp(); p = os.path.join(d, "replay")
    with open(p, "wb") as fh:
        fh.write(b"#!/bin/sh\n" + head + b"printf '" + body + b"'\n")
    os.chmod(p, os.stat(p).st_mode | stat.S_IEXEC)
    return p, d

binary, d = fake(b"trace \\377\\376 from F\\n1 1 -8 3 0 0 0\\n0 0 -1 2 0 0 0\\nskip\\n")
recs = list(contract._replay_lines(binary, ["00", "01", "zz"], os.path.join(d, "w")))
check("bytes that are not UTF-8 do not stop the replay", True)
check("lines that are not records are left out, and a skipped input keeps its place",
      [r and (r.declared, r.faulted) for r in recs] == [(1, 1), (0, 0), None])

binary, d = fake(b"1 1\\n")
try:
    list(contract._replay_lines(binary, ["00", "01"], os.path.join(d, "w")))
    check("a missing record is refused by name", False)
except engine.BuildError as e:
    check("a missing record is refused by name", "record(s) for 2 input(s)" in str(e))

# two integers then words, a doubled sign, a superscript digit, frames that are not hex, nine integers
binary, d = fake(b"1 2 three\\n--1 2 0 0 0 0 0\\n1 \\302\\262 0 0 0 0 0\\n1 1 0 0 0 0 0 bt=zz\\n"
                 b"0 1 2 3 4 5 6 7 8\\n1 1 4 0 0 0 0 bt=401136\\n")
try:
    recs = list(contract._replay_lines(binary, ["00"], os.path.join(d, "w"), full=True))
    check("a line shaped partly like a record is not one, and never raises",
          [(r.declared, r.faulted, r.frames) for r in recs] == [(1, 1, [0x401136])])
except (ValueError, engine.BuildError):
    check("a line shaped partly like a record is not one, and never raises", False)

binary, d = fake(b"1 1 0 0 0 0 0\\n0 0 0 0 0 0 0\\n")
try:
    list(contract._replay_lines(binary, ["00"], os.path.join(d, "w")))
    check("more records than inputs is refused by name", False)
except engine.BuildError as e:
    check("more records than inputs is refused by name", "2 record(s) for 1 input(s)" in str(e))

binary, d = fake(b"\\377 1 1 0 0 0 0 0\\n", head=b"")
os.environ["VP_REPLAY_TIME"] = "2"
with open(binary, "ab") as fh:
    fh.write(b"while :; do :; done\n")
try:
    list(contract._replay_lines(binary, ["00", "01"], os.path.join(d, "w")))
    check("a replay that hangs after bytes that are not UTF-8 names the input", False)
except engine.BuildError as e:
    check("a replay that hangs after bytes that are not UTF-8 names the input", "input 2 of 2" in str(e))
finally:
    os.environ.pop("VP_REPLAY_TIME")

binary, d = fake(b"skip\\n0 0 0 0 0 0 0\\n1 1 0 0 0 0 0\\n")
check("so does a skip ahead of two records",
      [r and r.declared for r in contract._replay_lines(binary, ["", "00", "01"], os.path.join(d, "w"))]
      == [None, 0, 1])

binary, d = fake(b"\\377\\376\\nhello world\\n1 0\\n")
check("the default runtime's replay reads its two bits and nothing else",
      list(contract._replay(binary, [b"\x00\x00"], d, 2)) == [(1, 0)])
binary, d = fake(b"skip\\n1 0\\n")
check("and keeps the place of an input it skips",
      list(contract._replay(binary, [b"\x00" * 4096, b"\x00\x00"], d, 2)) == [None, (1, 0)])


def raises(what, fn, *words):
    """fn() raises engine.BuildError naming every word; any other outcome fails."""
    try:
        fn()
        got = "nothing was raised"
    except engine.BuildError as e:
        got = "" if all(w in str(e) for w in words) else str(e)
    except Exception as e:
        got = f"{type(e).__name__}: {e}"
    check(what, not got)
    if got:
        print("        " + got[:300])


binary, d = fake(b"1 0\\n")
raises("the default runtime's replay names the input it exited on",
       lambda: list(contract._replay(binary, [b"\x00\x00", b"\x00\x01"], d, 2)),
       "1 record(s) for 2 input(s)", "input 2 of 2, '0001'", "klee_silent_exit")
binary, d = fake(b"1 0\\nskip\\n1 0\\n")
raises("and refuses more answers than inputs, though the inputs ran out first",
       lambda: list(zip([b"\x00\x00"], contract._replay(binary, [b"\x00\x00"], d, 2), strict=True)),
       "3 record(s) for 1 input(s)")
binary, d = fake(b"1 0\\n", head=b"cat > /dev/null\nkill -SEGV $$\n")
raises("and says why its driver stopped, rather than raising CalledProcessError",
       lambda: list(contract._replay(binary, [b"\x00\x00"], d, 2)), "SIGSEGV")
binary, d = fake(b"1 0\\n", head=b"cat > /dev/null\nprintf '\\377\\376 from F\\n' >&2\n")
child = subprocess.run(
    [sys.executable, "-c", "import sys; sys.path[:0] = sys.argv[3:]; import contract; "
                           "print(list(contract._replay(sys.argv[1], [b'\\0\\0'], sys.argv[2], 2)))",
     binary, d] + sys.path[:3], capture_output=True)
try:
    out = child.stdout.decode() + child.stderr.decode()      # strictly, as verify.run reads a phase
    check("what the program writes to stderr stays in the replay, out of the phase's output",
          child.returncode == 0 and out.strip() == "[(1, 0)]")
except UnicodeDecodeError:
    check("what the program writes to stderr stays in the replay, out of the phase's output", False)

binary, d = fake(b"\\377 1 2 3 4\\n9 0 0 0 0\\n0 0 0 0\\n")
check("and so does its admission run", contract._admit_lines(binary, [b"\x00\x00"]) == [(0, 0, 0, 0)])
binary, d = fake(b"")
raises("a reported input the admission run does not answer is refused by name",
       lambda: contract.admission(binary, 2, d, b"\x00\x00"), "input 1 of 1, '0000'", "klee_silent_exit")
binary, d = fake(b"skip\\n0 0 0 0\\n")
raises("as is more than one answer to it",
       lambda: contract.admission(binary, 2, d, b"\x00\x00"), "answered 2 time(s) for 1 input(s)")
binary, d = fake(b"0 0 0 0\\n", head=b"cat > /dev/null\nkill -ABRT $$\n")
raises("and a harness that crashes on it, rather than CalledProcessError",
       lambda: contract.admission(binary, 2, d, b"\x00\x00"), "input 1 of 1", "SIGABRT")
# "-" answers what it reads, here the first seven inputs only; the enumeration ends without its summary
binary, d = fake(b"", head=b'[ "$1" = - ] && head -n 7 | sed "s/.*/0 0 0 0/"\n')
raises("an enumeration the harness ends early is refused, not read as a count",
       lambda: contract.admission(binary, 2, d, b"\x00\x00"), "before every input of the domain", "klee_silent_exit")
raises("and so is a sample it answers in part, not read as an assume-free domain",
       lambda: contract.admission(binary, 4, d, bytes(4)), "input 8 of 4096")

class Tgt:
    function = "f"; report = {"frame": [0, "f", "f.c", 10], "file": "f.c"}
    params = [("char *", "a_s"), ("int", "a_n")]; sink_arg = 0
    directory = tempfile.mkdtemp(); vulnerable = "vul.c"
    def poc_for(self, n): return b""
    def sink_bytes(self, n): return n

real = (contract._build_replay_sink, contract._replay_lines, contract.sink_mode, contract._build_replay,
        contract._replay, contract.declared_span, engine.input_layout, engine.check_harness, engine.build_spec)
try:
    contract._build_replay_sink = lambda *a, **k: ("bin", 3)
    contract._replay_lines = lambda *a, **k: iter(())
    contract.sink_mode = lambda: True
    got = contract.reproduce_poc(Tgt(), 2, tempfile.mkdtemp(), 2)
    check("a reported input the driver skips is outside the domain, not an error",
          got["in_domain"] is False and got["faulted"] is False)
    try:
        contract.search_poc_sink(Tgt(), "h.c", 2, tempfile.mkdtemp(),
                                 sink_info={"declared": {"bytes": contract.SEARCH_EXTRA_CAP + 1}})
        check("an oversized search is refused by name", False)
    except engine.BuildError as e:
        check("an oversized search is refused by name", "more than the search" in str(e))
    ran = []
    engine.input_layout = lambda *a, **k: ("PREFIX", "")
    engine.check_harness = lambda *a, **k: None
    engine.build_spec = lambda *a, **k: ran.append(1)
    contract.declared_span = lambda *a, **k: {"span": 2, "decl_err": 0, "other_symbolic": 1,
                                              "declared": {"bytes": contract.SEARCH_EXTRA_CAP + 1}}
    try:
        contract._derive_sink(Tgt(), "h.c", 2, tempfile.mkdtemp(), 60, ())
        check("and the harness is refused before any run", False)
    except engine.BuildError as e:
        check("and the harness is refused before any run", "more than the search" in str(e) and not ran)
    contract.sink_mode = lambda: False
    contract._build_replay = lambda *a, **k: ("bin", 2)
    contract._replay = lambda *a, **k: iter(())
    got = contract.reproduce_poc(Tgt(), 2, tempfile.mkdtemp(), 2)
    check("so is one the default runtime's driver skips", got["in_domain"] is False and got["faulted"] is False)
finally:
    (contract._build_replay_sink, contract._replay_lines, contract.sink_mode, contract._build_replay,
     contract._replay, contract.declared_span, engine.input_layout, engine.check_harness, engine.build_spec) = real

# The domain's size at the patch-blind run's widths, the declared
# extra at its cap: written as synthesize writes an admitted contract, then read back and
# printed by a fresh process that imports the layout first, as every phase does.
READ = ("import json, sys; sys.path[:0] = sys.argv[2:]; {}d = json.load(open(sys.argv[1]))['domain']; "
        "print(d['space'].bit_length() - 1, f\"{{d['inputs']}}\" == str(d['space']))")
for N, extra in ((8192, 0), (802, contract.SEARCH_EXTRA_CAP), (1024, contract.SEARCH_EXTRA_CAP)):
    path = os.path.join(tempfile.mkdtemp(), "contract.json")
    what = f"a domain of {N} + {extra} bytes is written, read back and printed by a phase"
    try:
        adm = contract._admission_sink(N, {"checked": True}, {"declared": {"bytes": extra}, "other_symbolic": 1})
        contract.write_contract({"domain": {"space": adm["space"], "inputs": adm["inputs"]}}, path)
        r = subprocess.run([sys.executable, "-c", READ.format("import vp_layout; "), path] + sys.path[:3],
                           capture_output=True, text=True)
        check(what, r.returncode == 0 and r.stdout.split() == [str(8 * (N + extra)), "True"]
              and len(contract.admission_text(adm, N)) > 4300)
        if r.returncode:
            print("        " + r.stderr.strip()[-300:])
    except ValueError as e:
        check(what, False)
        print(f"        {e}"[:300])
if hasattr(sys, "get_int_max_str_digits"):
    r = subprocess.run([sys.executable, "-c", READ.format(""), path], capture_output=True, text=True)
    check("which without the layout this Python refuses, so the check above is not idle",
          r.returncode != 0 and "int_max_str_digits" in r.stderr)

print("\n%s (%d failures)" % ("FAILURES" if fails else "ALL TESTS PASSED", fails))
sys.exit(1 if fails else 0)
