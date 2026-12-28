#!/usr/bin/env python3
"""The one-command driver reports what its phases did, and nothing else.

verify.py's exit status is the one the README documents: 0 for a verdict, 2 for feedback
or NO RESULT, 1 when the tool could not run. Pinned here, where possible without KLEE:

  - a refused contract on disk is reported with its recorded signal;
  - a missing candidate file is reported as such;
  - --count with no interpreter with z3 still runs differential analysis and patch
    impact analysis;
  - a count.py failure exits 1, not with the verdict alone;
  - a translation unit that does not define the function under test is a named refusal.

The checks that need KLEE derive the tlv and oobw contracts at N=2 and say so when they
skip. The fake refused contract is written at N=9 and removed.
"""
import json, os, shutil, stat, subprocess, sys, tempfile, types
# The per-candidate harness, the havoc stubs and native enumeration are the defaults; this test checks
# its mechanism without them (toys have no own PoC run): the shared harness, zero stubs, KLEE
os.environ.setdefault("VP_CANDIDATE_HARNESS", "shared")
os.environ.setdefault("VP_STUB_MODE", "off")
os.environ.setdefault("VP_ENUM_NATIVE", "0")

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")     # the target these checks are written against
os.environ.setdefault("VP_HARNESS", "reference")   # never spend agent rounds in a test
VP   = os.path.dirname(HERE)
import targetspec, engine, verify                             # noqa: E402
import synthesize                                            # noqa: E402
import contract as contract_mod                              # noqa: E402

PY = sys.executable
KLEE = L.klee()
HAVE_KLEE = os.access(KLEE, os.X_OK)
fails = []


def check(name, ok, detail=""):
    print(f"  {'ok:  ' if ok else 'FAIL:'} {name}"
          + (f"\n         {detail}" if detail and not ok else ""))
    if not ok:
        fails.append(name)


def drive(args, env=None):
    """verify.py as a user runs it: (exit, stdout+stderr)."""
    e = {k: v for k, v in os.environ.items() if k not in ("VP_PYTHON", "VP_SINK_OBJECT")}
    e.update(env or {})
    r = subprocess.run([PY, L.script("verify.py")] + args, cwd=HERE, env=e,
                       capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


def fake_interpreter(d, name, body):
    """A shell script that answers `-c "import z3"` with 0 and does `body` otherwise,
    so verify.py accepts it as the counting interpreter and count.py under it does
    whatever the check needs."""
    p = os.path.join(d, name)
    with open(p, "w") as fh:
        fh.write('#!/bin/sh\ncase "$1" in -c) exit 0;; esac\n' + body + "\n")
    os.chmod(p, stat.S_IRWXU)
    return p


# A refused contract like oobw's at N=2 in the default mode (the crash faults, the declared
# bound does not fire) but with no recorded signal. verify.py must derive BOUND_TOO_LOOSE itself.
def refused_contract(N, function="parse_tlv"):
    # The real harness digest, so verify.py replays the refusal instead of re-deriving a stale contract.
    return {
        "function": function, "bound_expression": "h_buf, h_buf + VP_N",
        "harness": {"name": "harness_reference.c",
                    "digest": contract_mod.digest(tlv.path("harness_reference.c"))},
        "sources": {}, "domain": {"input_bytes": N, "paths": 0, "exploration_completed": False,
                                  "queries": 0, "reasons": ["not run"]},
        "observation": {"bytes": [], "source": "undo log write set"},
        "coverage": {"blocks": 0, "reached": 0, "fraction": 0.0},
        "poc": {"bytes": [0] * N, "in_domain": True, "faulted": True, "declared": False,
                "checks_in_function": 1},
        "violation": {"present": False, "paths": 0, "witness": []},
        "bound_validation": {"replayed": 0, "scope": "not checked", "fires_on": 0,
                             "declared_span": N, "object_bytes": N, "missed": 0,
                             "spurious": 0, "first_missed": [], "first_spurious": []},
        "harness_unsound": False, "admitted": False,
    }


tlv = targetspec.TARGETS["tlv"]
FAKE_N = 9
fake_path = os.path.join(L.WORK, f"contract_tlv_N{FAKE_N}.json")
work9 = os.path.join(L.WORK, f"work_tlv_patched_N{FAKE_N}")
tmp = tempfile.mkdtemp(prefix="driver_", dir=HERE)

try:
    print("[the contract synthesis signal a refused contract records]")
    sig, why = synthesize.diagnose_contract(refused_contract(2))
    check("a refused contract names its signal from the JSON alone",
          sig == "BOUND_TOO_LOOSE", f"got {sig!r}")
    c = refused_contract(2)
    c["poc"]["declared"] = True
    c["domain"].update(queries=10, exploration_completed=True, paths=3)
    sig, _ = synthesize.diagnose_contract(c)
    check("a violation the domain never reaches is NO_VIOLATION, not a loose bound",
          sig == "NO_VIOLATION", f"got {sig!r}")
    check("verify.py reads a recorded signal in preference to deriving one",
          verify.contract_refusal({"refusal": {"signal": "NO_WRITE_SET", "detail": "x"},
                                 **refused_contract(2)}) == ("NO_WRITE_SET", "x"))

    print("\n[a contract on disk that contract synthesis refused, no KLEE]")
    json.dump(refused_contract(FAKE_N), open(fake_path, "w"))
    shutil.rmtree(work9, ignore_errors=True)
    rc, out = drive(["--target", "tlv", "--candidate", "patched", "--n", str(FAKE_N)])
    check("exit 2: feedback, not a verdict and not a defect", rc == 2, f"exit {rc}\n{out}")
    check("the recorded signal is printed", "BOUND_TOO_LOOSE" in out, out)
    check("it is not called 'already admitted'", "already admitted" not in out, out)
    check("it is not called a defect", "this is a defect" not in out, out)
    check("differential analysis and patch impact analysis do not run under it",
          "[2]" not in out and not os.path.isdir(work9), out)

    print("\n[a candidate that does not exist, no KLEE]")
    rc, out = drive(["--target", "tlv", "--candidate", "nosuch", "--n", str(FAKE_N)])
    check("exit 1: the tool could not run", rc == 1, f"exit {rc}\n{out}")
    check("the missing file is named in one line",
          "nosuch.c" in out and "does not exist" in out, out)
    check("nothing else was attempted", "[1]" not in out and "[2]" not in out, out)

    print("\n[--count with no interpreter with z3, no KLEE]")
    rc, out = drive(["--target", "tlv", "--candidate", "patched", "--n", str(FAKE_N),
                     "--count"], {"VP_PYTHON": "/nonexistent"})
    check("exit 1, one line, no traceback",
          rc == 1 and "Traceback" not in out and "cannot count" in out, f"exit {rc}\n{out}")
    check("the named interpreter and the reason are in the line",
          "VP_PYTHON=/nonexistent" in out and "No such file" in out, out)
    check("it is said before any phase runs", "[1]" not in out and "[2]" not in out, out)
    py, why = verify.counting_python()
    check("counting_python() itself never raises on a missing executable",
          isinstance(py, (str, type(None))) and (py or why))
    rc, out = drive(["--target", "tlv", "--candidate", "patched", "--n", str(FAKE_N)],
                    {"VP_PYTHON": "/nonexistent"})
    check("without --count the interpreter is not looked for",
          rc == 2 and "cannot count" not in out and "BOUND_TOO_LOOSE" in out,
          f"exit {rc}\n{out}")
    nz = fake_interpreter(tmp, "python-noz3", "exit 3")
    with open(nz, "w") as fh:                  # an interpreter that fails `import z3`
        fh.write("#!/bin/sh\necho 'ModuleNotFoundError: No module named z3' >&2\nexit 1\n")
    os.chmod(nz, stat.S_IRWXU)
    rc, out = drive(["--target", "tlv", "--candidate", "patched", "--n", str(FAKE_N),
                     "--count"], {"VP_PYTHON": nz})
    check("an interpreter without z3 is refused with its own error, not replaced",
          rc == 1 and "No module named z3" in out and "[1]" not in out, f"exit {rc}\n{out}")

    print("\n[what the driver makes of each child's result, no KLEE]")
    P = types.SimpleNamespace
    check("run.py refusing to judge is a refusal",
          verify.run_refusal(P(stdout="target tlv...\n", stderr="refusing to judge x.c: "
                               "x.c does not define f\n", returncode=1)).startswith(
                                   "refusing to judge x.c"))
    check("run.py refusing a rejected contract is a refusal",
          verify.run_refusal(P(stdout="", stderr="the contract was rejected, so there is "
                               "nothing to verify against.\n", returncode=1)) is not None)
    check("run.py refusing a stale contract is a refusal",
          verify.run_refusal(P(stdout="", stderr="refusing to use contract_x.json:\n  - "
                               "vul.c has changed\n", returncode=1)) is not None)
    check("a traceback from run.py is not a refusal",
          verify.run_refusal(P(stdout="", stderr="Traceback (most recent call last):\n"
                               "ValueError: function @f not found in IR\n",
                               returncode=1)) is None)
    check("count.py dying is a failed count, not a count",
          verify.count_outcome(P(stdout="target tlv, candidate noop\n", stderr="Traceback"
                                 "...\nbvcount.Unsupported: x\n", returncode=1))[0]
          == "failed")
    check("count.py exiting 0 without a cells line is a failed count",
          verify.count_outcome(P(stdout="verdict PATCH_VERIFIED\n", stderr="",
                                 returncode=0))[0] == "failed")
    check("count.py's own signal is a contradiction",
          verify.count_outcome(P(stdout="NO IMPACT: COUNT_MISMATCH\n", stderr="",
                                 returncode=1)) == ("contradicted", "COUNT_MISMATCH"))
    check("a cells line with exit 0 is a count",
          verify.count_outcome(P(stdout="cells removed=1 total=2 domain=2\n", stderr="",
                                 returncode=0)) == ("ok", None))

    print("\n[a translation unit that does not define the function under test]")
    wk = os.path.join(tmp, "caller_diff")
    try:
        engine.build_diff(tlv, tlv.path("harness_reference.c"), tlv.path("caller.c"), 2, wk)
        got = "built"
    except engine.BuildError as e:
        got = str(e)
    except Exception as e:                      # the ValueError this pins against
        got = f"{type(e).__name__}: {e}"
    check("tlv/caller.c is refused by name before the diff (BuildError)",
          "does not define parse_tlv" in got and "caller.c" in got, got)
    check("no other candidate of tlv is refused for this reason",
          all("does not define" not in open(tlv.path(f)).read()
              for f in os.listdir(tlv.directory) if f.endswith(".c")))

    if not HAVE_KLEE:
        print(f"\n[end to end: SKIPPED, no KLEE at {KLEE}]")
    else:
        env = {"VP_KLEE": KLEE}
        print("\n[end to end: run.py and verify.py on tlv and oobw at N=2]")
        cpath = os.path.join(L.WORK, "contract_tlv_N2.json")
        if not (os.path.exists(cpath) and json.load(open(cpath)).get("admitted")):
            print("         (deriving the tlv N=2 contract this needs)")
            subprocess.run([PY, L.script("contract.py"), "2"], cwd=HERE,
                           env={**os.environ, "VP_TARGET": "tlv"}, capture_output=True)
        r = subprocess.run([PY, L.script("run.py"), "caller", "-", "2"], cwd=HERE,
                           env={**os.environ, "VP_TARGET": "tlv", "VP_ZERO_SLACK": "1"},
                           capture_output=True, text=True)
        check("run.py caller: exit 1 with a named refusal and no traceback",
              r.returncode == 1 and "refusing to judge caller.c" in r.stderr
              and "does not define parse_tlv" in r.stderr and "Traceback" not in r.stderr,
              r.stderr[-400:])
        rc, out = drive(["--target", "tlv", "--candidate", "caller", "--n", "2"], env)
        check("verify.py caller: exit 1, the refusal shown, not called a defect",
              rc == 1 and "refusing to judge caller.c" in out and "not judged:" in out
              and "this is a defect" not in out, f"exit {rc}\n{out[-600:]}")

        rc, out = drive(["--target", "tlv", "--candidate", "patched", "--n", "2"], env)
        check("control: verify.py tlv patched is a verdict, exit 0",
              rc == 0 and "=== verification output: Complete fix and functionally equivalent" in out
              and "=== impact output:" not in out,
              f"exit {rc}\n{out[-400:]}")

        crash = fake_interpreter(tmp, "python-crash",
                                 "echo 'Traceback (most recent call last):' >&2\n"
                                 "echo 'bvcount.Unsupported: fake' >&2\nexit 1")
        rc, out = drive(["--target", "tlv", "--candidate", "patched", "--n", "2", "--count"],
                        {**env, "VP_PYTHON": crash})
        check("count.py dying: the verification output stands, the impact output failed, "
              "exit 1, its stderr shown",
              rc == 1 and "=== verification output: Complete fix and functionally equivalent" in out
              and "=== impact output: failed" in out and "bvcount.Unsupported: fake" in out
              and "NO RESULT" not in out, f"exit {rc}\n{out[-600:]}")
        silent = fake_interpreter(tmp, "python-silent", "echo 'verdict PATCH_VERIFIED'\nexit 0")
        rc, out = drive(["--target", "tlv", "--candidate", "patched", "--n", "2", "--count"],
                        {**env, "VP_PYTHON": silent})
        check("count.py exiting 0 with no cells line: the verification output stands, "
              "the impact output failed, exit 1",
              rc == 1 and "=== verification output: Complete fix and functionally equivalent" in out
              and "=== impact output: failed" in out and "no cells line" in out
              and "NO RESULT" not in out, f"exit {rc}\n{out[-600:]}")

        # oobw's contract is refused as BOUND_TOO_LOOSE in the default mode; derived fresh here.
        opath = os.path.join(L.WORK, "contract_oobw_N2.json")
        if os.path.exists(opath):
            os.remove(opath)
        r = subprocess.run([PY, L.script("contract.py"), "2"], cwd=HERE,
                           env={**os.environ, "VP_TARGET": "oobw"}, capture_output=True,
                           text=True)
        check("contract.py oobw: exit 1 and the refusal named BOUND_TOO_LOOSE",
              r.returncode == 1 and "refused: BOUND_TOO_LOOSE" in r.stdout, r.stdout[-500:])
        rec = json.load(open(opath)).get("refusal") if os.path.exists(opath) else None
        check("the JSON records the signal", (rec or {}).get("signal") == "BOUND_TOO_LOOSE",
              str(rec))
        rc, out = drive(["--target", "oobw", "--candidate", "patched", "--n", "2"], env)
        check("verify.py oobw patched: exit 2, the recorded signal, no 'already admitted'",
              rc == 2 and "BOUND_TOO_LOOSE" in out and "already admitted" not in out
              and "this is a defect" not in out, f"exit {rc}\n{out[-600:]}")
        os.remove(opath)
        rc, out = drive(["--target", "oobw", "--candidate", "patched", "--n", "2"], env)
        check("verify.py oobw with no contract on disk: derives, refuses, exit 2",
              rc == 2 and "BOUND_TOO_LOOSE" in out and "[1] deriving" in out,
              f"exit {rc}\n{out[-600:]}")
finally:
    for p in (fake_path,):
        if os.path.exists(p):
            os.remove(p)
    shutil.rmtree(work9, ignore_errors=True)
    shutil.rmtree(tmp, ignore_errors=True)

print(f"\n{'ALL TESTS PASSED' if not fails else 'FAILURES: ' + ', '.join(fails)} "
      f"({len(fails)} failures)")
sys.exit(1 if fails else 0)
