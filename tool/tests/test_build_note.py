#!/usr/bin/env python3
"""test_build_note.py -- a candidate whose PoC build fails is judged on the contract's harness H, and the
report says so plainly (if the candidate's program does not build, H_p is H, and the verdict records it).
One candidate calls pdf_ps_name_cmp, which neither the program nor the candidate defines, so its PoC build
does not link. Another PoC build fails for every version, the vulnerable one
too (vp_sink_local); that failure is not the candidate's, and the note must not say it is.
Host only. Ends with ALL TESTS PASSED."""
import json, os, sys, tempfile, types
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402,F401
for sub in ("contract_synthesis", "differential_analysis"):
    sys.path.insert(0, os.path.join(SRC, sub))
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
import own_harness, record_run                                               # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


VUL = "int put(unsigned char *buf, int n)\n{\n\tif (n > 7)\n\t\treturn 0;\n\tbuf[n] = 1;\n\treturn 1;\n}\n"
CAND = VUL.replace("if (n > 7)", "if (helper_cmp(n, 7) > 0)")
LD = ("/src/prog/./f.c:390: undefined reference to `helper_cmp'\n"
      "/usr/bin/ld: /src/prog/./f.c:412: undefined reference to `helper_cmp'\n")
d = tempfile.mkdtemp(prefix="vp_test_build_note_", dir=os.environ.get("TMPDIR"))   # the work stays
for name, text in (("vul.c", VUL), ("cand.c", CAND)):
    with open(os.path.join(d, name), "w") as fh:
        fh.write(text)
target = types.SimpleNamespace(directory=d, vulnerable="vul.c", function="put", path=lambda f: os.path.join(d, f))
H = os.path.join(d, "harness.c")
with open(H, "w") as fh:
    fh.write("/* the contract's harness */\n")


def own(cand, status, reason=""):
    os.makedirs(os.path.join(d, f"own_{cand}"), exist_ok=True)
    with open(os.path.join(d, f"own_{cand}", "own_capture.json"), "w") as fh:
        json.dump({"status": status, "reason": reason}, fh)


def summary(why_text):
    """record_run's summary word for a judge whose HARNESS line carries why_text as run.py prints it."""
    tr = ("NO VERDICT: CALL_NOT_OBSERVED   [PARTIAL]\n"
          f"HARNESS: shared_harness ({' '.join(why_text.split())[:240]})\n")
    try:
        return record_run.harness_word(record_run.verdict_line(tr) or {})
    except AttributeError as e:
        return str(e)


print("[the candidate's program does not build; the vulnerable program's own run does]")
own("cand", "no-build", LD)
own(own_harness.VUL_AGAIN, "ok")
r = own_harness.build(target, "cand", H, 1, "C_vul", os.path.join(d, "w1"))
why = r.get("why") or ""
check("no own harness, cause CANDIDATE_NO_BUILD (no fallback to H: the candidate is undecided)",
      r.get("harness") == "shared_harness" and r.get("cause") == "CANDIDATE_NO_BUILD", str(r))
check("the reason says plainly that the candidate's program does not build",
      why.startswith("the candidate's program does not build") and "judged on" not in why, why)
check("it ends with the build's first error line only",
      why.endswith("(no-build: /src/prog/./f.c:390: undefined reference to `helper_cmp')"), why)

print("\n[the PoC build fails with the vulnerable version's F too: the failure is not the candidate's]")
own(own_harness.VUL_AGAIN, "no-build", "/src/prog/./f.c:171: undefined reference to `vp_sink_local'\n")
r2 = own_harness.build(target, "cand", H, 1, "C_vul", os.path.join(d, "w2"))
why2 = r2.get("why") or ""
check("no own harness, cause CANDIDATE_HARNESS_NOT_ADMITTED (the build failure is not the candidate's)",
      r2.get("harness") == "shared_harness" and r2.get("cause") == "CANDIDATE_HARNESS_NOT_ADMITTED", str(r2))
check("the reason does not say the candidate's program does not build",
      why2.startswith("the PoC build fails with the vulnerable version's F too, so the failure is not the "
                      "candidate's") and "program does not build" not in why2, why2)

print("\n[the summary line]")
check("the summary says the candidate's program does not build",
      summary(why) == " shared_harness (the candidate's program does not build)", summary(why))
check("and where the vulnerable version's build fails too, that",
      summary(why2) == " shared_harness (the PoC build fails with the vulnerable version too)", summary(why2))
check("another reason: the summary as before", summary("no own capture of the candidate's PoC run")
      == " shared_harness", summary("no own capture of the candidate's PoC run"))
check("own, and no harness line: as before",
      getattr(record_run, "harness_word", lambda r: None)({"harness": "own"}) == " own"
      and getattr(record_run, "harness_word", lambda r: None)({}) == "")

print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
