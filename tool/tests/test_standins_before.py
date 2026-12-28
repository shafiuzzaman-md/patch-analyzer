#!/usr/bin/env python3
"""An engine error after F calls a function the link stood in for with a zero return and the PoC run never called
(pdfi_open_resource_file returns 0 and leaves s unwritten, and F then calls through s): the round's feedback
names the stand-in and its out-parameter, and the signal counts the paths the errors took out of the domain. Host
only. Ends with ALL TESTS PASSED."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import klee_feedback as KF                                                     # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:600]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


facts = {"f": {"name": "pdf_cmap_open_file", "lines": [632, 658]},
         "call_sites": {"sites": [
             {"callee": "pdfi_open_resource_file", "lines": [643], "out_params": [{"arg": 3, "local": "s"}], "recorded": []},
             {"callee": "sfclose", "lines": [655], "out_params": [], "recorded": []},
             {"callee": "sfseek", "lines": [645], "out_params": [], "recorded": [{"seq": 0}]}]}}
stubbed = ["pdfi_open_resource_file", "sfclose", "sfseek"]
e = {"kind": "ptr", "count": 16, "first_site": "pdf_cmap.c:648 in pdf_cmap_open_file_vul",
     "message": "memory error: out of bound pointer"}
got = KF.standins_before(e, stubbed, facts)
check("the unrecorded stand-in called before the error is named, with its out-parameter",
      len(got) == 1 and "pdfi_open_resource_file (line 643)" in got[0] and "argument 3 (s)" in got[0], got)
check("a stand-in called after the error line is not", not any("sfclose" in g for g in got), got)
check("nor one the PoC run recorded (the replay answers it)", not any("sfseek" in g for g in got), got)
check("an error outside F names nothing",
      KF.standins_before(dict(e, first_site="shim.h:161 in shim_strncmp"), stubbed, facts) == [])
import synthesize as SY                                                        # noqa: E402
c = {"poc": {}, "violation": {"paths": 1, "present": True}, "coverage": {"reached": 1}, "observation": {"bytes": [1]},
     "domain": {"paths": 1}, "bound_validation": {"by": "sanitizer", "missed": 0, "spurious": 0}}
fx = {"exploration_completed": True, "reasons": [], "queries": 4102}
sig, det = SY.diagnose(c, fx, [object()], {"unattributed": 16, "unsound": False})
check("DOMAIN_ALL_CRASHING counts the paths the errors took out of the domain",
      sig == "DOMAIN_ALL_CRASHING" and "16 other path(s) ended in an engine error" in det and "widen" not in det, (sig, det))
sig, det = SY.diagnose(c, fx, [object()], {"unattributed": 0, "unsound": False})
check("with none, the one-path note is as before", sig == "DOMAIN_ALL_CRASHING" and "the run has one path" in det, det)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
