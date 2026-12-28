"""test_contract_width_fixed.py -- a candidate's contract never renegotiates the run's width.

The impact proposer (extend.py) is phase 1's CarveProposer run for one candidate, so phase 1's domain step runs
again inside it. In phase 1 a plan wider than the run's N raises DOMAIN_WIDTH, which restarts synthesis and
writes save_width, the record the job runner repoints every candidate's N from. In a candidate's extension the
width is fixed and the step takes the re-exec's fallback. Ends with ALL TESTS PASSED."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.pop("VP_DOMAIN_REEXEC", None)
import synthesize                                                                 # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


saved = []
synthesize.DG.save_width = lambda target, n, rec: saved.append((n, len(rec.get("locs") or [])))


class Fake:
    target = None

    def __init__(self, nlocs, fixed):
        self.domain_rec = {"ok": True, "locs": [("r", 0, i) for i in range(nlocs)]}
        if fixed:
            self.width_fixed = True


def width(obj, n):
    try:
        synthesize.CarveProposer.domain_width(obj, n)
        return None
    except synthesize.RoundSignal as e:
        return getattr(e, "signal", None) or str(e)


saved.clear()
r = width(Fake(5, True), 8)
check("a narrower gated plan under a fixed width is taken at the run's N", r is None, r)
check("and records no width", not saved, saved)

saved.clear()
r = width(Fake(5, False), 8)
check("phase 1 still restarts at the plan's width", r is not None and "DOMAIN_WIDTH" in str(r), r)
check("and still records it for the runner", saved == [(8, 5)], saved)

saved.clear()
r = width(Fake(30, False), 24)
check("a wider plan in phase 1 still restarts too", r is not None and "DOMAIN_WIDTH" in str(r), r)

src = open(os.path.join(SRC, "contract_synthesis", "synthesize.py")).read()
i = src.find('if getattr(self, "width_fixed", False) and len(self.domain_rec["locs"]) > n_job:')
j = src.find("self.domain_width(n_job)", i)
check("a wider gated plan under a fixed width is declined before domain_width is reached",
      i > 0 and j > i and "return None" in src[i:j], src[i:i + 300])
check("the relaxation's marked plan takes the same fallback",
      'if wm != n_job and (not width_may_move(n_job, wm) or getattr(self, "width_fixed", False)):' in src)

ext = open(os.path.join(SRC, "differential_analysis", "extend.py")).read()
k = ext.find("class ImpactProposer(synthesize.CarveProposer):")
check("the impact proposer's width is fixed", k > 0 and "width_fixed = True" in ext[k:k + 800])

print()
if fails:
    print(f"{len(fails)} FAILURE(S): {', '.join(fails)}")
    sys.exit(1)
print("ALL TESTS PASSED")
