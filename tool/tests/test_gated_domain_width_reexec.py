"""test_gated_domain_width_reexec.py -- the gated DOMAIN_WIDTH raise is guarded in the re-exec, like the marked one.

CarveProposer.domain_step has two DOMAIN_WIDTH raise sites, the marked branch and the gated one, and both are guarded
in the re-exec. Unguarded, a gated plan narrower than the width the marked plan just raised would raise
DOMAIN_WIDTH a second time in round 1 and end the derivation.

These pin: the first raise is untouched; in the re-exec a narrower gated plan does not raise and writes
no width record (the candidates would be repointed to it); a wider one still raises.
"""
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common"))
import vp_layout as L                                                        # noqa: E402
os.environ.setdefault("VP_TARGET", "t")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
sys.path.insert(0, SRC)
import domain_gate as DG, synthesize                                         # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name + ("" if ok else "\n        " + str(detail)[:400]))
    if not ok:
        fails.append(name)


d = tempfile.mkdtemp(prefix="vp_gated_domain_width_reexec_")


class T:
    def __init__(self, root):
        self.root = root

    def path(self, *a):
        p = os.path.join(self.root, *a)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        return p


def proposer(locs):
    cp = synthesize.CarveProposer.__new__(synthesize.CarveProposer)
    cp.target = T(tempfile.mkdtemp(dir=d))
    cp.domain_rec = {"ok": True, "locs": [[0, i] for i in range(locs)], "source": "test"}
    return cp


def call(locs, n_job, reexec):
    if reexec:
        os.environ["VP_DOMAIN_REEXEC"] = "1"
    else:
        os.environ.pop("VP_DOMAIN_REEXEC", None)
    p = proposer(locs)
    try:
        synthesize.CarveProposer.domain_width(p, n_job)
        return None, p
    except synthesize.RoundSignal as e:
        return e, p


try:
    print("\n[1.] outside the re-exec, both directions still raise")
    e, _ = call(12, 32, False)
    check("a narrower gated plan raises", e is not None and e.signal == "DOMAIN_WIDTH",
          e and e.detail)
    e, _ = call(50, 32, False)
    check("a wider gated plan raises", e is not None and e.signal == "DOMAIN_WIDTH", e and e.detail)

    print("\n[2.] in the re-exec, a NARROWER gated plan does not raise")
    e, p = call(12, 32, True)
    check("12 against N=32 does not raise", e is None, e and f"{e.signal}: {e.detail}")
    check("and no width record is written, so the candidates are not repointed",
          DG.width_of(p.target) is None, DG.width_of(p.target))
    e, p = call(20, 22, True)
    check("20 against N=22 does not raise", e is None, e and f"{e.signal}: {e.detail}")
    check("and no width record there either", DG.width_of(p.target) is None, DG.width_of(p.target))

    print("\n[3.] in the re-exec, a WIDER gated plan still raises, and still records")
    e, p = call(50, 32, True)
    check("50 against N=32 still raises", e is not None and e.signal == "DOMAIN_WIDTH",
          e and e.detail)
    check("and it does record the width, as before", DG.width_of(p.target) == 50, DG.width_of(p.target))

    print("\n[4.] equal widths never raise, in either mode")
    for mode in (True, False):
        e, p = call(16, 16, mode)
        check("16 against N=16 does not raise (re-exec=%s)" % mode, e is None,
              e and f"{e.signal}: {e.detail}")
        check("and writes no record (re-exec=%s)" % mode, DG.width_of(p.target) is None,
              DG.width_of(p.target))
finally:
    os.environ.pop("VP_DOMAIN_REEXEC", None)

print()
if fails:
    print("%d FAILURE(S): %s" % (len(fails), ", ".join(fails)))
    sys.exit(1)
print("ALL TESTS PASSED")
