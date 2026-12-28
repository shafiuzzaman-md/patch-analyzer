"""test_poc_unvalued.py -- a false klee_assume after a symbolic object that the PoC line gives no value
(a stub's fresh output) is diagnosed as such, not as the PoC lying outside the domain."""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from contract_synthesis import replaygen, synthesize

def main():
    src = open(replaygen.__file__).read()
    assert "vp__excluded = vp__unvalued ? 2 : 1" in src
    assert "vp__excluded = vp__assumes = vp__unvalued = 0;" in src
    base = {"poc": {"bytes": list(b"S\x82\x02"), "in_domain": False, "faulted": False, "declared": False,
                    "excluded_by_assume": True}}
    c = dict(base); c["poc"] = dict(base["poc"], excluded_unvalued=True)
    sig, det = synthesize.diagnose(c, {}, [], [])
    assert sig == "POC_OUTSIDE_DOMAIN" and "not the input" in det and "recorded" in det, (sig, det)
    sig, det = synthesize.diagnose(base, {}, [], [])
    assert sig == "POC_OUTSIDE_DOMAIN" and "not the input" not in det, det
    # the acceptance formula takes a domain the counter measures as measured
    csrc = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "contract_synthesis", "contract.py")).read()
    assert 'adm.get("by") == "counting")' in csrc
    print("OK test_poc_unvalued")

if __name__ == "__main__":
    main()
