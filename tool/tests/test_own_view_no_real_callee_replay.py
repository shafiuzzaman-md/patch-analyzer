"""test_own_view_no_real_callee_replay.py -- the candidate's own view replays no callee that H runs for real.

H's vp_rr_names is the contract's choice of which recorded callees F replays: an agent drops one the module
defines so that F runs it on the symbolic input. Were the own view to add
every callee the candidate's PoC run recorded, the dropped callee would come back into vp_rr_names, the
engine would redirect F's calls to its replay stub in both versions, and the vulnerable side, which has no
replay of it, would write nothing there and lose the contract's violation. Such callees are left out of the
view. Ends with ALL TESTS PASSED."""
import json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import materialize                                                                # noqa: E402
import own_harness                                                                # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


class Carve:
    def __init__(self, rec):
        self.d = {"calls": {"records": rec}}


def fake_replay_runtime(carve, skip=(), writable=(), keep=(), target_hook=False):
    """replay_runtime's shape: one definition per replayed callee, its records as written."""
    rec = carve.d["calls"]["records"]
    names = [n for n in sorted(rec) if n not in skip and rec[n]]
    return ["case %s: %s" % (n, json.dumps(rec[n], sort_keys=True)) for n in names], [], names


materialize.replay_runtime = fake_replay_runtime
H = 'const char vp_rr_names[] = "calloc,malloc";\n'
V = Carve({"calloc": [{"seq": 0, "ret": "10"}], "malloc": [{"seq": 0, "ret": "20"}],
           "endian_handler": [{"seq": 0, "out": "aa"}], "getenv": []})
P = Carve({"calloc": [{"seq": 0, "ret": "10"}], "malloc": [{"seq": 0, "ret": "20"}],
           "endian_handler": [{"seq": 0, "out": "bb"}, {"seq": 1, "out": "cc"}]})

real = own_harness.run_real(H, V)
check("a callee the vulnerable run recorded and H does not replay runs for real", real == ["endian_handler"], real)
check("a callee H replays is not among them", "calloc" not in real and "malloc" not in real, real)
check("a callee with no records is not among them", "getenv" not in real, real)
check("a harness with no vp_rr_names leaves the view as it was", own_harness.run_real("int x;\n", V) == [])
check("an empty vp_rr_names runs every recorded callee for real",
      own_harness.run_real('const char vp_rr_names[] = "";\n', V) == ["calloc", "endian_handler", "malloc"])

check("results that differ only in such a callee do not make the candidate's replay its own",
      not own_harness.replay_differs(V, P, [], real))
check("without the rule they did (the tree's view)", own_harness.replay_differs(V, P, []))
P2 = Carve(dict(P.d["calls"]["records"], calloc=[{"seq": 0, "ret": "11"}]))
check("a difference in a callee H replays still does", own_harness.replay_differs(V, P2, [], real))

_d, _r, names = own_harness._replay(P2, [], real)
check("the view's replay names leave the callee out", names == ["calloc", "malloc"], names)

print("ALL TESTS PASSED" if not fails else f"FAILED: {fails}")
sys.exit(1 if fails else 0)
