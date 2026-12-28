#!/usr/bin/env python3
"""The summary rule (replay_check, replay_requests, draft_requests) leaves alone a callee whose recorded
results are pointers into carved regions (the object's allocator hands F pre-state), and reads "the call reads the
domain" as an argument computed from input bytes or a pointer into a region that holds them, not a handle whose
pointer words lead to one. Host only. Ends with ALL TESTS PASSED."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), os.path.join(SRC, "differential_analysis")]
import materialize, harness_check as H                                  # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:600]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


class Carve:
    """Region 6 at 0x1000 (64 bytes) is the target; alloc returns into it, count a plain value."""
    regions = {6: {"id": 6, "addr": 0x1000, "size": 64, "pointers": []}}
    d = {"function": "F", "calls": {"records": {
        "alloc": [{"seq": 0, "ret": (0x1010).to_bytes(8, "little").hex()}],
        "count": [{"seq": 0, "ret": "3f000000"}],
        "mixed": [{"seq": 0, "ret": (0x1010).to_bytes(8, "little").hex()}, {"seq": 1, "ret": "0000000000000000"}]}}}


carve = Carve()
_at = materialize._region_at
materialize._region_at = lambda c, v: (6, v - 0x1000) if 0x1000 <= v < 0x1040 else None

print("[1. region_result]")
check("an allocator whose result is the carved object", H.region_result(carve, "alloc") is True)
check("a value result is not one", H.region_result(carve, "count") is False)
check("a callee with one NULL result is not one", H.region_result(carve, "mixed") is False)
check("an unrecorded callee is not one", H.region_result(carve, "absent") is False)

print("[2. the summary rule]")
seen = []
INF = {"address": [946], "evidence": []}
H._replayed = lambda target, c, text, work: ("ssa", "F", [("alloc", INF), ("count", INF)])


def reads(ssa, c, fn, nm, locs, hop=True):
    seen.append((nm, hop))
    return ["its argument 0 is computed from input bytes at region 1 offset 4"]


H.call_reads_domain = reads
H.summary_request = lambda target, c, fn, nm, inf, where, draft=False: {"callee": nm, "where": where}
out = H.replay_check(None, carve, "", {}, {(1, 4)}, "/tmp")
check("replay_check does not refuse the allocator's replay", not any(" alloc " in o for o in out), out)
check("replay_check still refuses the value callee", any("call to count" in o for o in out), out)
reqs = H.replay_requests(None, carve, "", {}, {(1, 4)}, "/tmp", draft=True)
check("the draft's requests do not name the allocator", [r["callee"] for r in reqs] == ["count"], reqs)
check("the rule asks for a direct read only (no hop)", seen and all(h is False for _n, h in seen)
      and not any(n == "alloc" for n, _h in seen), seen)

print("[3. the hop stays for the widening rules]")
import inspect
sig = inspect.signature(H.call_reads)
check("call_reads keeps the hop by default", sig.parameters["hop"].default is True)
check("call_reads_domain keeps the hop by default", inspect.signature(_dom := H.__dict__.get("call_reads_domain")).parameters["hop"].default is True)
src = inspect.getsource(H.call_reads)
check("the hop reason is under the switch", "if hop else []" in src)

materialize._region_at = _at
print("ALL TESTS PASSED" if not fails else f"{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
