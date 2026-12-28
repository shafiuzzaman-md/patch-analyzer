#!/usr/bin/env python3
"""e3408_enum.py TASK CAND N: run EVERY input of the N-byte domain natively through both versions (the twin of the product
under work) and print the class counts and every input that is not crash_removed or an agreeing safe input."""
import sys, os, json, glob, time, collections
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "common")); sys.path.insert(0, os.path.join(HERE, "differential_analysis"))
import vp_layout as L
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import classify as C, enumerate_native as EN, concrete_bound as CB, engine, targetspec

t, cand, n = sys.argv[1], sys.argv[2], int(sys.argv[3])
JOBS = int(os.environ.get("e3408_JOBS") or 6)
assert n <= 2, "every input of at most two bytes"
target = targetspec.TARGETS[t]
ws = sorted(glob.glob(os.path.join(L.WORK, f"work_{t}_{cand}_N{n}*")))
linked = next((os.path.join(w, "linked.bc") for w in ws if os.path.exists(os.path.join(w, "linked.bc"))), None)
if linked is None:
    print("EN_REFUSED no linked.bc under", ws); sys.exit(0)
poc = None
for cj in sorted(glob.glob(os.path.join(L.WORK, f"contract_{t}_N{n}*.json"))):
    try:
        b = (json.load(open(cj)).get("poc") or {}).get("bytes")
        if isinstance(b, str): b = bytes.fromhex(b)
        if b: poc = bytes(b); break
    except Exception:
        pass
base = EN.base_input(target, n, poc)
print(f"EN_BASE poc={(bytes(base[:n]).hex() if base is not None else None)} linked={linked}", flush=True)
items = [(f"{i:0{2*n}x}", i.to_bytes(n, "little"), []) for i in range(256 ** n)]
work = os.path.join(L.WORK, "en_e3408")
try:
    binary, _ll = EN.twin(linked, os.path.join(work, "twin"), n, engine.RZ)
except (EN.Refused, RuntimeError, OSError) as e:
    print("EN_REFUSED twin:", str(e)[:300].replace("\n", " ")); sys.exit(0)
t0 = time.time()
slots = CB.replay(binary, os.path.join(work, "runs"), n, items, jobs=JOBS, budget_s=20000)
print(f"EN_REPLAY inputs={len(items)} secs={time.time() - t0:.0f}", flush=True)
fe = 0
for _s in slots:
    if _s is not None and _s.kind == EN.K_NONE and _s.have_rec:
        _s.kind = EN.K_REC; fe += 1
print(f"EN_FRONTIER_EXIT {fe}")
cls = collections.Counter(); detail = collections.Counter(); odd = []
for (lab, w, _o), s in zip(items, slots):
    if s is None:
        cls["not_run"] += 1; odd.append((w.hex(), "not_run")); continue
    p, how = EN.path_of(s)
    if p is None:
        cls["unmeasured:" + how] += 1; odd.append((w.hex(), "unmeasured:" + how)); continue
    name = C.CLASS_NAME[C.classify(p)]
    req = meq = "-"
    if s.kind == EN.K_REC:
        try: req, meq = int(bool(s.rec[7])), int(bool(s.rec[8]))
        except Exception: pass
    cls[name] += 1
    detail[(name, how, int(p.hit), int(p.viol_v), int(p.viol_p), int(p.eq), req, meq)] += 1
    if name not in ("crash_removed", "effects_agree", "patch_not_reached"):
        odd.append((w.hex(), name))
print("EN_CLASSES " + json.dumps(dict(cls), sort_keys=True))
for k, v in sorted(detail.items(), key=lambda kv: -kv[1]):
    print(f"EN_DETAIL n={v} class={k[0]} how={k[1]} hit={k[2]} viol_v={k[3]} viol_p={k[4]} eq={k[5]} ret_eq={k[6]} mem_eq={k[7]}")
print(f"EN_ODD {len(odd)} " + " ".join(f"{a}:{b}" for a, b in odd[:60]))
print("EN_CLASS_NAMES " + json.dumps({str(k): v for k, v in C.CLASS_NAME.items()}, default=str))
print("EN_DONE", len(items))
