#!/usr/bin/env python3
"""c33251_replay.py TASK CAND N: Replays, natively through both versions (the twin of the product
that the reported run built for its bounded concrete check), the PoC and chosen domain inputs given as hex in
c33251_INPUTS (label=hex,...), and lists the inputs the reported run executed concretely."""
import sys, os, json, glob, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "common")); sys.path.insert(0, os.path.join(HERE, "differential_analysis"))
import vp_layout as L
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import classify as C, enumerate_native as EN, concrete_bound as CB, engine, targetspec
import ktest as _kt

t, cand, n = sys.argv[1], sys.argv[2], int(sys.argv[3])
target = targetspec.TARGETS[t]
ws = sorted(glob.glob(os.path.join(L.WORK, f"work_{t}_{cand}_N{n}*")))
poc = None
for cj in sorted(glob.glob(os.path.join(L.WORK, f"contract_{t}_N{n}*.json"))):
    try:
        b = (json.load(open(cj)).get("poc") or {}).get("bytes")
        if isinstance(b, str):
            b = bytes.fromhex(b)
        if b:
            poc = bytes(b); break
    except Exception:
        pass
base = EN.base_input(target, n, poc)
print("c33251_POC", bytes(base[:n]).hex())
# the test inputs that the reported run's stopped explorations left for its bounded concrete check
seen = set()
for w in ws:
    for d in sorted(glob.glob(os.path.join(w, "bounded_inputs.*", "*"))):
        if not os.path.isdir(d):
            continue
        ks = sorted(glob.glob(os.path.join(d, "*.ktest")))
        print("c33251_DIR", os.path.basename(d), len(ks), "ktest")
        for k in ks:
            stem = os.path.basename(k)[:-6]
            try:
                wv, other = CB._witness(d, stem, n)
            except Exception as e:
                print("c33251_BI", stem, "unreadable", type(e).__name__); continue
            if wv is None or len(wv) < n:
                print("c33251_BI", stem, "short"); continue
            wv = bytes(wv[:n])
            clen = int.from_bytes(bytes([wv[9], wv[8], wv[7], wv[6]]), "big")
            new = wv not in seen; seen.add(wv)
            print("c33251_BI", os.path.basename(d), stem, wv[:11].hex(), "header0=%02x content_len=%d header_len=%d other=%d new=%d"
                  % (wv[10], clen, int.from_bytes(wv[0:4], "little"), len(other), int(new)))
print("c33251_BI_DISTINCT", len(seen), "max content_len",
      max([int.from_bytes(bytes([w[9], w[8], w[7], w[6]]), "big") for w in seen] or [0]))
items = [("the PoC", bytes(base[:n]), [])]
for kv in (os.environ.get("c33251_INPUTS") or "").split(","):
    if "=" in kv:
        lab, hx = kv.split("=", 1); items.append((lab, bytes.fromhex(hx), []))
work = os.path.join(L.WORK, "nd_c33251"); os.makedirs(work, exist_ok=True)
binary = next((b for w in ws for b in [os.path.join(w, "bounded", "twin", "twin")] if os.path.exists(b)), None)
linked = next((os.path.join(w, "linked.bc") for w in ws if os.path.exists(os.path.join(w, "linked.bc"))), None)
if os.environ.get("c33251_REBUILD") and linked:
    binary, _ll = EN.twin(linked, os.path.join(work, "twin"), n, engine.RZ)
print("c33251_TWIN", binary, "linked", linked)
if not binary:
    print("ND_REFUSED no twin"); sys.exit(0)
t0 = time.time()
slots = CB.replay(binary, os.path.join(work, "runs"), n, items, jobs=2, budget_s=1200)
print(f"ND_REPLAY secs={time.time() - t0:.0f}")
for _s in slots:
    if _s is not None and _s.kind == EN.K_NONE and _s.have_rec:
        _s.kind = EN.K_REC
for (lab, w, _o), s in zip(items, slots):
    if s is None:
        print(f"ND_INPUT {lab} {w[:11].hex()} not_run"); continue
    p, how = EN.path_of(s)
    if p is None:
        print(f"ND_INPUT {lab} {w[:11].hex()} unmeasured {how} kind={s.kind} suffix={getattr(s, 'suffix', None)} "
              f"variant={getattr(s, 'variant', None)}"); continue
    req = meq = "-"
    if s.kind == EN.K_REC:
        try:
            req, meq = int(bool(s.rec[7])), int(bool(s.rec[8]))
        except Exception:
            pass
    print(f"ND_INPUT {lab} {w[:11].hex()} class={C.CLASS_NAME[C.classify(p)]} how={how} hit={int(p.hit)} "
          f"viol_v={int(p.viol_v)} viol_p={int(p.viol_p)} eq={int(p.eq)} v_ran={int(bool(getattr(p, 'v_ran', True)))} "
          f"ret_eq={req} mem_eq={meq}")
print("ND_DONE")
