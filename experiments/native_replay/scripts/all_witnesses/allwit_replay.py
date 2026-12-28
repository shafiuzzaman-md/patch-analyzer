#!/usr/bin/env python3
"""allwit_replay.py TASK CAND N [two]: replay EVERY test under work/nd_inputs_allwit natively through both versions (the twin
of the product under work) and print one line per test. Identical (input, values) pairs run once and are reported for every test that holds them."""
import sys, os, json, glob, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "common")); sys.path.insert(0, os.path.join(HERE, "differential_analysis"))
import vp_layout as L
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import classify as C, enumerate_native as EN, concrete_bound as CB, engine, targetspec
import ktest as _kt

t, cand, n = sys.argv[1], sys.argv[2], int(sys.argv[3])
two = len(sys.argv) > 4 and sys.argv[4] == "two"
JOBS = int(os.environ.get("allwit_JOBS") or 6); BUDGET = int(os.environ.get("allwit_BUDGET") or 28800)
STRICT = bool(os.environ.get("allwit_STRICT")); FILL = [(x.split(":")[0], int(x.split(":")[1])) for x in (os.environ.get("allwit_FILL") or "").split(",") if ":" in x]
target = targetspec.TARGETS[t]
ws = sorted(glob.glob(os.path.join(L.WORK, f"work_{t}_{cand}_N{n}*")))
linked = next((os.path.join(w, "linked.bc") for w in ws if os.path.exists(os.path.join(w, "linked.bc"))), None)
if linked is None:
    print("ND_REFUSED no linked.bc under", ws); sys.exit(0)
poc = None
for cj in sorted(glob.glob(os.path.join(L.WORK, f"contract_{t}_N{n}*.json"))):
    try:
        b = (json.load(open(cj)).get("poc") or {}).get("bytes")
        if isinstance(b, str): b = bytes.fromhex(b)
        if b: poc = bytes(b); break
    except Exception:
        pass
base = EN.base_input(target, n, poc)
ind = os.path.join(L.WORK, "nd_inputs_allwit")
items = [("the PoC", bytes(base[:n]), [])] if base is not None and len(base) >= n else []
uniq = {}; labels = []
for k in sorted(glob.glob(os.path.join(ind, "*.ktest"))):
    stem = os.path.basename(k)[:-6]
    try:
        w, other = CB._witness(ind, stem, n)
        objs = _kt.read(k)
        full = [(nm, bytes(v)) for nm, v in objs if nm not in _kt.RECORD_OBJECTS and nm not in CB.NOT_VALUES]
        intro = [nm for nm, _v in full if nm.startswith(CB.NOT_VALUE_PREFIXES)]
    except Exception as e:
        print(f"ND_INPUT {stem} unreadable {type(e).__name__}"); continue
    if w is None or len(w) < n:
        print(f"ND_INPUT {stem} unreadable short"); continue
    w = bytes(w[:n])
    if intro or two:
        print(f"ND_OBJ {stem} input={w.hex()} " + " ".join(f"{nm}={v.hex()}" if nm in intro else f"{nm}[{len(v)}]" for nm, v in full))
    # allwit_FILL name:size[,name:size]: an object the product reads and the test does not hold takes zero, its recorded
    # state (vp_impact and vp_intro_* are XOR offsets from the captured value)
    for _nm, _sz in FILL:
        if not any(nm == _nm for nm, _v in other):
            other = list(other) + [(_nm, bytes(_sz))]; full = list(full) + [(_nm, bytes(_sz))]
    modes = [("base", list(other))] if not two else \
        [("full", full), ("recorded", [(nm, (bytes(len(v)) if nm.startswith(CB.NOT_VALUE_PREFIXES) else v)) for nm, v in full])]
    # allwit_STRICT=1: also the shared domain bytes alone, the candidate's own symbolic locations (vp_impact) at zero
    if STRICT and any(nm.startswith("vp_impact") and any(v) for nm, v in modes[0][1]):
        modes.append(("strict", [(nm, (bytes(len(v)) if nm.startswith("vp_impact") or nm.startswith(CB.NOT_VALUE_PREFIXES) else v)) for nm, v in modes[0][1]]))
    elif STRICT:
        modes.append(("strict", [(nm, (bytes(len(v)) if nm.startswith(CB.NOT_VALUE_PREFIXES) else v)) for nm, v in modes[0][1]]))
    for mode, oth in modes:
        key = (w, tuple(oth))
        if key not in uniq:
            uniq[key] = len(items); items.append((stem + "/" + mode, w, list(oth)))
        labels.append((stem, mode, uniq[key], len(oth), len(intro)))
print(f"ND_ITEMS tests={len(labels)} distinct_runs={len(items)} two={int(two)} jobs={JOBS}", flush=True)
work = os.path.join(L.WORK, os.environ.get("allwit_WORK") or "nd_allwit")
try:
    binary, _ll = EN.twin(linked, os.path.join(work, "twin"), n, engine.RZ)
except (EN.Refused, RuntimeError, OSError) as e:
    print("ND_REFUSED twin:", str(e)[:300].replace("\n", " ")); sys.exit(0)
t0 = time.time()
slots = CB.replay(binary, os.path.join(work, "runs"), n, items, jobs=JOBS, budget_s=BUDGET)
print(f"ND_REPLAY secs={time.time() - t0:.0f}", flush=True)
# a product path that ends at the analysis frontier leaves through exit(0) after its record is emitted; the native
# shim sets the slot kind only in vp_end, so such a slot keeps K_NONE. Read it by its record.
fe = 0
for _s in slots:
    if _s is not None and _s.kind == EN.K_NONE and _s.have_rec:
        _s.kind = EN.K_REC; fe += 1
if fe:
    print(f"r28265_FRONTIER_EXIT {fe} slot(s) with a record and no end kind are read by their record")


def line(label, i, nother, nintro):
    w, s = items[i][1], slots[i]
    if s is None:
        return f"ND_INPUT {label} {w.hex()} not_run"
    p, how = EN.path_of(s)
    if p is None:
        return f"ND_INPUT {label} {w.hex()} unmeasured {how}"
    req = meq = "-"
    if s.kind == EN.K_REC:
        try: req, meq = int(bool(s.rec[7])), int(bool(s.rec[8]))
        except Exception: pass
    return (f"ND_INPUT {label} {w.hex()} class={C.CLASS_NAME[C.classify(p)]} how={how} hit={int(p.hit)} "
            f"viol_v={int(p.viol_v)} viol_p={int(p.viol_p)} eq={int(p.eq)} v_ran={int(bool(getattr(p, 'v_ran', True)))} "
            f"ret_eq={req} mem_eq={meq} other={nother} intro={nintro}")


if items and items[0][0] == "the PoC":
    print(line("the PoC", 0, 0, 0))
for stem, mode, i, nother, nintro in labels:
    print(line(stem + ("" if mode == "base" else "/" + mode), i, nother, nintro))
print("ND_DONE", len(labels))
