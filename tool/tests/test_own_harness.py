#!/usr/bin/env python3
"""test_own_harness.py -- a candidate is judged on its own harness, built from its own PoC run.

Only the assertion M and the entry point F are shared by all candidates; the
pre-state at F's entry, the object's extent and F's recorded call results may come from the
candidate's own PoC run (a fix that allocates maxname + 1 is not judged on the
vulnerable run's 255-byte object, a 65-byte local not on the 64-byte one, and a call only the
fix makes is not a zero stub). One check per
mechanism:
  capture   F's body of the candidate spliced into the program's file; its records cut at F's
            next entry (a run that does not fault there goes on calling F);
  domain    the input's locations read off the contract's harness H;
  align     the candidate's carve paired with the contract's; another shape is refused (shared);
  materialize  the own view: the bytes where its pre-state differs, its object's extent, its
            call results; "alone" declares its extent to the native replay (sink_defines);
  judge     the composed callee enters the view around the candidate's window only, the runtime
            checks each version against its own object: with the own harness PATCH_VERIFIED where
            the shared one gave STILL CRASHES (extent, pre-state byte) or a CALL_NOT_OBSERVED /
            behaviour change (a call only the fix makes, replayed from its run); the vulnerable side
            and noop unchanged; an equal own harness is the shared one;
  check     the own harness on the PoC input fails M iff the candidate's real PoC run reproduces;
  report    the verdict line names the harness (record_run), count gives shares.
The judge part needs KLEE (the image); the rest runs on the host. Ends with ALL TESTS PASSED.
"""
import json, os, re, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
for sub in ("contract_synthesis", "differential_analysis"):
    sys.path.insert(0, os.path.join(SRC, sub))
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
os.environ["VP_SINK_OBJECT"] = "1"
os.environ["VP_STUB_MODE"] = "off"              # the zero stubs these checks are about (havoc is the default)
import targetspec, engine, classify as C, capture, materialize, wrapper   # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


def own_mod():
    import own_harness
    return own_harness


print("[capture: the candidate's body in the program's file, records of the carved call only]")
prog = "int g;\nint put(char *b, int n)\n{\n\treturn b[n];\n}\nint other(void) { return 1; }\n"
cand = "/* a candidate */\nint put(char *b, int n)\n{\n\tif (n > 3) return 0;\n\treturn b[n];\n}\n"
try:
    sp = capture.splice_candidate(prog, cand, "put")
except AttributeError as e:
    sp = f"no splice_candidate: {e}"
check("the program's file keeps its other definitions and takes the candidate's body",
      isinstance(sp, str) and "if (n > 3)" in sp and "int other(void)" in sp and sp.startswith("int g;"), sp)
dump = "\n".join(["VPCK 1", "VPCK 2", "VPR RET 0 0 7 0400000000000000", "VPCK 3",
                  "VPR RET 0 1 7 0500000000000000"])
try:
    rec = capture.parse_calls(dump, {"limit": 0}, until=2)
except TypeError as e:
    rec = {"error": str(e)}
check("records end at F's next entry after the carved one",
      [r.get("seq") for r in (rec.get("limit") or [])] == [0], str(rec))
check("without `until` (the vulnerable capture) nothing is cut",
      len(capture.parse_calls(dump, {"limit": 0}).get("limit") or []) == 2)

print("\n[report: the harness in the verdict line, the native replay's own extent]")
import record_run                                                              # noqa: E402
vl = record_run.verdict_line("VERDICT: Complete fix and functionally equivalent   [EXHAUSTIVE]\nHARNESS: own\n")
check("verdict_line files harness own", (vl or {}).get("harness") == "own", str(vl))
vl = record_run.verdict_line("NO VERDICT: POC_CONTRADICTS   [EXHAUSTIVE]\nHARNESS: shared_harness (no own capture)\n")
check("and shared_harness with its reason", (vl or {}).get("harness") == "shared_harness"
      and (vl or {}).get("harness_why") == "no own capture", str(vl))
tmp = tempfile.mkdtemp(prefix="vp_ownh_")            # the work stays (nothing is deleted)
hx = os.path.join(tmp, "h_alone.c")
with open(hx, "w") as fh:
    fh.write("/* vp_own_extent 9 */\nint x;\n")
try:
    sd = engine.sink_defines(targetspec.TARGETS["strntol"], 2, hx)
except Exception as e:
    sd = [str(e)]
check("sink_defines takes the own harness's extent", "VP_S=9" in sd, str(sd))
try:
    w = wrapper.generate(targetspec.TARGETS["strntol"], "diff", own=True)
except TypeError as e:
    w = str(e)
check("the composed callee enters the own view before the candidate and leaves it after its restore",
      "vp_own_enter();" in w and re.search(r"vp_own_enter\(\);.*?_patched\(.*?vp_restore\(\);\s*vp_own_leave\(\);"
                                           r".*?_vul\(", w.split("vp_own_enter();", 1)[0][-1:] + "vp_own_enter();"
                                           + w.split("vp_own_enter();", 1)[-1], re.S) is not None,
      w[:200] if "vp_own" not in w else "")

# ---- a toy target: F writes buf[n] (n < 8) into a 4-byte object; cfg is a pre-state region ----
VUL = r'''int limit(void);
int put(unsigned char *buf, int n, unsigned char *cfg)
{
	if (n > 7)
		return 0;
	buf[n] = 1;
	return 1;
}
'''
CANDS = {
    # the fix's own run allocated 8 bytes: judged against its own object
    "grow.c": VUL.replace("if (n > 7)", "if (n >= 8)"),
    # the fix bounds n by cfg[0], 4 in its own run (8 in the vulnerable one)
    "delta.c": VUL.replace("if (n > 7)", "if (n >= cfg[0])"),
    # the fix bounds n by limit(), which only it calls: 4 in its own run, a zero stub in the shared one
    "replay.c": VUL.replace("if (n > 7)", "if (n >= limit())"),
    "noop.c": VUL,
}


def region(rid, role, base, raw, name):
    return {"id": rid, "role": role, "base_addr": str(base), "size": len(raw), "alloc_size": len(raw),
            "alloc_kind": "heap", "ownership": True, "shadow_span": len(raw), "truncated": False,
            "global_name": name, "bytes_inline": raw.hex(), "bytes_file": None, "pointers": [],
            "unresolved_pointers": [], "functions": []}


def carve(buf, cfg, records=None):
    return {"format": "carve/v1", "target": "ownh", "function": "put", "pointer_bytes": 8,
            "calls_before_fault": 1, "crash": {"kind": "heap-buffer-overflow", "object_size": 4},
            "regions": [region(0, "target", 0x10000000, buf, "buf"), region(1, "arg", 0x20000000, cfg, "cfg")],
            "args": [{"index": 0, "name": "buf", "kind": "ptr", "to_region": 0, "to_off": 0},
                     {"index": 1, "name": "n", "kind": "int", "value": 4},
                     {"index": 2, "name": "cfg", "kind": "ptr", "to_region": 1, "to_off": 0}],
            "target_region": 0, "faulting": {"fault_addr": str(0x10000004), "in_region": 0, "in_region_off": 4},
            "calls": {"ids": {"limit": 0} if records else {}, "records": records or {}}}


d = os.path.join(tmp, "ownh")
os.makedirs(d)
for name, text in dict(CANDS, **{"vul.c": VUL}).items():
    with open(os.path.join(d, name), "w") as fh:
        fh.write(text)
with open(os.path.join(d, "carve.json"), "w") as fh:
    json.dump(carve(bytes(4), bytes([8, 0, 0, 0])), fh)
OWNS = {"grow": carve(bytes(8), bytes([8, 0, 0, 0])),
        "delta": carve(bytes(4), bytes([4, 0, 0, 0])),
        "replay": carve(bytes(4), bytes([8, 0, 0, 0]),
                        {"limit": [{"seq": 0, "line": 4, "ret": "04000000", "writes": []}]})}
for c, cv in OWNS.items():
    os.makedirs(os.path.join(d, f"own_{c}"))
    with open(os.path.join(d, f"own_{c}", "carve.json"), "w") as fh:
        json.dump(cv, fh)
with open(os.path.join(tmp, "ownh.json"), "w") as fh:
    json.dump({"name": "ownh", "function": "put", "ret": "int",
               "params": [["unsigned char *", "a_buf"], ["int", "a_n"], ["unsigned char *", "a_cfg"]],
               "sink_arg": 0, "dir": "ownh", "environment": {"sink": {"size": 4}}}, fh)
target = targetspec.load_targets(tmp)["ownh"]
vc = materialize.Carve.load(d)
plan = {"n": 1, "parts": [{"kind": "arg", "index": 1, "byte": 0}], "reason": "leaves: n", "rz": 8}
H = os.path.join(d, "harness.c")
with open(H, "w") as fh:
    fh.write(materialize.emit_harness(vc, plan, "", {"ret": "int", "params": [list(p) for p in target.params],
                                                    "tags": []}))
htext = open(H).read()

print("\n[domain: the input's locations read off H]")
try:
    loc = own_mod().input_locations(htext, 1, 0)
except ImportError as e:
    loc = {"error": str(e)}
check("the input goes into argument 1 only; no carved byte of a region is the input's",
      loc.get("args") == {1} and not loc.get("regions") and loc.get("open") == {}, str(loc))

print("\n[align and materialize]")


def build(c):
    try:
        return own_mod().build(target, c, H, 1, "C_vul", os.path.join(tmp, "own_" + c))
    except ImportError as e:
        return {"harness": "none", "why": str(e)}


rg = build("grow")
check("grow: own, its object 8 bytes (shared 4)", rg.get("harness") == "own" and rg.get("extent") == 8
      and rg.get("shared_extent") == 4, str(rg))
rd = build("delta")
check("delta: own, one pre-state byte of its own (cfg[0])", rd.get("harness") == "own" and rd.get("delta") == 1
      and rd.get("extent") == 4, str(rd))
rr = build("replay")
check("replay: own, its own call results", rr.get("replay") == "own", str(rr))
if rr.get("product"):
    tx = open(rr["product"]).read()
    check("both views count their calls in the one counter H tracks (the counter is no difference)",
          "vp_ro_seq" not in tx and "vp_rr_seq[vp_ro_unmap[c]]" in tx, "")
rn = build("noop")
check("noop: its own harness is the shared one", rn.get("harness") == "own" and rn.get("equal") is True, str(rn))
if rg.get("alone"):
    a = open(rg["alone"]).read()
    check("alone declares the own extent to the native replay", "/* vp_own_extent 8 */" in a)
    check("product sizes the candidate's object at setup", "vp_sink_own_extent(8);" in open(rg["product"]).read())
    check("H itself is not changed", open(H).read() == htext)
    check("an extent alone does not count as reaching the change",
          "vp_own_view_differs();" not in open(rg["product"]).read())
if rd.get("product"):
    check("its own pre-state counts as reaching the change (a difference it causes is explained)",
          "vp_own_view_differs();" in open(rd["product"]).read())
os.makedirs(os.path.join(d, "own_bad"))
bad = carve(bytes(4), bytes([8, 0, 0, 0, 0]))
with open(os.path.join(d, "own_bad", "carve.json"), "w") as fh:
    json.dump(bad, fh)
with open(os.path.join(d, "bad.c"), "w") as fh:
    fh.write(CANDS["delta.c"])
rb = build("bad")
check("another shape (cfg 5 bytes in the candidate's run) keeps the shared harness, with the reason",
      rb.get("harness") == "shared_harness" and "region 1" in (rb.get("why") or ""), str(rb))
os.makedirs(os.path.join(d, "own_nobuild"))
with open(os.path.join(d, "own_nobuild", "own_capture.json"), "w") as fh:
    json.dump({"status": "no-build", "reason": "error: use of undeclared identifier 'INFINITY'"}, fh)
with open(os.path.join(d, "nobuild.c"), "w") as fh:
    fh.write(CANDS["delta.c"])
rb = build("nobuild")
check("a PoC run that does not build keeps the shared harness",
      rb.get("harness") == "shared_harness" and "no-build" in (rb.get("why") or ""), str(rb))

try:
    oc = own_mod().own_calls({"ids": {"get": 0, "atof": 1}, "records": {"get": [{"seq": 0}]}},
                             {"ids": {"get": 0, "atof": 1, "alloc": 2},
                              "records": {"get": [{"seq": 0}, {"seq": 1}], "atof": [{"seq": 0}],
                                          "alloc": [{"seq": 0}]}})["records"]
except ImportError as e:
    oc = {"error": str(e)}
check("results past the vulnerable run's own (it ended at its fault) are not replayed to the candidate "
      "alone; a callee only the candidate calls keeps its results",
      {k: len(v) for k, v in oc.items()} == {"get": 1, "alloc": 1}, str(oc))

# a second run of the vulnerable program differs at cfg[1] and in argument 2's offset: the environment's
os.makedirs(os.path.join(d, "own__vul_again"))
again = carve(bytes(4), bytes([8, 5, 0, 0]))
with open(os.path.join(d, "own__vul_again", "carve.json"), "w") as fh:
    json.dump(again, fh)
os.makedirs(os.path.join(d, "own_noisy"))
noisy = carve(bytes(4), bytes([4, 6, 0, 0]))
with open(os.path.join(d, "own_noisy", "carve.json"), "w") as fh:
    json.dump(noisy, fh)
with open(os.path.join(d, "noisy.c"), "w") as fh:
    fh.write(CANDS["delta.c"])
rz = build("noisy")
check("a byte two runs of the vulnerable program already differ on is the environment's, not the "
      "candidate's own", rz.get("harness") == "own" and rz.get("delta") == 1
      and (rz.get("noise") or {}).get("bytes") == 1, str(rz))
# the object a call hands F in the vulnerable run, never allocated in the candidate's (it returns first)
vc2 = carve(bytes(4), bytes([8, 0, 0, 0]))
vc2["regions"][0]["callee"] = {"name": "alloc", "seq": 0}
vc2["calls"] = {"ids": {"alloc": 0}, "records": {"alloc": [{"seq": 0, "line": 3, "ret": (0x10000000).to_bytes(8, "little").hex(),
                                                              "writes": [], "block": {"size": 4, "hex": "00000000"}}]}}
d2 = os.path.join(tmp, "ownh2")
os.makedirs(os.path.join(d2, "own_early"))
with open(os.path.join(d2, "carve.json"), "w") as fh:
    json.dump(vc2, fh)
with open(os.path.join(d2, "own_early", "carve.json"), "w") as fh:
    json.dump(carve(bytes(4), bytes([8, 0, 0, 0])), fh)
try:
    pc2 = own_mod().align(materialize.Carve.load(d2), os.path.join(d2, "own_early"))
    notes = getattr(pc2, "own_notes", None)
except Exception as e:
    notes = f"{type(e).__name__}: {e}"
check("a candidate whose run never allocates the object keeps the shared object, with the reason",
      isinstance(notes, list) and notes and "alloc#0" in notes[0], str(notes))

print("\n[check: the own harness against the real PoC run]")
try:
    ck = own_mod().check
    r1 = ck({"status": "ok", "reproduced": False}, {"ran": True, "declared": False, "faulted": False})
    r2 = ck({"status": "ok", "reproduced": False}, {"ran": True, "declared": True, "faulted": True})
    r3 = ck({"status": "ok", "reproduced": True}, {"ran": True, "declared": False, "faulted": False})
    r4 = ck({"status": "no-build"}, {"ran": True})
except ImportError as e:
    r1 = r2 = r3 = r4 = str(e)
check("clean iff clean: both clean agrees", r1 is None, str(r1))
check("the harness fails M where the real run is clean: POC_CONTRADICTS", (r2 or ("",))[0] == "POC_CONTRADICTS", str(r2))
check("and the other way round", (r3 or ("",))[0] == "POC_CONTRADICTS", str(r3))
check("no real run: unchecked", (r4 or ("",))[0] == "OWN_HARNESS_UNCHECKED", str(r4))

if not os.path.exists(L.klee()):
    print(f"SKIPPED the judge part: no KLEE at {L.klee()}")
    print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
    sys.exit(1 if fails else 0)

print("\n[judge: each version against its own view]")


def judge(cand, harness):
    work = os.path.join(tmp, "judge_" + cand[:-2] + ("_own" if harness != H else ""))
    linked, info = engine.build_diff(target, harness, target.path(cand), 1, work)
    facts, paths, notes = engine.run_klee(linked, os.path.join(work, "kleeout"), max_time=300, fn="put")
    classes = {}
    for p in paths:
        n = C.CLASS_NAME[C.classify(p)]
        classes[n] = classes.get(n, 0) + 1
    v = C.decide(paths, violation_present=any(p.viol_v for p in paths),
                 exploration_completed=facts["exploration_completed"],
                 path_loss=facts["path_loss"] or bool(notes["unattributed"]),
                 blocked=engine.blocking_signals(info, notes, False))
    got = v.signal if isinstance(v, C.Feedback) else v.label
    print(f"    {cand} on {'its own harness' if harness != H else 'the shared harness'}: {got} {classes}")
    return got, classes


got, cls = judge("noop.c", H)
check("noop: STILL CRASHES", got == C.STILL_CRASHES, f"{got} {cls}")
got, cls = judge("grow.c", H)
check("grow on the shared harness: STILL CRASHES (the 4-byte object)", got == C.STILL_CRASHES, f"{got} {cls}")
if rg.get("product"):
    got, cls = judge("grow.c", rg["product"])
    check("grow on its own harness: PATCH_VERIFIED (its 8-byte object), the vulnerable version still violates",
          got == C.PATCH_VERIFIED and cls.get("crash_removed", 0) >= 1, f"{got} {cls}")
got, cls = judge("delta.c", H)
check("delta on the shared harness: STILL CRASHES (cfg[0] = 8)", got == C.STILL_CRASHES, f"{got} {cls}")
if rd.get("product"):
    got, cls = judge("delta.c", rd["product"])
    check("delta on its own harness: PATCH_VERIFIED (cfg[0] = 4 in its run; the vulnerable version on 8)",
          got == C.PATCH_VERIFIED, f"{got} {cls}")
os.environ["VP_NO_AGENT"] = "1"
got, cls = judge("replay.c", H)
check("replay on the shared harness: limit(), which only the fix calls, is not observed",
      got == "CALL_NOT_OBSERVED", f"{got} {cls}")
if rr.get("product"):
    got, cls = judge("replay.c", rr["product"])
    # the call itself leaves the module, an observable the vulnerable version does not make
    check("replay on its own harness: limit() returns its run's 4, the crash is removed and nothing "
          "still violates (the added call is a behaviour change)",
          got == C.FIXES_BUT_CHANGES and cls.get("crash_removed", 0) >= 1
          and not cls.get("candidate_violates_bound"), f"{got} {cls}")
del os.environ["VP_NO_AGENT"]
print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
