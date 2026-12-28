#!/usr/bin/env python3
"""I1, contract_synthesis/facts.py: build_facts on the gtoy fixture (tests/fixtures/gtoy.py).

F reads s->buf[s->len + *s->ext]; the PoC run carved s (len, buf, the frontier word ext) and recorded helper.
1. facts.json holds every key of I1 with its type, facts.md the access, the slice and each patch.
2. The slice: lines 5 (k from s->len), 7 (the guard on s->ext, which slice.guards misses in an unnamed entry
   block), 9 (the access); variables s and k.
3. patched: F changed, 7 a diff line and an impacted line, 9 not impacted; a candidate that does not compile falls
   back to its diff lines; a change to G, outside F's call tree, is marked outside.
4. bound_recommended comes from contract_synthesis/bounded.py's recommend(obj, facts) when present, else None.
5. The census (census.py): the target object's access at line 9 follows the input, region 1's four do not, a store
   of the input-derived k follows it (gtoyw); ON from the slice lines and patched's impacted lines, on the PoC run
   and through the access chains (region 0 is off patched's lines: every access there resolves to region 1).

Needs the image (clang-14, opt-14). Ends with ALL TESTS PASSED.
"""
import json, os, shutil, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
TMP = tempfile.mkdtemp(prefix="vp_test_facts_")
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC,
                os.path.join(HERE, "fixtures")]
import gtoy                                                             # noqa: E402

G = "int G(int x)\n{\n    return x + 1;\n}\n"
extra = {"vul.c": gtoy.VUL + G, "patched.c": gtoy.PATCHED + G, "noop.c": gtoy.VUL + G,
         "broken.c": gtoy.VUL.replace("long k = s->len;", "long k = s->len") + G,
         "gfix.c": gtoy.VUL + G.replace("x + 1", "x + 2")}
td, T = gtoy.make(TMP, extra_files=extra)
# gtoyw: line 6 also stores the input-derived k into the target object (a write that follows the input)
VUL_W = gtoy.VUL.replace("    long h = helper(k);\n", "    long h = helper(k); s->buf[1] = (unsigned char)k;\n")
_tdw, TW = gtoy.make(TMP, name="gtoyw", extra_files={"vul.c": VUL_W, "patched.c": VUL_W, "noop.c": VUL_W})
os.environ.update(VP_TARGETS=td, VP_TARGET="gtoy", VP_SINK_OBJECT="1", VP_RZ="8",
                  VP_CANDIDATES="patched,broken,gfix")
import vp_layout as L                                                   # noqa: E402
L.WORK = os.path.join(TMP, "work"); os.makedirs(L.WORK, exist_ok=True)

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:600]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


if not shutil.which("clang-14"):
    print("SKIPPED: no clang-14"); sys.exit(0)

import targetspec, materialize                                          # noqa: E402
import facts                                                            # noqa: E402

t = targetspec.TARGETS["gtoy"]
carve = materialize.Carve.load(T)
t.poc[1] = bytes([6])
t.leaves = {"parts": gtoy.PLAN["parts"]}
synth = os.path.join(TMP, "synth")
os.makedirs(os.path.join(synth, "agent"))
H = os.path.join(synth, "agent", "harness_agent.c")
open(H, "w").write(gtoy.with_ext(gtoy.draft(carve)))

f = facts.build_facts(t, synth, harness=H, n=1, census=False)
on_disk = json.load(open(os.path.join(synth, "facts", "facts.json")))
md = open(os.path.join(synth, "facts", "facts.md")).read()

# 1. the keys of I1
shape = {"report": {"class", "site", "object", "access"}, "poc": {"input", "input_locations"},
         "carve": {"regions", "target_region", "pointers", "frontier"}, "slice": {"lines", "vars", "guards"},
         "f": {"name", "file", "lines"}}
for k, sub in shape.items():
    check(f"facts.json has {k} with {sorted(sub)}", isinstance(on_disk.get(k), dict) and sub <= set(on_disk[k]),
          on_disk.get(k))
check("calls is a list of the recorded calls", [c["callee"] for c in on_disk["calls"]] == ["helper"], on_disk["calls"])
check("patches: name, diff, impacted_lines, impacted_functions",
      all({"name", "diff", "impacted_lines", "impacted_functions"} <= set(p) for p in on_disk["patches"])
      and len(on_disk["patches"]) == 3, [p.get("name") for p in on_disk["patches"]])
ob_keys = {"region", "size", "symbolic_offset_accesses_on_poc", "writes_on_poc", "bound_recommended", "why"}
check("objects: one per region and 'other', with the I1 keys",
      [o["region"] for o in on_disk["objects"]] == [0, 1, "other"] and all(ob_keys <= set(o) for o in on_disk["objects"]),
      on_disk["objects"])
check("report: class, the access line and kind", f["report"]["class"] == "heap-buffer-overflow"
      and f["report"]["site"]["line"] == 9 and f["report"]["access"] == {"kind": "READ", "size": 1}, f["report"])
check("poc: the carved input and its location", f["poc"]["input"] == "06"
      and f["poc"]["input_locations"] == gtoy.PLAN["parts"], f["poc"])
check("carve: the target region, the pointer word and the frontier word", f["carve"]["target_region"] == 0
      and {"region": 1, "off": 8, "to_region": 0, "to_off": 0} in f["carve"]["pointers"]
      and any(x["region"] == 1 and x["off"] == 16 for x in f["carve"]["frontier"]), f["carve"])
check("f: F, lines 3-10, its file", f["f"]["name"] == "F" and f["f"]["lines"] == [3, 10]
      and f["f"]["file"].endswith("vul.c"), f["f"])
check("context: what the CLI rebuilds the run from", f["context"]["target"] == "gtoy" and f["context"]["n"] == 1,
      f["context"])

# 2. the slice
sl = f["slice"]
check("slice lines are 5, 7 and 9", sl["lines"] == [5, 7, 9], sl)
check("the guard on s->ext at line 7 (in the unnamed entry block)", [g["line"] for g in sl["guards"]] == [7],
      sl["guards"])
check("slice variables s (param) and k (local)", {(v["name"], v["kind"]) for v in sl["vars"]} >= {("s", "param"),
                                                                                                    ("k", "local")},
      sl["vars"])
check("the access: a read at line 9", sl["access"]["line"] == 9 and not sl["access"]["write"], sl["access"])
check("lines_text holds the slice lines", f["lines_text"].get("9", "").strip().startswith("return s->buf"),
      f["lines_text"])

# 3. the patches
by = {p["name"]: p for p in f["patches"]}
p = by["patched"]
check("patched changes F, inside F's call tree",
      [(x["name"], x["change"], x["in_f_tree"]) for x in p["impacted_functions"]] == [("F", "changed", True)],
      p["impacted_functions"])
check("patched: 7 is a diff line and an impacted line, 9 is not impacted",
      7 in p["diff_lines"] and 7 in p["impacted_lines"] and 9 not in p["impacted_lines"], p)
check("patched: read from the IR, and what the changed code reads", p["method"] == "ir"
      and "s->ext" in (p["depends_on"] or {}).get("pretty", {}).values(), p)
b = by["broken"]
check("a candidate that does not compile: its diff lines, method text, the error kept",
      b["method"] == "text" and b["impacted_lines"] == b["diff_lines"] == [5] and b["error"], b)
g = by["gfix"]
check("a change to G, outside F's call tree, is marked outside",
      [(x["name"], x["in_f_tree"]) for x in g["impacted_functions"]] == [("G", False)]
      and 13 in g["outside_f"] and set(g["outside_f"]) <= set(g["impacted_lines"]), g)
ob1 = {o["region"]: o for o in f["objects"]}
check("ON without the census, from the access chains: region 1 on the slice (s->len, s->ext, s->buf)",
      ob1[1]["on"]["slice"] is True and ob1[1]["on"]["ranges"]["slice"] == [[0, 24]], ob1[1]["on"])
check("ON without the census: the target object on the slice (the reported access), though no chain reaches it",
      ob1[0]["on"]["slice"] is True and "slice" not in ob1[0]["on"]["ranges"], ob1[0]["on"])
check("ON without the census: the target object off patched's impacted lines (every access there resolves to r1)",
      ob1[0]["on"]["patches"]["patched"] is False and ob1[1]["on"]["patches"]["patched"] is True, (ob1[0]["on"], ob1[1]["on"]))
check("calls[].on: helper (line 6, no writes) is off the slice and on patched's impacted lines",
      f["calls"][0]["on"]["slice"] is False and f["calls"][0]["on"]["patches"]["patched"] is True, f["calls"])
check("facts.md: the crash, the slice lines with their text, each patch",
      "## The crash" in md and "return s->buf[k + *s->ext]" in md and all(f"### {n}" in md for n in by), md[:400])

# 4. the recommendation, from bounded.recommend where bounded.py is present
if os.path.exists(os.path.join(os.path.dirname(facts.__file__), "bounded.py")):
    check("with bounded.py: bound_recommended a bool and the why its sentence",
          all(isinstance(o["bound_recommended"], bool) and o["why"] for o in f["objects"]), f["objects"])
else:
    check("without bounded.py: bound_recommended None and the why says so",
          all(o["bound_recommended"] is None and "bounded.py" in o["why"] for o in f["objects"]), f["objects"])
stub = os.path.join(TMP, "stub_b")
os.makedirs(stub)
open(os.path.join(stub, "bounded.py"), "w").write(
    "def recommend(obj, facts):\n    return obj.get('target'), 'toy: the target object'\n")
facts.HERE = stub                       # where facts.recommender looks for bounded.py
f2 = facts.build_facts(t, synth, harness=H, n=1, census=False)
check("with bounded.recommend: its answer per object", [o["bound_recommended"] for o in f2["objects"]]
      == [True, False, False] and f2["objects"][0]["why"].startswith("toy"), f2["objects"])

# 5. the census (the PoC run and its flipped input, natively): counts and ON per object
f3 = facts.build_facts(t, synth, harness=H, n=1)
ob = {o["region"]: o for o in f3["objects"]}
check("the census ran: the PoC and one flip", (f3.get("census") or {}).get("runs") == 2, f3.get("census"))
check("the target object: 1 access on the PoC run, at an offset that follows the input, at line 9",
      (ob[0]["accesses_on_poc"], ob[0]["symbolic_offset_accesses_on_poc"], ob[0]["writes_on_poc"]) == (1, 1, 0)
      and ob[0]["sites"] == [{"line": 9, "count": 1}], ob[0])
check("region 1 (s): 4 accesses, none that follows the input",
      (ob[1]["accesses_on_poc"], ob[1]["symbolic_offset_accesses_on_poc"], ob[1]["writes_on_poc"]) == (4, 0, 0), ob[1])
check("other memory: the stored k (F's local) is a write that follows the input", ob["other"]["writes_on_poc"] >= 1,
      ob["other"])
check("ON: the target object is on the slice (bytes 8-9, seen on the PoC run), off patched's impacted lines",
      ob[0]["on"]["slice"] is True and ob[0]["on"]["ranges"]["slice"] == [[8, 9]]
      and ob[0]["on"]["patches"]["patched"] is False, ob[0]["on"])
check("ON: region 1 is on the slice and on patched's impacted lines (len and ext, lines 5 and 7)",
      ob[1]["on"]["slice"] is True and ob[1]["on"]["patches"]["patched"] is True
      and ob[1]["on"]["ranges"]["patched"] == [[0, 8], [16, 24]], ob[1]["on"])
check("the why carries the lower-bound note", "lower bounds" in ob[0]["why"], ob[0]["why"])
tw = targetspec.TARGETS["gtoyw"]
cw = materialize.Carve.load(TW)
tw.poc[1] = bytes([6])
tw.leaves = {"parts": gtoy.PLAN["parts"]}
synw = os.path.join(TMP, "synw")
os.makedirs(os.path.join(synw, "agent"))
HW = os.path.join(synw, "agent", "harness_agent.c")
open(HW, "w").write(gtoy.with_ext(gtoy.draft(cw)))
fw = facts.build_facts(tw, synw, harness=HW, n=1)
w0 = fw["objects"][0]
check("gtoyw: the store of k into the target object is a write that follows the input (and the read still is)",
      (w0["writes_on_poc"], w0["symbolic_offset_accesses_on_poc"], w0["accesses_on_poc"]) == (1, 1, 2), w0)

print()
if fails:
    print(f"{len(fails)} FAILED: {fails}")
    sys.exit(1)
print("ALL TESTS PASSED")
