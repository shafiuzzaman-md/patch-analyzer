"""test_admitted_contract_written.py -- a contract the loop admits is written admitted, and a candidate's own local keeps
its size through the candidate-side edit.

contract._contract admits by the rule synthesize.diagnose applies, so a C_vul admitted with an undo log overflow on
one path (the restore is not read on the specification run) is written admitted. Where the target is a local of F,
its extent is not offered as free, and a reply that drops the first-line /* vp_own_extent 80 */ mark changes
nothing. Ends with ALL TESTS PASSED."""
import contextlib, io, json, os, sys, tempfile, types
os.environ.setdefault("VP_CANDIDATE_HARNESS", "shared")
os.environ.setdefault("VP_STUB_MODE", "off")
os.environ.setdefault("VP_ENUM_NATIVE", "0")
HERE = os.path.dirname(os.path.abspath(__file__)); SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
import vp_layout as L                                                                  # noqa: E402
import engine, synthesize, targetspec                                                  # noqa: E402
import contract as contract_mod                                                        # noqa: E402
fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


print("[contract._contract admits by the rule synthesize.diagnose applies]")
def spec():
    return {"function": "f", "violation": {"present": True, "paths": 2},
            "domain": {"inputs": 65536, "space": 65536, "paths": 3},
            "observation": {"bytes": [4]}, "coverage": {"reached": 1},
            "bound_validation": {"checked": True, "missed": 0, "spurious": 0, "by": "paths"}}
facts = lambda: {"queries": 7, "exploration_completed": True, "path_loss": False, "reasons": []}
for why in ({"undo log overflow": (1, [])}, {"call log overflow": (1, [])},
            {"store outside the registered pre-state": (3, [])},
            {"undo log overflow": (2, []), "observation table full": (1, [])}, {}):
    notes = {"unsound": bool(why), "unsound_why": why}
    sig, _ = synthesize.diagnose(spec(), facts(), [object(), object()], notes)
    refuses = sig in ("HARNESS_UNSOUND", "ENGINE_CAPACITY")
    check(f"{sorted(why) or 'sound'}: the writer refuses where the reader does ({sig})",
          contract_mod.spec_unsound(notes) == refuses, (contract_mod.spec_unsound(notes), sig))
check("the reason, an undo log overflow on one path, is written admitted",
      not contract_mod.spec_unsound({"unsound": True, "unsound_why": {"undo log overflow": (1, [])}}))

print("\n[own_edit: a local's own size is not the agent's, and a dropped mark is no change]")
import own_harness, own_edit                                                           # noqa: E402
LOCAL_H = ("void vp_harness_setup(void)\n{\n    (void)vp_sink_object();   /* a local of F that F fills */\n}\n")
CARVED_H = ("void vp_harness_setup(void)\n{\n    unsigned char *vp_obj = (unsigned char *)vp_sink_object();\n}\n")
vloc = types.SimpleNamespace(target_region=None, regions={0: {}})
vreg = types.SimpleNamespace(target_region=0, regions={0: {}})
check("a local target is recognised from H's setup", own_harness.local_target(LOCAL_H)
      and not own_harness.local_target(CARVED_H))
check("a local's extent is never free, its target region None",
      not own_edit.extent_is_free(LOCAL_H, {}, vloc, types.SimpleNamespace(regions={0: {}})))
check("a carved target the candidate's own run holds is not free",
      not own_edit.extent_is_free(CARVED_H, {}, vreg, types.SimpleNamespace(regions={0: {}})))
check("one its own run gave no object for is free, as before",
      own_edit.extent_is_free(CARVED_H, {}, vreg, types.SimpleNamespace(regions={})))
MARK = "/* vp_own_extent 80 */"
draft = MARK + "\n/* harness.c */\n" + LOCAL_H + "int vp_harness_call(void)\n{\n    return 0;\n}\n"
dropped = "/* harness.c */\n/* no value reaches the change: the draft is left unchanged */\n" + LOCAL_H + \
          "int vp_harness_call(void)\n{\n    return 0;\n}\n"
check("keep_extent puts back the draft's mark a reply left out", own_edit.keep_extent(draft, dropped).startswith(MARK))
check("and leaves a reply's own mark, and a draft without one, alone",
      own_edit.keep_extent(draft, "/* vp_own_extent 72 */\n" + dropped).startswith("/* vp_own_extent 72 */")
      and own_edit.keep_extent(dropped, "x") == "x")
work = tempfile.mkdtemp(prefix="vp_admitted_contract_written_")
f1, a1 = own_edit.static_check(draft, dropped, [], {}, False, work)
check("a reply that drops the mark changes no extent (no C1, no addition)",
      not [f for f in f1 if "extent" in f] and not [a for a in a1 if "extent" in a], (f1, a1))
f2, a2 = own_edit.static_check(draft, dropped.replace("/* harness.c */", "/* vp_own_extent 70 */\n/* harness.c */"),
                               [], {}, False, work)
check("one that sets another size on a local is refused (C1)", any("extent" in f for f in f2), f2)
product = own_harness._SETUP_HEAD + "    vp_sink_own_extent(80);   /* the candidate's own object (own_harness.py) */\n}\n"
check("the product keeps the draft's own extent where the reply has no mark",
      "vp_sink_own_extent(80);" in own_edit.product_of(dropped, draft, product, 70))
check("and takes a mark the reply sets",
      "vp_sink_own_extent(72);" in own_edit.product_of("/* vp_own_extent 72 */\n" + dropped, draft, product, 70))
print()
print("ALL TESTS PASSED" if not fails else f"{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
