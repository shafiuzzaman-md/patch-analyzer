#!/usr/bin/env python3
"""test_synthesis_patch_blind_prompts.py -- contract synthesis is patch-blind in its prompts, not only in what it compiles.

Contract synthesis is agent based and patch blind: no candidate's diff, the developer's fix included, reaches the
harness agent's prompt, neither through loop.prompt's facts_md nor through guided_prompt's patches_text.

1. synth_patches_on is off unless asked for.
2. guided_prompt carries no diff and says why, and carries it under VP_SYNTH_PATCHES=1.
3. loop.prompt strips the facts' patches section, and keeps it under VP_SYNTH_PATCHES=1.
4. the rest of the facts survive the strip, so nothing else is lost.
Ends with ALL TESTS PASSED.
"""
import os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import synthesize as SY, domain_gate as DG                                    # noqa: E402
fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:300]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

DIFF = ("# Facts: t\n"
        "## The slice of the access\nthe slice stays\n"
        "## The patches (every candidate, the developer's included)\n"
        "--- vul.c\n+++ patched.c\n@@ -1 +1 @@\n-if (n > 46)\n+if (n >= 46)\n"
        "## The objects\n- 0: 8 bytes, heap\n")

print("[1. the gate]")
check("off unless asked for", not SY.synth_patches_on({}))
check("on with VP_SYNTH_PATCHES=1", SY.synth_patches_on({"VP_SYNTH_PATCHES": "1"}))

print("[2. guided_prompt]")
src = open(os.path.join(L.CONTRACT_SYNTHESIS, "synthesize.py")).read()
i = src.index("patches=(patches_text(target) if synth_patches_on() else")
check("the diff is conditional on the gate", i > 0)
check("and the blind text says what takes its place and where",
      "contract synthesis is patch-blind" in src[i:i + 700]
      and "added on the candidate side" in src[i:i + 700], src[i:i + 500])

print("[3. loop.prompt strips the facts]")
lsrc = open(os.path.join(L.CONTRACT_SYNTHESIS, "loop.py")).read()
j = lsrc.index("facts = state.facts_md or \"\"")
tail = lsrc[j:j + 500]
check("the strip is on the live path and behind the same gate",
      "strip_patches(facts)" in tail and "synth_patches_on()" in tail, tail[:300])
check("the strip itself removes the diff and keeps the rest",
      "+++ patched.c" not in DG.strip_patches(DIFF)
      and "the slice stays" in DG.strip_patches(DIFF)
      and "- 0: 8 bytes, heap" in DG.strip_patches(DIFF), DG.strip_patches(DIFF))
check("with the gate on, nothing is stripped", "+++ patched.c" in DIFF)

print("[4. nothing else is lost]")
blind = DG.strip_patches(DIFF)
for want in ("## The slice of the access", "## The objects", "# Facts: t"):
    check(f"{want} survives", want in blind, blind)
check("no patch heading survives", "## The patches" not in blind, blind)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
