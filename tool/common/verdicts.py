"""The three verdicts, in the paper's words; their exact strings are the tool's output.

A verdict names what was found about
the PATCH, the tag beside it says whether the exploration was EXHAUSTIVE or PARTIAL, and an absence
claim states the share of the domain the counted cells account for (count.report, and covered_pct
in the manifest).

The EXPECT tokens callers pass on the command line (PATCH_VERIFIED, STILL_CRASHES,
FIXES_BUT_CHANGES) are identifiers, not output: the batch scripts and the
targets use them, and crosscheck/groundtruth.py, the hardware oracle, prints those same tokens on its
own VERDICT line. A record may carry a verdict's other spelling, so
canonical() maps either spelling to the output string.
"""

# The patch removes the reported crash and changes nothing else observable. An ABSENCE claim over
# the domain, so it carries the covered share: complete over the part the counts account for.
PATCH_VERIFIED = "Complete fix and functionally equivalent"

# The crash is gone, but some input that never crashed now behaves differently. Also an absence
# claim about the crash, so it carries the covered share too.
FIXES_BUT_CHANGES = "Complete fix but functionality differs"

# Some input still reads past the declared bound. A PRESENCE claim, which one witnessing path
# establishes, so it needs no exhaustive exploration and no covered share.
STILL_CRASHES = "Incomplete fix"

ALL = (PATCH_VERIFIED, FIXES_BUT_CHANGES, STILL_CRASHES)

# The two verdicts that conclude from an absence. Only these are qualified by the covered share.
ABSENCE_CLAIMS = (PATCH_VERIFIED, FIXES_BUT_CHANGES)

# The other spelling of each verdict, which a record may carry.
EARLIER_VERDICT_NAMES = {"PATCH_VERIFIED": PATCH_VERIFIED,
               "FIXES CRASH BUT CHANGES BEHAVIOR": FIXES_BUT_CHANGES,
               "STILL CRASHES (BUG NOT FULLY FIXED)": STILL_CRASHES}

# Every spelling of each verdict, for a reader that must match either.
ALL_SPELLINGS = {PATCH_VERIFIED: ("PATCH_VERIFIED", PATCH_VERIFIED),
                 FIXES_BUT_CHANGES: ("FIXES CRASH BUT CHANGES BEHAVIOR", FIXES_BUT_CHANGES),
                 STILL_CRASHES: ("STILL CRASHES (BUG NOT FULLY FIXED)", STILL_CRASHES)}


def canonical(label):
    """The output string of a verdict, whichever spelling it was recorded in."""
    return EARLIER_VERDICT_NAMES.get((label or "").strip(), label)


def is_verdict(label, which):
    """True where `label`, in either spelling, is the verdict `which`."""
    return canonical(label) == which


def concludes_from_absence(label):
    """True where the verdict claims something is absent over the domain, so the covered share
    qualifies it. An incomplete fix is a presence claim and needs no such qualification."""
    return canonical(label) in ABSENCE_CLAIMS
