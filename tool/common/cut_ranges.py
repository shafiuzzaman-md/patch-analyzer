"""cut_ranges.py -- the addresses the replay hands out as the recording's boundary, one table for
every module that hands them out. All lie in [CUT_LO, CUT_HI), an unmapped gap of ASan's x86-64
layout where no KLEE object is placed (kdalloc segments sit near 2^44). A read there ends the
path; the harness or module publishes each range it uses (klee_print_expr "vp_cut" / "vp_cut_end")
and only a published range is the boundary (engine.cut_table)."""

CUT_LO, CUT_HI = 0x100000000, 0x180000000

# a pointer word the result recorder did not follow: VP_RR_CUT(k) = RR_CUT + (k << 16), k <= RR_CUT_MAX_K
RR_CUT, RR_CUT_MAX_K = 0x100000000, 0x6fff

# an indirect call's unrecorded (site, target), past its recording, or a null pointer:
# ICALL_CUT + (k << 12), k < ICALL_CUT_MAX_K, below ICALL_TOKEN
ICALL_CUT, ICALL_CUT_MAX_K = 0x170000000, 0xf000

# a recorded target outside the module stands for ICALL_TOKEN + (j << 4), below HAVOC_LO
ICALL_TOKEN, ICALL_TOKEN_MAX_J = 0x17f000000, 0xf0000

# the havoc stubs' block
HAVOC_LO, HAVOC_HI = 0x17ff00000, 0x180000000


def rr_cut(k):
    return RR_CUT + (min(int(k), RR_CUT_MAX_K) << 16)


def icall_cut(k):
    return ICALL_CUT + (min(int(k), ICALL_CUT_MAX_K - 1) << 12)


def icall_token(j):
    return ICALL_TOKEN + (min(int(j), ICALL_TOKEN_MAX_J - 1) << 4)
