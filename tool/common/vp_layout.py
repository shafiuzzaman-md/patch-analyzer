"""The tool's layout: where each part lives, and one work root for everything it generates."""
import os, sys

COMMON = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(COMMON)
CONTRACT_SYNTHESIS, DIFFERENTIAL_ANALYSIS, PATCH_IMPACT_ANALYSIS = (os.path.join(SRC, d) for d in ("contract_synthesis", "differential_analysis", "patch_impact_analysis"))
CROSSCHECK, TESTS, TARGETS, RUNTIME = (os.path.join(SRC, d) for d in ("crosscheck", "tests", "targets", "runtime"))
WORK = os.environ.get("VP_WORK_ROOT") or os.path.join(SRC, "work")
# VP_N fixes the input length for every command; otherwise the harness declares it.
DEFAULT_N = int(os.environ["VP_N"]) if os.environ.get("VP_N") else None
for _d in (SRC, CROSSCHECK, PATCH_IMPACT_ANALYSIS, DIFFERENTIAL_ANALYSIS, CONTRACT_SYNTHESIS, COMMON):
    if _d not in sys.path:
        sys.path.insert(0, _d)
os.makedirs(WORK, exist_ok=True)
# Every phase imports this first. The domain's size, 2^(8(N + extra)), and the counts over it
# are exact, and past 4300 digits Python would refuse to write or read them as text.
if hasattr(sys, "set_int_max_str_digits"):
    sys.set_int_max_str_digits(0)


def declared_input_bytes(harness_c):
    """The input length the harness declares, `#define VP_N n`; None if it declares none."""
    import re
    with open(harness_c) as fh:
        m = re.search(r"^\s*#\s*define\s+VP_N\s+(\d+)", fh.read(), re.M)
    return int(m.group(1)) if m else None


def contract_lengths(case_name, sink=False):
    """The input lengths with a contract on disk for the target."""
    import glob, re
    suf = "_sink" if sink else ""
    out = []
    for p in glob.glob(os.path.join(WORK, f"contract_{case_name}_N*{suf}.json")):
        m = re.search(r"_N(\d+)" + re.escape(suf) + r"\.json$", os.path.basename(p))
        if m:
            out.append(int(m.group(1)))
    return sorted(out)


def input_bytes_on_disk(case_name, sink=False):
    """The input length of the one contract on disk for the target, for a phase that judges under it."""
    if DEFAULT_N is not None:
        return DEFAULT_N
    lengths = contract_lengths(case_name, sink)
    if len(lengths) == 1:
        return lengths[0]
    if not lengths:
        raise SystemExit(f"no contract for {case_name}; derive one first (contract.py or synthesize.py)")
    raise SystemExit(f"contracts exist for {case_name} at N={lengths}; give the length")


def klee():
    """The KLEE binary: VP_KLEE, else `klee` on PATH."""
    import shutil
    return os.environ.get("VP_KLEE") or shutil.which("klee") or "klee"


def klee_include():
    """KLEE's headers: VP_KLEE_INC, else the include/ of the tree the binary sits in
    (<tree>/build/bin/klee or <prefix>/bin/klee)."""
    if os.environ.get("VP_KLEE_INC"):
        return os.environ["VP_KLEE_INC"]
    b = os.path.realpath(klee())
    for up in (3, 2):
        root = b
        for _ in range(up):
            root = os.path.dirname(root)
        inc = os.path.join(root, "include")
        if os.path.exists(os.path.join(inc, "klee", "klee.h")):
            return inc
    return "/usr/local/include"


def bound_suffix():
    """`_t<t>` while a bound t is in force (VP_BOUND_T, bounded.py), else nothing: each t of a
    bounded contract has its own trees and contract."""
    t = (os.environ.get("VP_BOUND_T") or "").strip()
    return f"_t{int(t)}" if t else ""


def work_tree(case_name, candidate, N, zero_slack=False):
    """Where a differential run of one candidate keeps its product program and KLEE output."""
    return os.path.join(WORK, f"work_{case_name}_{candidate}_N{N}" + ("_zs" if zero_slack else "")
                        + bound_suffix())


def spec_tree(case_name, N, sink=False):
    """Where contract synthesis keeps the derivation of one contract; the sink-object mode has its own."""
    return os.path.join(WORK, f"spec_{case_name}_N{N}" + ("_sink" if sink else "") + bound_suffix())


def harness_places(case_dir, name):
    """Where a harness the contract names may live, in lookup order."""
    return [os.path.join(case_dir, name), os.path.join(WORK, name),
            os.path.join(CONTRACT_SYNTHESIS, name), os.path.join(CONTRACT_SYNTHESIS, "harnesses", name)]


def script(name):
    """Absolute path of a tool script, by bare name."""
    for d in (SRC, CONTRACT_SYNTHESIS, DIFFERENTIAL_ANALYSIS, PATCH_IMPACT_ANALYSIS, CROSSCHECK, TESTS):
        p = os.path.join(d, name)
        if os.path.exists(p):
            return p
    raise FileNotFoundError(f"no tool script named {name}")
