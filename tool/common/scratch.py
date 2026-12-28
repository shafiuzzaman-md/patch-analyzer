"""scratch.py -- the bulk a run writes for itself, and the point after its last reader where it goes.

Three kinds of file fill a cell's work tree, and each has one reader:
  pcs.bin, slots.bin       the twin's slots and gate PCs (enumerate_native.run), read back by run() itself
  inputs.hex, out.txt      a native replay's feed and answers (contract._replay), read back by the generator itself
  .smt2 .cnf .kquery       KLEE's path constraints and the counter's CNF, read by the count, the fit (bounds), the
                           havoc check and the witness split, all before record_run writes the cell's record
  .ll .bc .o run.istats    the build's modules, KLEE's assembly and instruction coverage, read by branchcov and the
                           coverage readers before the record; record_run copies the modules it files first
The first two go as soon as their reader is done (unlink). The rest go when record_run has written the cell's record,
and only out of the trees that cell wrote for itself (sweep over cell_trees): the synthesis tree is not among them,
since the other candidates are judged on copies of it, and a cell that ended without a verdict or a budget signal
keeps everything for its diagnosis (final). VP_KEEP_SCRATCH=1 keeps every file.
"""
from __future__ import annotations
import glob, os, re, sys

KEEP_ENV = "VP_KEEP_SCRATCH"
SUFFIXES = (".smt2", ".cnf", ".kquery", ".ll", ".bc", ".o")
NAMES = ("run.istats", "pcs.bin", "slots.bin", "inputs.hex", "out.txt")
# a cell is complete with a verdict, or with the budget signal the acceptance rule takes as final
BUDGET = ("EXPLORATION_PARTIAL", "SYNTHESIS_BUDGET_EXHAUSTED", "COUNT_BUDGET_EXHAUSTED", "ANALYSIS_BUDGET_EXHAUSTED")


def keep():
    return os.environ.get(KEEP_ENV) == "1"


def unlink(*paths):
    """Remove files their reader has finished with. Returns the bytes freed; 0 under VP_KEEP_SCRATCH=1."""
    if keep():
        return 0
    freed = 0
    for p in paths:
        try:
            size = os.path.getsize(p)
            os.remove(p)
            freed += size
        except OSError:
            pass
    return freed


def scratch_file(name):
    return name in NAMES or name.endswith(SUFFIXES)


def plan(*roots):
    """The scratch files under the trees, as (path, size), without removing anything."""
    out = []
    for root in roots:
        for d, _dirs, files in os.walk(root):
            for f in files:
                if scratch_file(f):
                    p = os.path.join(d, f)
                    try:
                        out.append((p, os.lstat(p).st_size))
                    except OSError:
                        pass
    return out


def sweep(*roots):
    """Remove the scratch files under the trees. Returns (files, bytes) removed; (0, 0) under VP_KEEP_SCRATCH=1."""
    if keep():
        return 0, 0
    n = b = 0
    for p, size in plan(*roots):
        try:
            os.remove(p)
            n, b = n + 1, b + size
        except OSError:
            pass
    return n, b


def cell_trees(case_name, candidate, N, work_root=None):
    """The trees one candidate's cell writes for itself under the work root: its differential runs (zero-slack or not,
    at a bound or not), its escalation and its bounded fit. The synthesis and specification trees are not among them."""
    import vp_layout as L
    root = work_root or L.WORK
    c = re.escape(f"{case_name}_{candidate}")
    pats = [re.compile(rf"^work_{c}_N{N}(_zs)?(_t\d+)?$"), re.compile(rf"^esc_{c}_N{N}$"),
            re.compile(rf"^bounded_{c}$")]
    try:
        names = sorted(os.listdir(root))
    except OSError:
        return []
    return [os.path.join(root, n) for n in names
            if any(p.match(n) for p in pats) and os.path.isdir(os.path.join(root, n))]


def final(result, impact=None):
    """Whether a cell's result is complete: a verdict, or one of the budget signals, and no count left incomplete
    (COUNT_INCOMPLETE keeps the constraints for a count run again)."""
    r = result or {}
    if (impact or {}).get("status") == "COUNT_INCOMPLETE":
        return False
    return bool(r.get("verdict")) or r.get("status") in BUDGET


def main(argv):
    """scratch.py [--dry-run] TREE...: what the sweep removes under the trees (--dry-run lists it by class)."""
    dry = "--dry-run" in argv
    roots = [a for a in argv if a != "--dry-run"]
    if not roots:
        print(main.__doc__)
        return 2
    rows = plan(*roots)
    by = {}
    for p, size in rows:
        f = os.path.basename(p)
        k = f if f in NAMES else next(s for s in SUFFIXES if f.endswith(s))
        c, b = by.get(k, (0, 0))
        by[k] = (c + 1, b + size)
    for k, (c, b) in sorted(by.items(), key=lambda kv: -kv[1][1]):
        print(f"{b / 1048576:10.1f} MB {c:7d} {k}")
    print(f"{sum(b for _, b in rows) / 1048576:10.1f} MB {len(rows):7d} total"
          + (" (dry run, nothing removed)" if dry else ""))
    if not dry:
        n, b = sweep(*roots)
        print(f"removed {n} files, {b / 1048576:.1f} MB")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
