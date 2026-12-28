"""Which basic blocks differ between two versions of a function, over LLVM IR.
"""
from __future__ import annotations
import re
from dataclasses import dataclass, field

# Track block boundaries and the names that shift between compilations.
_META   = re.compile(r',?\s*!\w[\w.]* !\d+')     # metadata, stripped; names may have dots
_DBG    = re.compile(r'@llvm\.dbg\.')            # debug intrinsic, line dropped
_LABEL  = re.compile(r'^([%\w.\-]+):')           # block label, starts a block
_VALTOK = re.compile(r'%[\w.\-]+')               # SSA name, renamed by first use

def _func_body(ll: str, fn: str) -> str:
    """Extract one function's instructions, from between its braces."""
    m = re.search(r'^define[^\n]*@' + re.escape(fn) + r'\b.*?\n(.*?)\n\}', ll, re.S | re.M)
    if not m:
        raise ValueError(f"function @{fn} not found in IR")
    return m.group(1)

@dataclass
class Block:
    """One basic block, compared by shape."""
    label: str
    norm: tuple            # the shape
    raw: list = field(default_factory=list)
    def __hash__(self): return hash(self.norm)
    def __eq__(self, o): return isinstance(o, Block) and self.norm == o.norm

_LBLREF = re.compile(r'label\s+(%[\w.\-]+)')      # branch target
_PHIPRD = re.compile(r',\s*(%[\w.\-]+)\s*\]')     # phi predecessor
_LRANK  = re.compile(r'%L\.\d+')                  # a ranked block reference, never a value

def _split_blocks(body: str):
    """Cut a function body into (label, instructions) per basic block."""
    blocks, cur_label, cur = [], "entry", []
    for raw in body.split('\n'):
        s = raw.strip()
        if not s: continue
        lab = _LABEL.match(s)
        if lab:
            if cur or blocks: blocks.append((cur_label, cur))
            cur_label, cur = lab.group(1), []
            continue
        if _DBG.search(s): continue
        cur.append(s)
    if cur or not blocks: blocks.append((cur_label, cur))
    return blocks

# name: is the first field in clang's own output; the match does not rely on that.
_DBGVAR = re.compile(r'^(![0-9]+) = !DILocalVariable\([^)]*?\bname: "([^"]+)"', re.M)
_DECL   = re.compile(r'@llvm\.dbg\.declare\(metadata [^,]+ (%[\w.\-]+), metadata (![0-9]+)')

def _named_slots(ll: str, body: str) -> dict:
    """Map each local's slot to its source name, read off llvm.dbg.declare."""
    names = dict(_DBGVAR.findall(ll))
    return {reg: names[md] for reg, md in _DECL.findall(body) if md in names}

def blocks_of_ll(ll: str, fn: str) -> list:
    """Reduce every block of one function to a comparable shape."""
    body = _func_body(ll, fn)
    # Needs -g. Without it no local is named and blocks that read different
    # variables can normalise alike.
    slots = _named_slots(ll, body)
    blocks = list(_split_blocks(body))
    pos = {"%" + lab: i for i, (lab, _) in enumerate(blocks)}
    out = []
    for label, insns in blocks:
        # Rename registers, and rank the blocks this one refers to by their place in
        # the function, so equal work compares equal but swapped successors, the
        # shape of an inverted condition, do not.
        order, nextid = {}, [0]
        refs = sorted({m.group(1) for line in insns
                       for m in (*_LBLREF.finditer(line), *_PHIPRD.finditer(line))},
                      key=lambda r: pos.get(r, len(pos)))
        rank = {r: f"%L.{i}" for i, r in enumerate(refs)}
        def canon(tok):
            if _LRANK.fullmatch(tok):            # a block reference, not a value
                return tok
            if tok in slots:                     # a local, named by its source name
                return "%" + slots[tok]
            if tok not in order:
                order[tok] = f"%v{nextid[0]}"; nextid[0] += 1
            return order[tok]
        norm = []
        for line in insns:
            line = line.split(';', 1)[0]
            line = _META.sub('', line)
            line = _LBLREF.sub(lambda m: f"label {rank[m.group(1)]}", line)
            line = _PHIPRD.sub(lambda m: f", {rank[m.group(1)]} ]", line)
            line = _VALTOK.sub(lambda m: canon(m.group(0)), line)
            line = ' '.join(line.split())
            if line: norm.append(line)
        out.append(Block(label=label, norm=tuple(norm), raw=insns))
    return out

def _lcs_align(a: list, b: list):
    """Align two block lists by longest common subsequence, as index pairs."""
    n, m = len(a), len(b)
    dp = [[0]*(m+1) for _ in range(n+1)]
    for i in range(n-1, -1, -1):
        for j in range(m-1, -1, -1):
            dp[i][j] = dp[i+1][j+1]+1 if a[i] == b[j] else max(dp[i+1][j], dp[i][j+1])
    i = j = 0; pairs = []
    while i < n and j < m:
        if a[i] == b[j]: pairs.append((i, j)); i += 1; j += 1
        elif dp[i+1][j] >= dp[i][j+1]: i += 1
        else: j += 1
    return pairs

def _entry_alike(a, b):
    """Whether two entry blocks differ only by allocas of locals one of them alone declares."""
    def slots(bl):
        return {ln.split(" = ", 1)[0] for ln in bl.norm if " = alloca " in ln}
    only = slots(a) ^ slots(b)
    def rest(bl):
        return tuple(ln for ln in bl.norm if not (" = alloca " in ln and ln.split(" = ", 1)[0] in only))
    return bool(only) and rest(a) == rest(b)

@dataclass
class RegionDiff:
    """The outcome of one diff."""
    fn: str
    R_v: list                # vulnerable blocks the alignment left unmatched
    R_p: list                # candidate blocks the alignment left unmatched
    matched: list            # aligned pairs, as (vulnerable index, candidate index)
    set_diff_added: int      # what a set difference would report, for the test only

def region(vul_ll: str, var_ll: str, fn: str) -> RegionDiff:
    """Diff one function between two versions already compiled to IR."""
    vb = blocks_of_ll(vul_ll, fn)
    pb = blocks_of_ll(var_ll, fn)
    # -O0 puts every local's alloca in the entry block: a local only one version declares is
    # used by that version's changed blocks alone, so it does not change the entry block
    if vb and pb and vb[0] != pb[0] and _entry_alike(vb[0], pb[0]):
        pb[0] = Block(label=pb[0].label, norm=vb[0].norm, raw=pb[0].raw)
    # Align in order, not by shape alone, so a duplicated block still counts as new.
    pairs = _lcs_align(vb, pb)
    mv = {i for i, _ in pairs}; mp = {j for _, j in pairs}
    # Take what stayed unaligned on each side as the change.
    R_v = [vb[i] for i in range(len(vb)) if i not in mv]
    R_p = [pb[j] for j in range(len(pb)) if j not in mp]
    # Count what a set difference would have reported, for the test only.
    vul_shapes = {b.norm for b in vb}
    set_added = sum(1 for b in pb if b.norm not in vul_shapes)
    diff = RegionDiff(fn=fn, R_v=R_v, R_p=R_p, matched=pairs, set_diff_added=set_added)
    return _with_retargeted(vul_ll, var_ll, fn, vb, pb, diff)


def _with_retargeted(vul_ll, var_ll, fn, vb, pb, diff):
    """The diff with every block pair aligned_differences reports moved into the modified region: a pair the
    alignment matched by shape whose branch now leads elsewhere is changed code, and only a probe on it counts the
    paths through it as changed."""
    try:
        bad = aligned_differences(vul_ll, var_ll, fn, diff)
    except Exception:
        return diff
    if not bad:
        return diff
    p_of = {b.label: j for j, b in enumerate(pb)}
    bi = {int(d["index"]) for d in bad}
    bj = {p_of[d["cnd_label"]] for d in bad if d["cnd_label"] in p_of}
    mv = {i for i, _ in diff.matched} - bi
    mp = {j for _, j in diff.matched} - bj
    return RegionDiff(fn=fn, R_v=[vb[i] for i in range(len(vb)) if i not in mv],
                      R_p=[pb[j] for j in range(len(pb)) if j not in mp],
                      matched=[(i, j) for i, j in diff.matched if i not in bi and j not in bj],
                      set_diff_added=diff.set_diff_added)



# The probes cover the blocks the alignment left unmatched (R_v, R_p). Two matched blocks have the same shape,
# and a shape ranks a branch target by its place among the instruction's own targets, so a branch retargeted to a
# block in the same relative place compares equal and the code behind it goes unprobed. The check below follows the
# successors of each matched pair by shape (a bisimulation: the two blocks are alike where their shapes agree and
# every pair of successors is alike or enters a probed block, from the entry) and reports the pairs where it fails:
# changed code the run would not count as changed.
_SRCLINE = re.compile(r'!dbg !(\d+)')
_DILOC = re.compile(r'^(![0-9]+) = !DILocation\(line: (\d+)', re.M)


_ALLOCA_LINE = re.compile(r'^[ \t]*%[\w.\-]+ = alloca\b[^\n]*\n', re.M)


def _blocks_sans_alloca(ll: str, fn: str):
    """The function's blocks shaped without their allocas: a local only one version declares changes no behaviour
    (the rule region() applies to the entry block), and dropping the alloca before shaping keeps the renaming of
    the values after it the same in both versions."""
    body = _func_body(ll, fn)
    return blocks_of_ll(ll.replace(body, _ALLOCA_LINE.sub('', body), 1), fn)


def _successors(block):
    """The labels a block's terminator names, in order."""
    for line in reversed(block.raw):
        s = line.split(';', 1)[0].strip()
        if s.startswith(("br ", "switch ", "indirectbr ")):
            return _LBLREF.findall(s)
    return []


def _src_lines(ll: str, insns):
    """The source lines the block's instructions carry in their debug locations, sorted."""
    locs = dict(_DILOC.findall(ll))
    out = set()
    for line in insns:
        for ref in _SRCLINE.findall(line):
            if ("!" + ref) in locs:
                out.add(int(locs["!" + ref]))
    return sorted(out)


def aligned_differences(vul_ll: str, var_ll: str, fn: str, diff: "RegionDiff") -> list:
    """The block pairs the two versions reach together from the entry over unprobed blocks whose shapes or successor
    counts differ, each as a dict with the two labels, the pair's place in the function, the kind ("branch target")
    and the source lines of both blocks. The pairs are the bisimulation's own, not the alignment's: two blocks
    correspond where one predecessor pair reaches them by the same edge. Empty where every path over unprobed blocks
    runs the same code in both versions."""
    vb, pb = _blocks_sans_alloca(vul_ll, fn), _blocks_sans_alloca(var_ll, fn)
    v_of = {"%" + b.label: i for i, b in enumerate(vb)}
    p_of = {"%" + b.label: j for j, b in enumerate(pb)}
    r_v = set(range(len(vb))) - {i for i, _ in diff.matched}
    r_p = set(range(len(pb))) - {j for _, j in diff.matched}
    if not vb or not pb or 0 in r_v or 0 in r_p:
        return []                                         # a probed entry: every path counts as changed
    seen, bad = set(), []
    work = [(0, 0)]
    while work:
        i, j = work.pop()
        if (i, j) in seen:
            continue
        seen.add((i, j))
        sv, sp = _successors(vb[i]), _successors(pb[j])
        if vb[i].norm != pb[j].norm or len(sv) != len(sp):
            bad.append((i, j))
            continue
        for a, b in zip(sv, sp):
            ia, jb = v_of.get(a), p_of.get(b)
            if ia is None or jb is None or ia in r_v or jb in r_p:
                continue                                  # unknown, or a probed block: covered
            work.append((ia, jb))
    return [{"vul_label": vb[i].label, "cnd_label": pb[j].label, "index": i, "kind": "branch target",
             "vul_lines": _src_lines(vul_ll, vb[i].raw), "cnd_lines": _src_lines(var_ll, pb[j].raw)}
            for i, j in sorted(bad)]


def unprobed_note(fn: str, diffs: list) -> str:
    """One transcript line beside an unexplained difference: the block pairs reached together over unprobed blocks
    that differ, by label, place and source line, or that there are none (every path over unprobed blocks runs the
    same code in both versions, so the difference is in the state or the environment, not in unprobed code)."""
    if not diffs:
        return (f"unprobed blocks of {fn}: none differ; every path over blocks the probes do not cover runs the same "
                f"code in both versions, so the difference is in the pre-state or the environment's answers")
    parts = []
    for d in diffs[:6]:
        lines = ", ".join(str(x) for x in d["cnd_lines"][:4]) or "no debug location"
        parts.append(f"block %{d['cnd_label']} of {fn} (source line(s) {lines}) is reached where the vulnerable "
                     f"version reaches block %{d['vul_label']} (its {d['index'] + 1}th) and the two differ")
    more = f"; {len(diffs) - 6} more" if len(diffs) > 6 else ""
    return (f"unprobed blocks of {fn}: {len(diffs)} pair(s) differ in their control flow and carry no probe, so a path "
            f"through them runs changed code the record counts as unchanged: " + "; ".join(parts) + more)
