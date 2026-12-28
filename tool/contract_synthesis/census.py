#!/usr/bin/env python3
"""census.py -- which accesses of the PoC run follow the input, per object of the carve (I1's objects).

Every load and store of the module gets a logging call (splice, applied through contract._build_replay_sink's
ll_hook before the access checks), and the harness the check copy harness_check builds (its entry walker gives each
region's base at F's entry). One native process runs the PoC input and, for each input byte, the PoC with that byte
flipped (at most 16 runs, over byte groups beyond 16 bytes). The replay runs the harness three times per input (the
object plain, then against each guard page); the plain run's log is the one read. An access of the PoC run follows
the input when, at the same place in a flipped run's log (the same site, in the common prefix of the two logs), its
offset in its object differs; a store follows it when its offset or its value differs. Flips find a dependence only
where flipping that byte changes the access, so the counts are lower bounds.

ON (I1 objects[].on): an object is on the slice, or on patch P's impacted lines, when an access at a slice line (an
impacted line of P) touches it on the PoC run; elsewhere it stays "unknown" (the census sees one path).
"""
from __future__ import annotations
import collections, os, re, struct

HERE = os.path.dirname(os.path.abspath(__file__))

CAP = 1 << 16                 # records buffered before a write
FLIPS = 16                    # perturbed runs at most
SEGMENT = 0xFFFFFFFF          # the record vp_cs_begin writes at each run of the harness
REC = struct.Struct("<IIQQQ")  # site, kind, address, size, value
LOAD, STORE, NO_VALUE = 0, 1, 2


# ------------------------------------------------------------------ the splice
def splice(ll):
    """The module with `call void @vp_cs(i32 site, i8* addr, i64 size, i64 value, i32 kind)` before every load
    and store of its defined functions, and the site table {site: (function, !dbg id, kind)} in `splice.sites`."""
    import probes
    out, fn, n, k = [], None, 0, 0
    sites = {}
    for line in ll.split("\n"):
        d = probes._DEFINE.match(line)
        if d:
            fn = d.group(1)
        elif line.startswith("}"):
            fn = None
        acc = None
        if fn is not None and not fn.startswith(("vp_", "klee_", "__sanitizer")):
            try:
                acc = probes._parse_access(line)
            except probes.SpliceError:
                acc = None
        if acc:
            kind, vty, pty, addr = acc
            w = probes._width(vty)
            if w is not None:
                dbg = probes._DBG.search(line)
                tag = f", {dbg.group(0)}" if dbg else ""
                # a store stays directly after its __sanitizer_cov_store callback (probes.check_store_instrumentation)
                held = out.pop() if out and out[-1].strip().startswith("call void @__sanitizer_cov_store") else None
                a = f"%vpcsa{k}"
                out.append(f"  {a} = bitcast {pty} {addr} to i8*")
                val, flag = "0", NO_VALUE
                if kind == "store":
                    v = _value64(line, vty, k)
                    if v is not None:
                        out += v[0]
                        val, flag = v[1], 0
                out.append(f"  call void @vp_cs(i32 {n}, i8* {a}, i64 {w}, i64 {val}, i32 "
                           f"{(STORE if kind == 'store' else LOAD) | flag}){tag}")
                sites[n] = (fn, dbg.group(0)[5:] if dbg else None, kind)
                n += 1
                k += 1
                if held is not None:
                    out.append(held)
        out.append(line)
    text = "\n".join(out)
    if n:
        text += "\ndeclare void @vp_cs(i32, i8*, i64, i64, i32)\n"
    splice.sites = sites
    return text


splice.sites = {}


def _value64(line, vty, k):
    """([instructions], i64 operand) widening a store's value to 64 bits, or None for a type not logged."""
    import probes
    rest = re.match(r"^\s*store\s+(?:volatile\s+)?(.*)$", line).group(1)
    parts = probes._strip_meta(rest)
    _t, val = probes._split_type_value(parts[0])
    t = f"%vpcsv{k}"
    m = re.fullmatch(r"i(\d+)", vty)
    if m:
        bits = int(m.group(1))
        if bits == 64:
            return [], val
        if bits < 64:
            return [f"  {t} = zext {vty} {val} to i64"], t
        return None
    if vty.endswith("*"):
        return [f"  {t} = ptrtoint {vty} {val} to i64"], t
    if vty == "double":
        return [f"  {t} = bitcast double {val} to i64"], t
    if vty == "float":
        return [f"  {t}f = bitcast float {val} to i32", f"  {t} = zext i32 {t}f to i64"], t
    return None


# ------------------------------------------------------------------ the runtime and the harness copy
RUNTIME_C = r"""/* census.py: the module's accesses, logged per run of the harness (census builds only) */
#include <stdint.h>
struct vp_cs_rec {{ uint32_t site, kind; uint64_t addr, size, value; }};
static struct vp_cs_rec vp_cs_buf[{cap}];
static unsigned long vp_cs_n, vp_cs_runs;
static long vp_cs_fd = -1;
static long vp_cs_sys(long n, long a, long b, long c)
{{ long r; __asm__ volatile ("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory"); return r; }}
static void vp_cs_flush(void)
{{
    if (vp_cs_fd < 0) vp_cs_fd = vp_cs_sys(2, (long)"{path}", 01 | 0100 | 02000, 0644);
    if (vp_cs_fd >= 0 && vp_cs_n) vp_cs_sys(1, vp_cs_fd, (long)vp_cs_buf, (long)(vp_cs_n * sizeof vp_cs_buf[0]));
    vp_cs_n = 0;
}}
void vp_cs_begin(void)
{{
    vp_cs_flush();
    vp_cs_buf[0].site = 0xFFFFFFFFu; vp_cs_buf[0].kind = (uint32_t)vp_cs_runs++;
    vp_cs_buf[0].addr = vp_cs_buf[0].size = vp_cs_buf[0].value = 0;
    vp_cs_n = 1;
}}
void vp_cs(uint32_t site, void *addr, uint64_t size, uint64_t value, uint32_t kind)
{{
    if (!vp_cs_runs) return;
    if (vp_cs_n == {cap}) {{ vp_cs_flush(); }}
    vp_cs_buf[vp_cs_n].site = site; vp_cs_buf[vp_cs_n].kind = kind;
    vp_cs_buf[vp_cs_n].addr = (uint64_t)(uintptr_t)addr; vp_cs_buf[vp_cs_n].size = size;
    vp_cs_buf[vp_cs_n].value = value;
    vp_cs_n++;
}}
"""


def harness_copy(text, carve, entry_dump):
    """harness_check's check copy (the entry walker), with vp_cs_begin() after the walk."""
    import harness_check as hc
    t = hc.check_variant(text, carve, entry_dump)
    return t.replace("\n    vp_gc_entry();", "\n    vp_gc_entry();\n    vp_cs_begin();", 1)


def inputs(poc):
    """The PoC, then the PoC with each byte flipped (over byte groups beyond FLIPS bytes)."""
    n = len(poc)
    out = [bytes(poc)]
    groups = [[i] for i in range(n)] if n <= FLIPS else [[i for i in range(n) if i * FLIPS // n == g]
                                                         for g in range(FLIPS)]
    for g in groups:
        b = bytearray(poc)
        for i in g:
            b[i] ^= 0xFF
        out.append(bytes(b))
    return out, groups


# ------------------------------------------------------------------ reading the logs
def segments(path):
    """The runs of the harness, in order: [[(site, kind, addr, size, value)]]."""
    out = []
    try:
        data = open(path, "rb").read()
    except OSError:
        return out
    cur = None
    for rec in REC.iter_unpack(data[:len(data) // REC.size * REC.size]):
        if rec[0] == SEGMENT:
            cur = []
            out.append(cur)
        elif cur is not None:
            cur.append(rec)
    return out


class Places:
    """An address as (object, offset): a carved region by its base at F's entry, else ("other", address)."""

    def __init__(self, block, carve, rz):
        self.spans = []
        for rid, (base, raw) in ((block or {}).get("regs") or {}).items():
            size = int(carve.regions[rid]["size"]) if rid in carve.regions else len(raw)
            self.spans.append((base, base + size + rz, rid, size))
        self.spans.sort()

    def at(self, addr):
        for lo, hi, rid, size in self.spans:
            if lo <= addr < hi:
                return rid, addr - lo, addr - lo >= size
        return "other", addr, False


def compare(poc_log, flip_log, places0, places1):
    """{index in the PoC log: (offset differs, value differs)} over the common prefix of the two logs' sites."""
    out = {}
    for j, (a, b) in enumerate(zip(poc_log, flip_log)):
        if a[0] != b[0]:
            break
        pa, pb = places0.at(a[2]), places1.at(b[2])
        moved = pa[:2] != pb[:2]
        wrote = False
        if a[1] & 1 and not a[1] & NO_VALUE:
            va, vb = places0.at(a[4]), places1.at(b[4])
            # a stored pointer into a region compares by its offset there, not by the run's address
            wrote = (va[:2] != vb[:2]) if va[0] != "other" or vb[0] != "other" else a[4] != b[4]
        if moved or wrote:
            out[j] = (moved, wrote)
    return out


# ------------------------------------------------------------------ the whole
def measure(target, carve, harness_text, n, poc, work, rz=None, module=None):
    """Build the census copy, run the PoC and its flips in one process; returns the logs, places and site table.
    `module`: the program source to build (a candidate's), the vulnerable one by default."""
    import contract, engine, harness_check as hc
    from engine import write_text
    os.makedirs(work, exist_ok=True)
    entry = os.path.abspath(os.path.join(work, "entry_dump.txt"))
    log = os.path.abspath(os.path.join(work, "census.bin"))
    for p in (entry, log):
        if os.path.exists(p):
            os.remove(p)
    hpath = os.path.join(work, "harness_census.c")
    write_text(hpath, harness_copy(harness_text, carve, entry))
    io = os.path.abspath(os.path.join(work, "vp_gc_io.c"))
    write_text(io, hc.IO_C)
    rt = os.path.abspath(os.path.join(work, "vp_census_rt.c"))
    write_text(rt, RUNTIME_C.format(cap=CAP, path=log))
    sites = {}

    def hook(ll):
        out = splice(ll)
        sites.update(splice.sites)
        write_text(os.path.join(work, "census_sites.ll"), out)
        return out
    binary, _ = contract._build_replay_sink(target, hpath, n, os.path.join(work, "replay"), extra_sources=(io, rt),
                                            ll_hook=hook, module=module)
    ins, groups = inputs(poc)
    recs = list(contract._replay_lines(binary, [x.hex() for x in ins], os.path.join(work, "run")))
    segs, blocks = segments(log), hc.parse_dump(entry)
    plain, places, k = [], [], 0
    for r in recs:
        if r is None or r.excluded:
            plain.append(None); places.append(None)
            continue
        plain.append(segs[k] if k < len(segs) else None)
        places.append(Places(blocks[k] if k < len(blocks) else None, carve, engine.RZ if rz is None else rz))
        k += 3                        # the plain run, then the object against each guard page
    return {"binary": binary, "sites": sites, "logs": plain, "places": places, "groups": groups,
            "inputs": [x.hex() for x in ins]}


def site_lines(sites, ll, facts):
    """{site: line key} through the module's debug information (facts.Dbg)."""
    import facts as F
    dbg = F.Dbg(ll)
    lk = F.Lines(((facts or {}).get("f") or {}).get("file"))
    out = {}
    for s, (_fn, did, _kind) in sites.items():
        loc = dbg.loc.get(did) if did else None
        out[s] = lk.key(loc) if loc else None
    return out


def apply(target, carve, harness, n, facts, work):
    """Fill facts["objects"] counts, sites and ON from the census; returns its summary."""
    poc_hex = ((facts or {}).get("poc") or {}).get("input")
    if not poc_hex:
        return {"error": "no PoC input to run"}
    text = open(harness, errors="replace").read()
    m = measure(target, carve, text, n, bytes.fromhex(poc_hex), os.path.join(work, "census"))
    if not m["logs"] or m["logs"][0] is None:
        return {"error": "the PoC input did not reach the harness's call", "inputs": len(m["inputs"])}
    ll = open(os.path.join(work, "census", "census_sites.ll"), errors="replace").read()
    lines = site_lines(m["sites"], ll, facts)
    poc_log, p0 = m["logs"][0], m["places"][0]
    dep = {}
    compared = 0
    for log, pl in zip(m["logs"][1:], m["places"][1:]):
        if log is None:
            continue
        compared += 1
        for j, (moved, wrote) in compare(poc_log, log, p0, pl).items():
            o = dep.get(j, (False, False))
            dep[j] = (o[0] or moved, o[1] or wrote)
    slice_lines = set(((facts or {}).get("slice") or {}).get("lines") or [])
    impacted = {p["name"]: set(p.get("impacted_lines") or []) for p in (facts or {}).get("patches") or []}
    per = collections.defaultdict(lambda: {"accesses": 0, "sym": 0, "writes": 0, "sites": collections.Counter(),
                                           "on_slice": set(), "on_patch": collections.defaultdict(set)})
    for j, (site, kind, addr, size, _v) in enumerate(poc_log):
        obj, off, _past = p0.at(addr)
        ln = lines.get(site)
        rec = per[obj]
        rec["accesses"] += 1
        moved, wrote = dep.get(j, (False, False))
        if moved:
            rec["sym"] += 1
        if kind & 1 and (moved or wrote):
            rec["writes"] += 1
        if (moved or wrote) and ln is not None:
            rec["sites"][ln] += 1
        if obj != "other" and ln is not None:
            if ln in slice_lines:
                rec["on_slice"].add((off, off + size))
            for p, ls in impacted.items():
                if ln in ls:
                    rec["on_patch"][p].add((off, off + size))
    for o in (facts or {}).get("objects") or []:
        if isinstance(o["region"], str) and o["region"] != "other":
            continue                     # a block a recorded call returned: the walk does not place it ("other")
        r = per.get(o["region"])
        o["accesses_on_poc"] = r["accesses"] if r else 0
        o["symbolic_offset_accesses_on_poc"] = r["sym"] if r else 0
        o["writes_on_poc"] = r["writes"] if r else 0
        o["sites"] = ([{"line": ln, "count": c} for ln, c in r["sites"].most_common(8)] if r else [])
        if o["region"] == "other":
            continue
        on = {"slice": True if (r and r["on_slice"]) or o.get("target") else "unknown",
              "patches": {p: True if r and r["on_patch"].get(p) else "unknown" for p in impacted},
              "ranges": {"slice": _merge(r["on_slice"]) if r else [],
                         **{p: _merge(v) for p, v in (r["on_patch"].items() if r else [])}},
              "from": "the PoC run"}
        o["on"] = on
    return {"runs": compared + 1, "inputs": len(m["inputs"]), "flipped_groups": len(m["groups"]),
            "records": len(poc_log), "dependent": len(dep),
            "note": "lower bounds: an access follows the input where flipping one input byte (group) moves it"}


def _merge(ranges):
    out = []
    for lo, hi in sorted(ranges):
        if out and lo <= out[-1][1]:
            out[-1][1] = max(out[-1][1], hi)
        else:
            out.append([lo, hi])
    return out[:32]


# ------------------------------------------------------------------ ON, the static half
_PTR_ARG = re.compile(r"(?:\S+\*|ptr)(?:\s+noundef)?(?:\s+nonnull)?\s+(%[\w.$-]+)")
_SKIP_CALL = re.compile(r"call [^@]*@(?:llvm\.|__sanitizer|vp_|klee_)")


def _pointers(line):
    """The pointers an instruction reads or writes through: a load's or store's address, a call's pointer arguments."""
    import probes
    try:
        acc = probes._parse_access(line)
    except probes.SpliceError:
        return None                      # an access the reader does not know: unresolved
    if acc:
        return [(acc[3], probes._width(acc[1]) or 1)]
    if re.search(r"\bcall\b", line):
        if _SKIP_CALL.search(line):
            return []
        m = re.search(r"call [^(]*@[\w.$\"-]+\((.*)\)", line)
        return [(p, 1) for p in _PTR_ARG.findall(m.group(1))] if m else None
    return []


def static_on(target, carve, ll, facts):
    """{set: (regions hit {rid: [[lo, hi]]}, complete)} for the slice and each patch: the regions the accesses on its
    lines in F reach through the carve's pointer words (materialize.eval_location over carvecrit.access_chain). An
    access whose chain does not resolve makes the set incomplete, unless it is F's own stack memory; a line outside
    F does too."""
    import materialize, slice as vp_slice
    import facts as Fm
    fn = target.function
    ssa = vp_slice.ssa_form(ll)
    params, lines, _t = vp_slice._function(ssa, fn)
    if lines is None:
        return {}
    lay = materialize.Layout(materialize.parse_structs(ssa))
    defs = materialize.defs_of(lines)
    sdefs, _blocks = vp_slice._defs(lines)
    dbg = Fm.Dbg(ssa)
    lk = Fm.Lines(((facts or {}).get("f") or {}).get("file"))
    fr = ((facts or {}).get("f") or {}).get("lines") or [None, None]
    sets = {"slice": set(((facts or {}).get("slice") or {}).get("lines") or [])}
    for p in (facts or {}).get("patches") or []:
        sets[p["name"]] = set(p.get("impacted_lines") or []) - set(p.get("outside_f") or [])
    out = {}
    for name, want in sets.items():
        hits, complete = collections.defaultdict(list), True
        if any(not isinstance(k, int) or (fr[0] and fr[1] and not fr[0] <= k <= fr[1]) for k in want):
            complete = False             # a line outside F: its accesses are not rooted at F's arguments
        for ln in lines:
            if lk.key(dbg.of(ln)) not in want:
                continue
            ptrs = _pointers(ln)
            if ptrs is None:
                complete = False
                continue
            for v, w in ptrs:
                if not v.startswith("%"):
                    if v.startswith("@"):
                        complete = False     # a global: not an argument's region (the carve may still hold it)
                    continue
                try:
                    r, off = materialize.eval_location(defs, lay, v, params, carve)
                    hits[r].append([off, off + w])
                except Exception:                # no chain, a dynamic index, a word the carve did not resolve
                    base, _idx, via = vp_slice.base_and_index(sdefs, params, v)
                    if not via and (sdefs.get(base, ("",))[0] or "").startswith("alloca"):
                        continue             # F's own stack memory, no region of the carve
                    complete = False
        out[name] = ({r: _merge(v) for r, v in hits.items()}, complete)
    return out


def apply_static(target, carve, ll, facts):
    """objects[].on refined by static_on: True where an access on the lines reaches the region, False where every
    access on them resolves and none does (and the PoC run saw none), else as the census left it."""
    try:
        st = static_on(target, carve, ll, facts)
    except Exception as e:                  # a reading the IR does not allow leaves ON as the census set it
        return {"error": str(e)[:200]}
    for o in (facts or {}).get("objects") or []:
        if o["region"] == "other" or not isinstance(o["region"], int):
            continue
        on = o.setdefault("on", {"slice": "unknown", "patches": {}})
        on.setdefault("ranges", {})
        for name, (hits, complete) in st.items():
            cur = on.get("slice") if name == "slice" else on.setdefault("patches", {}).get(name, "unknown")
            if o["region"] in hits:
                val = True
                on["ranges"][name] = _merge([tuple(x) for x in on["ranges"].get(name, [])]
                                            + [tuple(x) for x in hits[o["region"]]])
            elif cur is True:
                val = True
            else:
                val = False if complete else "unknown"
            if name == "slice":
                on["slice"] = val
            else:
                on["patches"][name] = val
        on["from"] = "the PoC run and the access chains" if on.get("from") else "the access chains"
    return {name: {"regions": sorted(map(str, h)), "complete": c} for name, (h, c) in st.items()}
