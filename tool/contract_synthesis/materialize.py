#!/usr/bin/env python3
"""materialize.py -- the harness generator for a carved entry state.

Turn a carve (format "carve/v1") into harness.c for the
vp_harness.h interface, plus the reply file the tool consumes. The carve is the
real pre-state at F's entry, taken from the PoC run (test carving). Only the
deciding bytes are made symbolic (selective symbolic execution): the generator
copies vp_input()'s symbolic bytes over the one place F reads the deciding value,
leaving the carved surround concrete.

Two halves, kept apart so the mechanical materialization can be tested without
the tool present:

  emit_harness(carve, plan, closure_text, signature)   pure; builds the C text
  analyse(target_dir, carve)                            imports the tool, compiles
                                                        the module, runs the slice
                                                        and oracle, and the layout
                                                        engine, to produce `plan`

The plan is never hand-written for a real target: analyse() derives it from the
slice, the oracle and debug info. A hand plan is used only by the unit tests of
the materialization, over synthetic carves.

Decisions:
  - Relocation, not fixed addresses: each carved region is malloc'd
    in setup before vp_arm, filled, and its recorded pointer words patched to the
    allocated bases. The target region is vp_sink_object(); non-target regions are
    vp_track'd.
  - OWN layout: the target object keeps the carve and the N symbolic
    deciding bytes are copied to the one offset F reads them from.
  - The mechanical assume only where an index into the object would
    otherwise overshoot the redzone window. base_off is where the object-reaching
    pointer word lands, found by evaluating the access's own pointer chain in the
    carved state (the slice's SSA walked back to an argument through recorded words).
  - No pointer value from the PoC run is baked into the bytes: recorded pointer words
    are zero in the arrays and patched in setup; unresolved words (cut by the capture's
    budget or depth) stay zero, a null frontier as in test carving.
  - The symbolic copy never runs past the deciding location: the field's width for an
    index, the object's end (and a carved C-string terminator) for an object input.
  - A block of the program's own allocator is not the object: where the carve measured the
    object_extent allocator.json names, and it passes extent_rejection, the sink object is
    that sub-range and the rest of the block an ordinary region (split_carve).

Addresses in a carve are decimal strings; offsets and sizes
are numbers; region bytes are lowercase hex.
"""
from __future__ import annotations
import argparse, json, os, re, sys


# --------------------------------------------------------------------------- #
# LLVM struct-layout engine (x86-64 datalayout), self-contained.
# --------------------------------------------------------------------------- #

def _split_top(s):
    """Comma-separated at brace/paren depth zero."""
    out, depth, buf = [], 0, []
    for c in s:
        if c in "([{<":
            depth += 1
        elif c in ")]}>":
            depth -= 1
        if c == "," and depth == 0:
            out.append("".join(buf).strip()); buf = []
        else:
            buf.append(c)
    if "".join(buf).strip():
        out.append("".join(buf).strip())
    return out


def parse_structs(ll):
    """{name: body} for every `%T = type {...}` (or opaque) in the IR."""
    out = {}
    for m in re.finditer(r'^(%[\w.$"-]+)\s*=\s*type\s+(<?\{.*\}>?|opaque)\s*$', ll, re.M):
        out[m.group(1)] = m.group(2)
    return out


class Layout:
    """Sizes, alignments and field offsets of LLVM aggregate types, by the
    standard x86-64 rules (i1-i8 -> 1, i16 -> 2, i32/float -> 4, i64/double/ptr
    -> 8, arrays element-stride, structs field-aligned, <N x T> packed)."""

    def __init__(self, structs):
        self.structs = structs
        self._cache = {}

    def _elems(self, body):
        body = body.strip()
        packed = body.startswith("<")
        inner = body[body.index("{") + 1: body.rindex("}")]
        return packed, _split_top(inner)

    @staticmethod
    def _round(sz, al):
        return (sz + al - 1) // al * al if al else sz

    def size_align(self, ty):
        ty = ty.strip()
        if ty in self._cache:
            return self._cache[ty]
        r = self._compute(ty)
        self._cache[ty] = r
        return r

    def _compute(self, ty):
        ty = ty.strip()
        m = re.fullmatch(r'i(\d+)', ty)
        if m:
            n = (int(m.group(1)) + 7) // 8
            al = 1 if n <= 1 else 2 if n <= 2 else 4 if n <= 4 else 8
            return (max(1, n), al)
        if ty == "half":
            return (2, 2)
        if ty == "float":
            return (4, 4)
        if ty == "double":
            return (8, 8)
        if ty in ("x86_fp80", "fp128", "ppc_fp128"):
            return (16, 16)
        if ty.endswith("*") or ty == "ptr":
            return (8, 8)
        m = re.fullmatch(r'\[(\d+)\s*x\s*(.+)\]', ty)
        if m:
            n = int(m.group(1))
            es, ea = self.size_align(m.group(2))
            return (self._round(es, ea) * n, ea)
        m = re.fullmatch(r'<(\d+)\s*x\s*(.+)>', ty)
        if m:
            n = int(m.group(1))
            es, _ = self.size_align(m.group(2))
            return (es * n, es * n)
        if ty in self.structs:
            body = self.structs[ty]
            return (0, 1) if body == "opaque" else self._struct(body)
        if ty.startswith("{") or ty.startswith("<{"):
            return self._struct(ty)
        raise ValueError("unknown LLVM type " + repr(ty))

    def _struct(self, body):
        packed, elems = self._elems(body)
        off, maxa = 0, 1
        for e in elems:
            es, ea = self.size_align(e)
            if not packed:
                off = self._round(off, ea); maxa = max(maxa, ea)
            off += es
        return (self._round(off, maxa) if not packed else off, 1 if packed else maxa)

    def offsetof(self, ty, idx):
        """(byte offset, element type) of field `idx` of struct `ty`, or element `idx` of an
        array or vector."""
        ty = ty.strip()
        m = re.fullmatch(r'\[(\d+)\s*x\s*(.+)\]', ty) or re.fullmatch(r'<(\d+)\s*x\s*(.+)>', ty)
        if m:
            et = m.group(2).strip()
            return idx * self._round(*self.size_align(et)), et
        packed, elems = self._elems(self.structs.get(ty, ty))
        off = 0
        for i, e in enumerate(elems):
            es, ea = self.size_align(e)
            if not packed:
                off = self._round(off, ea)
            if i == idx:
                return off, e.strip()
            off += es
        raise IndexError("%s has no field %d" % (ty, idx))


# --------------------------------------------------------------------------- #
# Walking an SSA pointer back to a nameable base, summing byte offsets.
# --------------------------------------------------------------------------- #

_VAR = re.compile(r'%[\w.$-]+')


def _value(op):
    toks = re.findall(r'%[\w.$-]+|@[\w.$-]+|-?\b\d+\b|\bnull\b|\bundef\b', op)
    return toks[-1] if toks else op.strip()


def defs_of(lines):
    """SSA name -> right-hand side, for one function's body lines; and ("stores", slot) ->
    the values stored to it, so a parameter's -O0 stack slot can stand for the parameter."""
    d = {}
    for line in lines:
        m = re.match(r'^\s*(%[\w.$-]+) = (.*)$', line)
        if m:
            d[m.group(1)] = m.group(2)
            continue
        m = re.match(r'^\s*store (?:volatile )?\S+ (%[\w.$-]+), \S+ (%[\w.$-]+)', line)
        if m:
            d.setdefault(("stores", m.group(2)), []).append(m.group(1))
    return d


def base_offset(defs, lay, ptr, params):
    """Walk `ptr` back through getelementptr and bitcast to a nameable base.

    Returns (base, byte offset, [dynamic index ssa], [element type of each
    dynamic index]). A load ends the walk (the pointer was read from memory);
    its value is returned as the base so the caller can decide what it names.
    Constant gep indices add their field or element offset; a dynamic index is
    recorded with the type it steps over, which is the array's stride.
    """
    off, v = 0, ptr
    dyn, dyn_ty = [], []
    for _ in range(128):
        if v in params or v.startswith("@") or v not in defs:
            break
        rhs = re.sub(r',?\s*!dbg ![0-9]+', '', defs[v])
        m = re.match(r'getelementptr (?:inbounds )?(.+)', rhs)
        if m:
            parts = _split_top(m.group(1))
            ty = parts[0].strip()
            base = _value(parts[1])
            idxs = parts[2:]
            # first index steps over the pointed-to type (element stride)
            fv = _value(idxs[0])
            srnd = lay._round(*lay.size_align(ty))
            if re.match(r'-?\d+$', fv):
                off += int(fv) * srnd
            else:
                dyn.append(fv); dyn_ty.append(ty)
            cur = ty
            for sub in idxs[1:]:
                sv = _value(sub)
                if re.match(r'-?\d+$', sv):
                    o, et = lay.offsetof(cur, int(sv))
                    off += o; cur = et
                else:
                    # a dynamic index into an array field: the stride is the element type
                    dyn.append(sv); dyn_ty.append(cur)
            v = base
            continue
        m = re.match(r'(?:bitcast|addrspacecast|inttoptr|ptrtoint) (.+?) to ', rhs)
        if m:
            v = _value(m.group(1)); continue
        break
    return v, off, dyn, dyn_ty


# --------------------------------------------------------------------------- #
# The carve, read from disk.
# --------------------------------------------------------------------------- #

def input_extent_doc(data):
    """carve.json `data` with the program's input buffer backed past the PoC's bytes (allocmodel.input_extent): the
    target region and the report's object size are the backing, the PoC's bytes followed by zeros. A copy; `data`
    itself where nothing changes. A document that carries the mark is grown again where its target region came back
    at the PoC's size (a candidate's own run, own_harness.align)."""
    import allocmodel
    if data.get("split") or data.get("object_extent"):
        return data
    ie = data.get("input_extent") or allocmodel.input_extent(data)
    if not ie:
        return data
    tr, cap = data.get("target_region"), int(ie["cap"])
    small = [r for r in data["regions"] if r["id"] == tr and int(r["size"]) < cap]
    crash = data.get("crash") or {}
    if data.get("input_extent") and not small and int(crash.get("object_size") or 0) == cap:
        return data
    regions = [dict(r, size=cap, alloc_size=cap) if r in small else r for r in data["regions"]]
    return dict(data, input_extent=dict(ie), regions=regions, crash=dict(crash, object_size=cap))


def input_extent(carve):
    """The carve's input extent {"ptr", "arg", "name", "poc", "cap"}, or None."""
    d = carve.d
    return None if d.get("split") or d.get("object_extent") else d.get("input_extent") or None


def input_extent_record(carve):
    """The object extent record of the carve's input extent, {} for none."""
    import allocmodel
    return allocmodel.input_extent_record(input_extent(carve))


def without_shims(data):
    """carve.json `data` with shim.h's routines out of its recorded calls: they run as the module's own code, so
    a carve an earlier capture wrote gives them no replay case and no result to vary. A copy; `data` itself where it
    records none. The names left out are kept under calls["shims"]."""
    calls = data.get("calls")
    if not isinstance(calls, dict):
        return data
    gone = sorted({n for k in ("records", "ids", "params") for n in (calls.get(k) or {}) if n.startswith("shim_")})
    if not gone:
        return data
    kept = {k: ({n: v for n, v in v_.items() if not n.startswith("shim_")} if k in ("records", "ids", "params")
                and isinstance(v_, dict) else v_) for k, v_ in calls.items()}
    kept["shims"] = gone
    return {**data, "calls": kept}


class Carve:
    def __init__(self, data, root):
        data = without_shims(input_extent_doc(data))
        self.d = data
        self.root = root
        self.regions = {r["id"]: r for r in data["regions"]}
        self.target_region = data["target_region"]
        self.blocks = self._blocks()
        self.outs = self._outs()

    def _outs(self):
        """The bytes F's replayed calls hand back by value, each a pseudo-region a plan or the
        probe can vary: "ww:callee:seq:k" for the k-th write record (bytes a call wrote through
        an argument; a relocated pointer word is not one) and "rv:callee:seq" for an integer
        result (no block, no pointer into a carved region, not pointer-like). {"hex", "callee",
        "seq"}; the replay keeps each one's recorded bytes until a plan writes it."""
        out = {}
        for nm, recs in sorted(((self.d.get("calls") or {}).get("records") or {}).items()):
            for r in recs:
                # the pointer word to a heap block the call wrote: the replay points it at a copy
                held = {(int(b["arg"]), int(b["off"])) for b in r.get("blocks") or []}
                for k, w in enumerate(r.get("writes") or []):
                    b = bytes.fromhex(w.get("hex") or "")
                    if b and not (int(w["off"]) == 0 and _rr_word(self, b)) \
                            and (int(w["arg"]), int(w["off"])) not in held:
                        out["ww:%s:%d:%d" % (nm, int(r["seq"]), k)] = {
                            "hex": w["hex"], "callee": nm, "seq": int(r["seq"]), "write": k}
                raw = bytes.fromhex(r.get("ret") or "")
                if raw and len(raw) <= 8 and not (r.get("block") or {}).get("hex") \
                        and not _pointer_like(raw) and not _rr_word(self, raw):
                    out["rv:%s:%d" % (nm, int(r["seq"]))] = {
                        "hex": raw.hex(), "callee": nm, "seq": int(r["seq"])}
        return out

    def _blocks(self):
        """The heap blocks F's calls handed back (the replay returns a copy of each), by id
        "rr:callee:seq" for a result and "rr:callee:seq:arg:off" for one written through an
        argument: {"hex", "addr", "callee", "seq"}. A block a carved region holds is not one."""
        out = {}
        for nm, recs in sorted(((self.d.get("calls") or {}).get("records") or {}).items()):
            for r in recs:
                raw = bytes.fromhex(r.get("ret") or "")
                if (r.get("block") or {}).get("hex") and len(raw) == 8:
                    out["rr:%s:%d" % (nm, int(r["seq"]))] = {
                        "hex": r["block"]["hex"], "addr": int.from_bytes(raw, "little"),
                        "callee": nm, "seq": int(r["seq"])}
                for b in r.get("blocks") or []:
                    if b.get("hex"):
                        out["rr:%s:%d:%d:%d" % (nm, int(r["seq"]), int(b["arg"]), int(b["off"]))] = {
                            "hex": b["hex"], "addr": _wb_addr(r, b), "callee": nm, "seq": int(r["seq"])}
        return {k: v for k, v in out.items() if not _region_at(self, v["addr"])}

    def size(self, rid):
        """The bytes a region, or a callee's block, holds."""
        if rid in self.blocks:
            return len(self.blocks[rid]["hex"]) // 2
        if rid in self.outs:
            return len(self.outs[rid]["hex"]) // 2
        return int(self.regions[rid]["size"])

    @classmethod
    def load(cls, carve_dir):
        with open(os.path.join(carve_dir, "carve.json")) as fh:
            data = json.load(fh)
        if data.get("format") != "carve/v1":
            raise ValueError("not a carve/v1 index: %r" % data.get("format"))
        return narrow_to_report(adopt_returned_object(cls(data, carve_dir)))

    def region_bytes(self, rid):
        """The raw bytes of a region: the .bin when present (authoritative for
        large regions), else the inline hex. Padded or trimmed to `size`."""
        if rid in self.blocks:
            return bytes.fromhex(self.blocks[rid]["hex"])
        if rid in self.outs:
            return bytes.fromhex(self.outs[rid]["hex"])
        r = self.regions[rid]
        size = int(r["size"])
        raw = b""
        bf = r.get("bytes_file")
        if bf:
            p = os.path.join(self.root, bf)
            if os.path.exists(p):
                with open(p, "rb") as fh:
                    raw = fh.read()
        if not raw and r.get("bytes_inline"):
            raw = bytes.fromhex(r["bytes_inline"])
        if len(raw) < size:
            raw = raw + b"\x00" * (size - len(raw))
        return raw[:size]

    def arg(self, index):
        for a in self.d.get("args", []):
            if a["index"] == index:
                return a
        return None

    def pointer_at(self, rid, off):
        """The recorded pointer word at region `rid`, offset `off`, or None."""
        for p in (self.regions.get(rid) or {}).get("pointers") or []:
            if int(p["off"]) == off:
                return p
        return None

    def unresolved_at(self, rid, off):
        for p in (self.regions.get(rid) or {}).get("unresolved_pointers") or []:
            if int(p["off"]) == off:
                return p
        return None

    def materialized_bytes(self, rid):
        """The region's bytes with every pointer word zeroed: recorded words are
        patched in setup, unresolved ones stay null (no PoC-run address survives)."""
        raw = bytearray(self.region_bytes(rid))
        w = int(self.d.get("pointer_bytes") or 8)
        r = self.regions[rid]
        for p in ((r.get("pointers") or []) + (r.get("unresolved_pointers") or [])
                  + (r.get("functions") or [])):
            o = int(p["off"])
            raw[o:o + w] = bytes(min(w, max(0, len(raw) - o)))
        return bytes(raw)


# How far past a returned block's ends the fault may land and still be on it (ASan's redzones).
RETURNED_WINDOW = 1024


def adopt_returned_object(carve):
    """Where the fault lands on no carved region but on a heap block a callee handed F, of the
    report's size (pixGetData's 16384 bytes), that block is the target region: F's recorded
    call then returns the engine's object (_rr_value), filled with the block's recorded bytes.
    The region the carve named the target stays as the argument's own object."""
    d = carve.d
    size = int((d.get("crash") or {}).get("object_size") or 0)
    fl = d.get("faulting") or {}
    fa = int(fl.get("fault_addr") or 0)
    if not size or not fa or fl.get("in_region") is not None or d.get("split") or d.get("object_extent"):
        return carve
    if any(int(r["base_addr"]) <= fa < int(r["base_addr"]) + int(r["size"]) for r in d["regions"]):
        return carve
    # a carved region of the report's size as near the fault is the object
    if any(int(r["size"]) == size and int(r["base_addr"]) - RETURNED_WINDOW <= fa
           < int(r["base_addr"]) + size + RETURNED_WINDOW for r in d["regions"]):
        return carve
    hits = []
    for recs in ((d.get("calls") or {}).get("records") or {}).values():
        for r in recs:
            raw, b = bytes.fromhex(r.get("ret") or ""), r.get("block") or {}
            v = int.from_bytes(raw, "little") if len(raw) == 8 else 0
            # an interior pointer: the block starts `off` bytes before it, unrecorded bytes zero
            o = int(b.get("off") or 0)
            v -= o if v else 0
            if v and int(b.get("size") or 0) == size and b.get("hex") \
                    and v - RETURNED_WINDOW <= fa < v + size + RETURNED_WINDOW and v not in [h[0] for h in hits]:
                pre = b.get("pre") or ""
                hits.append((v, (pre if len(pre) == 2 * o else "00" * o) + b["hex"]))
    if len(hits) != 1:
        return carve
    v, hexb = hits[0]
    if any(int(r["base_addr"]) == v for r in d["regions"]):
        return carve                      # the carve holds the block already (a criteria rule)
    rid = max(carve.regions) + 1
    d = dict(d, regions=[dict(r, role="arg") if r["id"] == d["target_region"] else r for r in d["regions"]]
             + [{"id": rid, "role": "target", "base_addr": str(v), "size": size, "alloc_size": size,
                 "alloc_kind": "heap", "ownership": True, "shadow_span": size, "truncated": False,
                 "global_name": None, "bytes_inline": hexb[:2 * size], "bytes_file": None,
                 "pointers": [], "unresolved_pointers": [], "functions": [], "returned": True}],
             target_region=rid, faulting=dict(fl, in_region=rid, in_region_off=fa - v))
    return Carve(d, carve.root)


def carve_dir(target_or_dir):
    """The carve directory for a target (carve.json beside its region bins), or None.

    A carve lives in the target's own directory, where the capture wrote it. Takes a
    Target or a directory path; returns the directory when a carve.json is there, else None.
    """
    d = getattr(target_or_dir, "directory", target_or_dir)
    return d if d and os.path.exists(os.path.join(d, "carve.json")) else None


# --------------------------------------------------------------------------- #
# Emitting the harness (pure; no tool needed).
# --------------------------------------------------------------------------- #

def _ident(name):
    return re.sub(r'\W', '_', name)


def _byte_array(name, raw):
    """A C initializer for `raw`, 16 bytes a line."""
    if not raw:
        return "static const unsigned char %s[1] = { 0 };" % name
    lines, n = [], len(raw)
    for i in range(0, n, 16):
        chunk = raw[i:i + 16]
        lines.append("    " + "".join("0x%02x, " % b for b in chunk).rstrip())
    body = "\n".join(lines)
    return "static const unsigned char %s[%d] = {\n%s\n};" % (name, n, body)


# A region at least this large is linked as binary (.incbin from a file beside the
# harness) rather than inlined as a C array literal, so a multi-megabyte object does not
# blow the harness source up and choke the native build. Small regions stay inline.
LINK_MIN_BYTES = 256


def _blob_name(rid):
    return "region_%d.bin" % rid


def _region_object(sym, rid, raw, blob_dir):
    """A region's bytes as a C object: a literal for a small region, or an extern linked
    from its region_<id>.bin via .incbin for a large one. write_region_blobs writes the
    file; here only the reference is emitted, so the source stays small. The native build
    assembles the .incbin directly; under KLEE the module asm is ignored and the engine
    links a bitcode global of the same symbol from the same file (engine._region_data_bc)."""
    if len(raw) < LINK_MIN_BYTES:
        return _byte_array(sym, raw)
    path = os.path.join(blob_dir, _blob_name(rid)) if blob_dir else _blob_name(rid)
    return ("/* vp_region_blob %s %s */\n"
            "__asm__(\n"
            '    ".pushsection .rodata,\\"a\\",@progbits\\n"\n'
            '    ".globl %s\\n.balign 8\\n%s:\\n"\n'
            '    ".incbin \\"%s\\"\\n"\n'
            '    ".popsection\\n");\n'
            "extern const unsigned char %s[];" % (sym, path, sym, sym, path, sym))


def _region_var(rid, target_region):
    return "vp_obj" if rid == target_region else "vp_r%d" % rid


def count_bound_line(b_, target_region):
    """The harness line that holds a count_bounds entry: the integer at the location is at most its bound."""
    return ("    { uint64_t vp_c = 0; memcpy(&vp_c, (char *)%s + %d, %d); klee_assume(vp_c <= %dULL); } "
            "/* vp_domain_rule: %s bound */"
            % (_region_var(b_["region"], target_region), int(b_["off"]), int(b_["width"]), int(b_["max"]),
               b_.get("rule", "count")))


def _call_arg_cast(param_type, expr):
    return "(%s)(%s)" % (param_type.strip(), expr)


def _ptr_parts(parts, kind):
    """{(region, off) or (arg index,): [(input byte, offset byte), ...]} of a leaves plan's
    pointer parts: where a pointer into the target object points, dealt from the input."""
    out = {}
    for k, p_ in enumerate(parts or []):
        if p_["kind"] == kind:
            key = (p_["region"], p_["off"]) if kind == "ptr" else (p_["index"],)
            out.setdefault(key, []).append((k, int(p_["byte"])))
    return out



def program_function_key(name):
    """The key vp_program_function looks a function up by: the CRC-32 of its name."""
    import zlib
    return zlib.crc32(name.encode()) & 0xffffffff


def _region_at(carve, addr):
    """(region, offset) of a PoC-run address inside a carved region, or None."""
    for rid, r in carve.regions.items():
        base = int(r["base_addr"])
        if addr and base <= addr < base + int(r["size"]):
            return rid, addr - base
    return None


def geometry(carve):
    """{region: (base, size)} of a carve's regions in the PoC run."""
    return {int(r): (int(v["base_addr"]), int(v["size"])) for r, v in carve.regions.items()
            if v.get("base_addr") is not None}


def holder(geo, rid, eligible=None):
    """(holder, offset): the smallest region of geo that holds region rid's whole range in the PoC run, and rid's
    offset in it, or None; of two regions with one range the lower id holds the other."""
    if rid not in geo:
        return None
    b, n = geo[rid]
    hold = sorted((sz, x) for x, (bx, sz) in geo.items() if x != rid and (eligible is None or eligible(x))
                  and bx <= b and b + n <= bx + sz and (sz > n or x < rid))
    return (hold[0][1], b - geo[hold[0][1]][0]) if hold else None


def held_regions(carve, among):
    """{rid: (holder, offset)} for the regions of `among` that the PoC run holds inside another of them."""
    geo = geometry(carve)
    return {r: h for r in among for h in [holder(geo, r, lambda x: x in among)] if h}


def _wb_addr(rec, b):
    """The address of the heap block a call wrote through argument b["arg"] at b["off"]."""
    import capture
    return capture._wb_addr(rec, b)


def interior_block(carve, rec):
    """(off, pre) of a result that points `off` bytes into a heap block no carved region holds, pre the bytes
    before the pointer as recorded (None where the recorder kept fewer), or None."""
    b = rec.get("block") or {}
    off = int(b.get("off") or 0)
    raw = bytes.fromhex(rec.get("ret") or "")
    v = int.from_bytes(raw[:8], "little") if len(raw) == 8 else 0
    if off <= 0 or not b.get("hex") or not v or _region_at(carve, v):
        return None
    pre = b.get("pre") or ""
    return off, (bytes.fromhex(pre) if len(pre) == 2 * off else None)


def regrown_target(carve, rec, tr):
    """(off, changes, grown) of an interior-pointer result that reallocates the target region: a pointer argument
    into it at the result's offset, a block at least its size holding its bytes from there on. changes are the
    (offset, byte) pairs of the bytes before the pointer the callee rewrote, grown the recorded bytes past the
    region; None otherwise."""
    ib = interior_block(carve, rec)
    blk = rec.get("block") or {}
    if ib is None or ib[1] is None or tr not in carve.regions or blk.get("nested"):
        return None
    off, pre = ib
    base, n = int(carve.regions[tr]["base_addr"]), int(carve.regions[tr]["size"])
    size, tail = int(blk.get("size") or 0), bytes.fromhex(blk.get("hex") or "")
    args = [bytes.fromhex(a or "") for a in (rec.get("args") or {}).values()]
    if size < n or off >= n or not any(len(a) == 8 and int.from_bytes(a, "little") == base + off for a in args):
        return None
    old = carve.region_bytes(tr)
    if len(old) < n or tail[:n - off] != old[off:n]:
        return None
    return off, [(i, pre[i]) for i in range(off) if pre[i] != old[i]], tail[n - off:size - off]


def _rr_value(carve, rec, tr, block_var=None):
    """A recorded return as C: a pointer into a carved region is relocated through
    vp_rr_reg[], a heap block the callee allocated is a fresh copy of its recorded bytes,
    any other value is returned as its recorded bytes (little-endian)."""
    raw = bytes.fromhex(rec.get("ret") or "")
    v = int.from_bytes(raw[:8], "little") if raw else 0
    if len(raw) == 8 and v:
        for rid, r in carve.regions.items():
            base = int(r["base_addr"])
            if base <= v < base + int(r["size"]):
                return "(unsigned long long)(unsigned long)(vp_rr_reg[%d] + %d)" % (rid, v - base)
        rg = rec.get("ret_global") or {}
        if rg.get("name"):
            # a pointer into one of the program's globals (VPR RG): the module's own, in the running variant
            import probes
            return "vp_rr_mod(0x%xU, %d, 0x%xULL)" % (probes.global_key(rg["name"]), int(rg["off"]), v)
        ib = interior_block(carve, rec) if block_var else None
        rg = regrown_target(carve, rec, tr) if ib else None
        if rg:
            # The target object reallocated (a callee grows the string the object is, which
            # the PoC run's realloc moved): the object itself, grown, rather than a copy of the PoC run's bytes
            return ("(unsigned long long)(unsigned long)vp_rr_regrow(vp_rr_reg[%d], %d, %d, %d, %s, %s, %d, %s, %d, "
                    "%s_pre, %s, sizeof %s)" % (
                        tr, rg[0], int(rec["block"]["size"]), int(carve.regions[tr]["size"]),
                        block_var + "_ra" if rg[1] else "0", block_var + "_rv" if rg[1] else "0", len(rg[1]),
                        block_var + "_rg" if rg[2] else "0", len(rg[2]), block_var, block_var, block_var))
        if ib:
            # an interior pointer lands at its offset in a copy of the whole block, the bytes before it
            # included (a callee that hands back a string 16 bytes past its header)
            return "(unsigned long long)(unsigned long)vp_rr_iblock(%s, %d, %s, sizeof %s, %d)" % (
                block_var + "_pre" if ib[1] is not None else "0", ib[0], block_var, block_var,
                int(rec["block"]["size"]))
        if block_var:
            return "(unsigned long long)(unsigned long)vp_rr_block(%s, sizeof %s, %d)" % (
                block_var, block_var, int(rec["block"]["size"]))
    return "0x%xULL" % v


def _block_var(carve, rid, names):
    """The replay's array for block `rid` of carve.blocks (replay_runtime names it)."""
    b = carve.blocks[rid]
    c = names.index(b["callee"])
    # the callee's name may hold colons (an indirect call's vpic:line:col:target): the arg and
    # offset of a written block come from the id's last two fields past "rr:<callee>:<seq>"
    p = rid[len("rr:%s:%d" % (b["callee"], b["seq"])):].split(":")[1:]
    return ("vp_rr_b%d_%d" % (c, b["seq"]) if not p
            else "vp_rr_w%d_%d_%s_%s" % (c, b["seq"], p[0], p[1]))


def _rr_word(carve, b):
    """A recorded pointer word as C relocated into its carved region (one past its end
    included), or None where it is not one."""
    v = int.from_bytes(b, "little") if len(b) == 8 else 0
    for rid, r in carve.regions.items():
        base = int(r["base_addr"])
        if v and base <= v <= base + int(r["size"]):
            return "(void *)(vp_rr_reg[%d] + %d)" % (rid, v - base)
    return None


def _pointer_like(b):
    """Whether 8 bytes read as a user-space address of the PoC run (heap, stack, a mapping):
    such a word is an address, not a value a plan may vary (two 32-bit counts side by side are
    not one: the heap, the stack and the mappings lie above 2^44 on x86-64 Linux)."""
    v = int.from_bytes(b, "little") if len(b) == 8 else 0
    return (1 << 44) <= v < (1 << 47)


def opaque_words(raw, base_off=0):
    """The offsets in `raw` of the bytes of each aligned pointer-like word (at base_off + i)."""
    out = set()
    for i in range((-base_off) % 8, len(raw) - 7, 8):
        if _pointer_like(raw[i:i + 8]):
            out |= set(range(i, i + 8))
    return out


def _out_var(carve, rid, names):
    """The replay's writable array for carve.outs[rid] (replay_runtime names it)."""
    o = carve.outs[rid]
    c = names.index(o["callee"])
    return ("vp_rr_o%d_%d_%d" % (c, o["seq"], o["write"]) if rid.startswith("ww:")
            else "vp_rr_v%d_%d" % (c, o["seq"]))


def input_bytes(carve, plan):
    """[(region, off, n)]: the carved bytes the harness writes the input into (a window of the
    object, or the leaves' bytes); blocks a call hands back are not regions."""
    n = int(plan.get("n") or 0)
    if plan.get("parts") is not None:
        return [(p_["region"], int(p_["off"]), 1) for p_ in plan["parts"]
                if p_["kind"] == "region" and p_["region"] in carve.regions]
    if plan.get("decide_region") in carve.regions:
        ln = n if plan.get("decide_len") is None else min(n, int(plan["decide_len"]))
        return [(plan["decide_region"], int(plan.get("decide_off") or 0), ln)]
    return []


def _po_inside(carve, rid, captured):
    """C folding a pointer leaf's offset into its object: a pointer the caller hands over
    points into its allocation. A fold, not an assume, so every input stays in the domain and no
    count is needed; the captured offset (inside) maps to itself, so the PoC is kept."""
    try:
        n = max(int(captured) + 1, int(carve.size(rid)))
    except (KeyError, TypeError, ValueError):
        return "      /* the object's size is unknown: the offset is not bounded */"
    return "      vp_po = (long)((unsigned long)vp_po %% %dUL);" % n


# The replay's boundary addresses for pointer words the recording did not follow (a cap, a stack
# or unmapped address): VP_RR_CUT(k), in ASan's shadow gap natively and no KLEE object's address
# (kdalloc maps its segments far above); the constants are common/cut_ranges.py's (the one table).
# The harness publishes the range it hands out (vp_cut / vp_cut_end) for the engine.
import cut_ranges                                 # noqa: E402 (common/: the one cut table)
RR_CUT_BASE = cut_ranges.RR_CUT
RR_CUT_STRIDE = 1 << 16
rr_cut = cut_ranges.rr_cut


def _rr_roots(carve, r):
    """{idx: (dict holding the copy, its bytes, fresh)} of a record's tree: 0 the result's block,
    a NW root a block written through an argument. fresh: the root is a copy the replay makes
    (not a carved region), so its words may be rewritten."""
    roots = {}
    b = r.get("block") or {}
    if b.get("hex"):
        raw = bytes.fromhex(r.get("ret") or "")
        v = int.from_bytes(raw, "little") if len(raw) == 8 else 0
        roots[0] = (b, bytes.fromhex(b["hex"]), not _region_at(carve, v))
    for wb in r.get("blocks") or []:
        if wb.get("hex") and wb.get("root") is not None:
            roots[int(wb["root"])] = (wb, bytes.fromhex(wb["hex"]), not _region_at(carve, _wb_addr(r, wb)))
    return roots


def _rr_tree(carve, var, r, cutk):
    """C for a record's tree of copies: the nested blocks (each a fresh copy, a window of a chunk
    by vp_rr_part), their pointer words linked to the copies, words into carved regions relocated,
    code words named (vp_program_function) and every other address word (pointer-like, or one the
    recorder cut) set to a cut address. Returns (lines, {root idx: chain function}, cuts used)."""
    roots = _rr_roots(carve, r)
    if not roots:
        return [], {}, 0
    nbs, links, cuts, code = [], [], [], []
    for _i, (d, _b, _f) in sorted(roots.items()):
        nbs += [nb for nb in d.get("nested") or [] if nb.get("hex")]
        links += d.get("links") or []
        cuts += d.get("cuts") or []
        code += d.get("code") or []
    rootof = {i: i for i in roots}
    copies = {i: (b_, f_) for i, (_d, b_, f_) in roots.items()}
    alias = {}                                  # nested idx -> (region, offset of the block's start in it)
    for nb in nbs:
        if nb["parent"] in rootof:
            rootof[nb["idx"]] = rootof[nb["parent"]]
            # a nested block the parent's word points into a carved region is that region, not a copy, as a root is
            # (_rr_roots): a fresh copy of a block that holds the target object would leave the object
            # unmonitored, and an overflow would write a buffer M never sees
            pw = copies[nb["parent"]][0][int(nb["off"]):int(nb["off"]) + 8]
            ra = _region_at(carve, int.from_bytes(pw, "little")) if len(pw) == 8 else None
            inner = int(nb.get("inner") or 0)
            if ra and ra[1] >= inner:
                alias[nb["idx"]] = (ra[0], ra[1] - inner)
                copies[nb["idx"]] = (bytes.fromhex(nb["hex"]), False)
            else:
                copies[nb["idx"]] = (bytes.fromhex(nb["hex"]), True)
    nbs = [nb for nb in nbs if nb["idx"] in rootof]
    handled = {(nb["parent"], nb["off"]) for nb in nbs} | {(l_["parent"], l_["off"]) for l_ in links}
    cut_at = {(c_["parent"], c_["off"]) for c_ in cuts}
    fixes = []                                  # (copy, off, C value, only when the target exists)
    for l_ in links:
        if l_["parent"] in copies:
            fixes.append((l_["parent"], l_["off"], "t[%d] + %d" % (l_["to"], l_["to_off"]), l_["to"]))
    for f_ in code:
        if f_.get("function") and f_["parent"] in copies and copies[f_["parent"]][1]:
            handled.add((f_["parent"], f_["off"]))
            fixes.append((f_["parent"], f_["off"], "vp_program_function(0x%08xu, \"%s\")" % (
                program_function_key(f_["function"]), f_["function"]), None))
    code_at = {(f_["parent"], f_["off"]) for f_ in code}
    n0 = cutk
    for i, (b_, fresh) in sorted(copies.items()):
        if not fresh:
            continue
        for o in range(0, len(b_) - 7, 8):
            if (i, o) in handled or (i, o) in code_at:
                continue
            w = b_[o:o + 8]
            rel = _rr_word(carve, w)
            if rel:
                fixes.append((i, o, rel, None))
            elif _pointer_like(w) or (i, o) in cut_at:
                fixes.append((i, o, "(void *)0x%xUL" % rr_cut(cutk), None))
                cutk += 1
    if not nbs and not fixes:
        return [], {}, 0
    top = max(copies) + 1
    out = ["/* the copies of %s's tree; %d unrecorded pointer word(s) cut */" % (var, cutk - n0),
           "static unsigned char *%s_t[%d];" % (var, top)]
    for nb in nbs:
        if nb["idx"] in alias:
            continue                            # the carved region stands for it
        out.append("static const unsigned char %s_n%d[] = {%s};" % (
            var, nb["idx"], ", ".join("0x%02x" % x for x in bytes.fromhex(nb["hex"]))))
    final = 0 in roots
    out += ["static void %s_fix(int fin)" % var, "{", "    unsigned char **t = %s_t;" % var, "    void *q;"]
    for i, o, val, to in fixes:
        if to is None:
            out.append("    if (t[%d]) { q = %s; memcpy(t[%d] + %d, &q, sizeof q); }" % (i, val, i, o))
        else:
            out.append("    if (t[%d] && t[%d]) { q = %s; memcpy(t[%d] + %d, &q, sizeof q); }" % (i, to, val, i, o))
            if copies[i][1]:
                out.append("    else if (t[%d] && fin) { q = (void *)0x%xUL; memcpy(t[%d] + %d, &q, sizeof q); }"
                           % (i, rr_cut(cutk), i, o))
                cutk += 1
    out += ["    (void)t; (void)q; (void)fin;", "}"]
    chains = {}
    for ri in sorted(roots):
        fn = "%s_chain" % var if ri == 0 else "%s_chain%d" % (var, ri)
        chains[ri] = fn
        out += ["static void *%s(void *vp_n0)" % fn, "{", "    unsigned char **t = %s_t;" % var,
                "    t[%d] = (unsigned char *)vp_n0;" % ri]
        for nb in nbs:
            if rootof[nb["idx"]] != ri:
                continue
            k, pa = nb["idx"], nb["parent"]
            mk = ("(vp_rr_reg[%d] + %d)" % alias[k] if k in alias else
                  "vp_rr_part(%s_n%d, sizeof %s_n%d)" % (var, k, var, k) if "inner" in nb else
                  "vp_rr_block(%s_n%d, sizeof %s_n%d, %d)" % (var, k, var, k, int(nb["size"])))
            out += ["    t[%d] = t[%d] ? (unsigned char *)%s : 0;" % (k, pa, mk),
                    "    if (t[%d] && t[%d]) { void *q = t[%d] + %d; memcpy(t[%d] + %d, &q, sizeof q); }"
                    % (pa, k, k, int(nb.get("inner") or 0), pa, int(nb["off"]))]
        out += ["    %s_fix(%d);" % (var, 1 if (ri == 0 or not final) else 0), "    return vp_n0;", "}"]
    return out, chains, cutk - n0


# a replayed leaf's argument in C, by its IR type: an address, or an unsigned integer of the same width
_LEAF_INT = {"i1": "_Bool", "i8": "unsigned char", "i16": "unsigned short", "i32": "unsigned int",
             "i64": "unsigned long long"}


def _ir_ptr(ty):
    return ty == "ptr" or ty.endswith("*")


def leaf_params(carve, g):
    """[(C type, IR type)] of callee g's arguments, from the IR types the capture recorded at F's call (carve
    calls.params), or None where none are recorded or one is neither an address nor an integer of at most 64 bits."""
    tys = ((carve.d.get("calls") or {}).get("params") or {}).get(g)
    if tys is None:
        return None
    out = []
    for t in tys:
        if _ir_ptr(t):
            out.append(("void *", t))
        elif t in _LEAF_INT:
            out.append((_LEAF_INT[t], t))
        else:
            return None
    return out


def leaf_replay(carve, g, c, ps):
    """The recorded writes of callee g's calls, which its replay stub makes (stubs._replay_body) and the leaf standing
    for it (index c in vp_rr_names; ps its leaf_params) made none of: each through its address argument (vp_rr_out),
    on a call whose integer arguments are those the writes were recorded with (vp_rr_arg), before the call takes
    its result. "" where no call of g wrote through an argument."""
    rec = ((carve.d.get("calls") or {}).get("records") or {}).get(g) or []
    wseq = sorted({int(r["seq"]) for r in rec if r.get("writes") or r.get("blocks")})
    if not wseq:
        return ""
    wrote = {int(w["arg"]) for r in rec for w in (r.get("writes") or []) + (r.get("blocks") or [])}
    held = {int(k) for r in rec if int(r["seq"]) in wseq for k, hx in (r.get("args") or {}).items()
            if hx and not len(hx) % 2 and len(hx) <= 16}
    out = ["vp_rr_out(%d, %d, vp_p%d);" % (c, k, k) for k, (_ct, t) in enumerate(ps) if _ir_ptr(t) and k in wrote]
    chk = ["vp_rr_arg(%d, %d, (unsigned long long)vp_p%d, %d);" % (c, k, k, max(1, int(t[1:]) // 8))
           for k, (_ct, t) in enumerate(ps) if not _ir_ptr(t) and k in held]
    if chk and len(wseq) < len(rec):
        # only the calls that wrote: another call hands back its result alone
        chk = ["switch (vp_rr_seq[%d]) { %s %s break; default: break; }"
               % (c, " ".join("case %du:" % q for q in wseq), " ".join(chk))]
    return " ".join(out + chk)


def rr_arg_check(rec, names, params=None):
    """C of vp_rr_arg(c, k, v, n), which a replayed call's stub calls with each integer argument before it takes its
    result (stubs._replay_body): the k-th call's argument against the one the PoC run recorded with that result
    (capture's VPR A). A call whose argument differs gets a result recorded for another call, which no run gives it,
    so the harness notes it (vp_rr_mm, for the native replay's report) and, under KLEE, the runtime marks the path
    (vp_rr_mismatch: the engine's replay_mismatch). Nothing where no argument was recorded. An argument `params`
    (carve calls.params) types as an address has no case: no two runs give it the same value."""
    cases = []
    for c, nm in enumerate(names):
        seqs = []
        tys = (params or {}).get(nm) or ()
        for r in rec[nm]:
            ks = []
            for k, hx in sorted((r.get("args") or {}).items(), key=lambda kv: int(kv[0])):
                if not hx or len(hx) % 2 or len(hx) > 16:
                    continue
                if int(k) < len(tys) and _ir_ptr(tys[int(k)]):
                    continue
                ks.append("            case %d: vp_r = 0x%xULL; vp_rn = %d; break;"
                          % (int(k), int.from_bytes(bytes.fromhex(hx), "little"), len(hx) // 2))
            if ks:
                seqs.append("        case %d: switch (k) {" % int(r["seq"]))
                seqs += ks + ["            default: return;", "            } break;"]
        if seqs:
            cases += ["    case %d: switch (vp_s) {  /* %s */" % (c, nm)] + seqs + ["        default: return;",
                                                                                    "        } break;"]
    if not cases:
        return []
    return ["/* the recorded arguments: a replayed result answers only the call it was recorded for */",
            "__attribute__((weak)) void vp_rr_mismatch(void);   /* the runtime's (vp_probes.c), where linked */",
            "unsigned vp_rr_mm_n;", "unsigned long long vp_rr_mm[8][5];",
            "void vp_rr_arg(int c, int k, unsigned long long v, int n)", "{",
            "    unsigned vp_s = vp_rr_seq[c];   /* this call's index: vp_rr_ret takes it next */",
            "    unsigned long long vp_r = 0, vp_m;", "    int vp_rn = 0;", "    switch (c) {"] + cases + [
            "    default: return;", "    }",
            "    if (n > vp_rn) n = vp_rn;",
            "    vp_m = n >= 8 ? ~0ULL : ((1ULL << (8 * n)) - 1);",
            "    if ((v & vp_m) == (vp_r & vp_m)) return;",
            # the table is for the native replay's report (replaygen.py) and nothing reads it under KLEE,
            # where vp_rr_mismatch() marks the path instead. Guarded to the native build: these are plain
            # globals that no vp_track registers, so under KLEE a store to them classifies as VP__OUTSIDE
            # and the run is refused HARNESS_UNSOUND.
            "#ifndef VP_UNDER_KLEE",
            "    if (vp_rr_mm_n < 8) {",
            "        vp_rr_mm[vp_rr_mm_n][0] = (unsigned long long)c; vp_rr_mm[vp_rr_mm_n][1] = (unsigned long long)k;",
            "        vp_rr_mm[vp_rr_mm_n][2] = vp_s; vp_rr_mm[vp_rr_mm_n][3] = v & vp_m; vp_rr_mm[vp_rr_mm_n][4] = vp_r & vp_m;",
            "    }", "    vp_rr_mm_n++;",
            "#endif",
            "    if (vp_rr_mismatch) vp_rr_mismatch();", "}"]


def bound_globals(carve):
    """{region id: (name, key)}: the non-target regions that are the module's own file-scope objects, carved from
    `&name` in F's module (a criteria rule rooted at the global, or the module state the capture adds), which the
    harness binds to the module's storage in each variant (vp_bind_global, vp_rr_at). A region an argument
    points to, a block or a result is not one, whatever its name."""
    import probes
    roots = {(r.get("root") or {}).get("global") for r in carve.d.get("criteria") or []} - {None}
    pointed = {int(a["to_region"]) for a in carve.d.get("args") or [] if a.get("to_region") is not None}
    outs = getattr(carve, "outs", None) or {}
    out = {}
    for rid, r in carve.regions.items():
        nm = r.get("global_name")
        if (rid == carve.target_region or not nm or rid in pointed or rid in carve.blocks or rid in outs
                or not (r.get("role") == "global" or nm in roots)):
            continue
        out[rid] = (nm, probes.global_key(nm))
    return out


def replay_runtime(carve, skip=(), writable=(), keep=(), target_hook=False):
    """C for the replay of F's recorded calls (capture.parse_calls): vp_rr_ret(c) returns
    the k-th recorded result of callee c, vp_rr_out(c, a, p) applies the bytes the k-th call
    wrote through argument a, and a call past the recording returns zero and writes nothing,
    as the stub of an unrecorded callee does on both sides. vp_rr_names lists the callees in index order for the stub generator
    (stubs.ir_replay_stubs). Callees in `skip` (callee-return leaves) are not replayed. The
    blocks in `writable` (carve.blocks ids holding deciding bytes) are left writable. A recorded
    write leaves the bytes in `keep` ((region, off, n): where the harness put the input) as
    they are: what the callee wrote there is the input's, not the PoC run's. `target_hook`: a
    result handed back into the target region passes through vp_rr_tgt (VP_RR_ON_TARGET)."""
    rec = (carve.d.get("calls") or {}).get("records") or {}
    names = [n for n in sorted(rec) if n not in skip and rec[n]]
    if not names:
        return [], [], []
    tr = tr_hook = carve.target_region
    out = ["/* replay: the results of F's calls in the run on the PoC (test carving) */",
           "__attribute__((weak)) void vp_rr_past(void);   /* the runtime's (vp_probes.c), where linked */",
           "__attribute__((weak)) void vp_rr_past_c(int);  /* the same, naming the callee */",
           'const char vp_rr_names[] = "%s";' % ",".join(names),
           "static unsigned char *vp_rr_reg[%d];" % (max(carve.regions) + 1),
           ] + ([   # the havoc stubs (VP_STUB_MODE=havoc) reach a carved region by its id
               "unsigned char *vp_rr_region(int r) { return r >= 0 && r < %d ? vp_rr_reg[r] : 0; }"
               % (max(carve.regions) + 1)] if os.environ.get("VP_STUB_MODE", "havoc") == "havoc" else []) + [
           "static unsigned vp_rr_seq[%d];" % len(names)]
    if target_hook:
        # a call handing back the target object: the extent hook (VP_RR_ON_TARGET, the plan's)
        out += ["#ifndef VP_RR_ON_TARGET", "#define VP_RR_ON_TARGET(p) ((void)(p))", "#endif",
                "static void *vp_rr_tgt(void *p) { VP_RR_ON_TARGET(p); return p; }"]
    blocks, wblocks, nested, interior, regrow = {}, {}, {}, False, False
    for c, nm in enumerate(names):
        for r in rec[nm]:
            if (r.get("block") or {}).get("hex"):
                var = "vp_rr_b%d_%d" % (c, int(r["seq"]))
                b = bytes.fromhex(r["block"]["hex"])
                cst = "" if "rr:%s:%d" % (nm, int(r["seq"])) in writable else "const "
                out.append("static %sunsigned char %s[] = {%s};" % (cst, var, ", ".join("0x%02x" % x for x in b)))
                blocks[(c, int(r["seq"]))] = var
                ib = interior_block(carve, r)
                if ib:
                    interior = True
                    if ib[1] is not None:
                        out.append("static const unsigned char %s_pre[] = {%s};" % (
                            var, ", ".join("0x%02x" % x for x in ib[1])))
                    rg = regrown_target(carve, r, tr)
                    if rg:
                        regrow = True
                        if rg[1]:
                            out.append("static const unsigned short %s_ra[] = {%s};" % (
                                var, ", ".join(str(i) for i, _v in rg[1])))
                            out.append("static const unsigned char %s_rv[] = {%s};" % (
                                var, ", ".join("0x%02x" % v for _i, v in rg[1])))
                        if rg[2]:
                            out.append("static const unsigned char %s_rg[] = {%s};" % (
                                var, ", ".join("0x%02x" % x for x in rg[2])))
                if _rr_value(carve, r, tr).startswith("(unsigned long long)(unsigned long)(vp_rr_reg[") \
                        and r["block"].get("nested"):
                    # a new object the callee made inside a carved block (an interpreter's heap
                    # page): its first bytes as the call left them, written where it points
                    pv = "vp_rr_p%d_%d" % (c, int(r["seq"]))
                    v = int.from_bytes(bytes.fromhex(r.get("ret") or "")[:8], "little")
                    room = next((int(g["base_addr"]) + int(g["size"]) - v for g in carve.regions.values()
                                 if int(g["base_addr"]) <= v < int(g["base_addr"]) + int(g["size"])), 0)
                    out.append("static const unsigned char %s[] = {%s};" % (
                        pv, ", ".join("0x%02x" % x for x in b[:min(len(b), room) if room > 0 else 64])))
                    blocks[(c, int(r["seq"]), "obj")] = pv
            for wb in r.get("blocks") or []:
                if not wb.get("hex"):
                    continue
                var = "vp_rr_w%d_%d_%d_%d" % (c, int(r["seq"]), int(wb["arg"]), int(wb["off"]))
                b = bytes.fromhex(wb["hex"])
                cst = "" if "rr:%s:%d:%d:%d" % (nm, int(r["seq"]), int(wb["arg"]), int(wb["off"])) \
                    in writable else "const "
                out.append("static %sunsigned char %s[] = {%s};" % (cst, var, ", ".join("0x%02x" % x for x in b)))
                wblocks.setdefault((c, int(r["seq"])), []).append((wb, var))
    # a result or written bytes holding deciding bytes (carve.outs): a writable copy the setup fills
    owned = {}
    outs = getattr(carve, "outs", None) or {}
    for rid in sorted(set(writable) & set(outs)):
        o = outs[rid]
        if o["callee"] in names:
            owned[rid] = _out_var(carve, rid, names)
            out.append("static unsigned char %s[] = {%s};" % (
                owned[rid], ", ".join("0x%02x" % x for x in bytes.fromhex(o["hex"]))))
    if blocks or wblocks:
        # malloc here becomes the engine's in the instrumented harness: a block F may free
        out += ["static void *vp_rr_block(const unsigned char *b, unsigned long n, unsigned long size)", "{",
                "    unsigned char *p = malloc(size > n ? size : n);",
                "    if (p) memcpy(p, b, n);",
                "    return p;", "}"]
    if interior:
        # the block an interior pointer points into, from its chunk's start: the bytes before the pointer as
        # recorded, else zero (capture._with_prefix), then the bytes from it on; the pointer, `off` into it
        out += ["static void *vp_rr_iblock(const unsigned char *pre, unsigned long off, const unsigned char *b, "
                "unsigned long n, unsigned long size)", "{",
                "    unsigned char *p = malloc(size > off + n ? size : off + n);",
                "    if (!p) return p;",
                "    if (pre) memcpy(p, pre, off); else memset(p, 0, off);",
                "    memcpy(p + off, b, n);",
                "    return p + off;", "}"]
    if any(len(k) == 3 for k in blocks):
        out += ["static void *vp_rr_obj(void *p, const unsigned char *b, unsigned long n)", "{",
                "    if (p) memcpy(p, b, n);",
                "    return p;", "}"]
    # the blocks a record's results point to, each a fresh copy linked into its parent's copy
    cutn = 0
    for c, nm in enumerate(names):
        for r in rec[nm]:
            tl, chains, k = _rr_tree(carve, "vp_rr_b%d_%d" % (c, int(r["seq"])), r, cutn)
            if tl:
                out += tl
                nested[(c, int(r["seq"]))] = chains
                cutn += k
    if any("vp_rr_part(" in x for x in out):
        # a window of a chunk: exactly its recorded bytes, so a read past them is the boundary
        out[out.index("static void *vp_rr_block(const unsigned char *b, unsigned long n, unsigned long size)"):
            out.index("static void *vp_rr_block(const unsigned char *b, unsigned long n, unsigned long size)")] = [
            "static void *vp_rr_part(const unsigned char *b, unsigned long n)", "{",
            "    unsigned char *p = malloc(n);", "    if (p) memcpy(p, b, n);",
            "#ifdef VP_UNDER_KLEE",
            "    /* published, so a read just outside it is the boundary (engine.cut_table) */",
            "    { void klee_print_expr(const char *, ...); klee_print_expr(\"vp_win\", (unsigned long)p); "
            "klee_print_expr(\"vp_win_end\", (unsigned long)(p + n)); }",
            "#endif",
            "    return p;", "}"]
    keep = [(int(r), int(o), int(n)) for r, o, n in keep if int(r) in carve.regions and int(n) > 0]
    if keep:
        out += ["static int vp_rr_kept(const unsigned char *a)", "{"]
        out += ["    if (vp_rr_reg[%d] && a >= vp_rr_reg[%d] + %d && a < vp_rr_reg[%d] + %d) return 1;"
                % (r, r, o, r, o + n) for r, o, n in keep]
        out += ["    return 0;", "}",
                "static void vp_rr_put(void *d, const unsigned char *w, unsigned long n)", "{",
                "    unsigned char *q = (unsigned char *)d;",
                "    for (unsigned long i = 0; i < n; i++) if (!vp_rr_kept(q + i)) q[i] = w[i];", "}"]
    if regrow:
        # a reallocation of the engine's object: grown in place and bounded at the new size where the runtime
        # can (vp_probes.c vp_sink_resize), else moved, as the PoC run's realloc moved it, to a block holding the
        # object's bytes as they are now; then the bytes the callee rewrote before the pointer and the grown ones,
        # as recorded
        cp = "vp_rr_put(%s, %s, %s);" if keep else "memcpy(%s, %s, %s);"
        out += ["int vp_sink_resize(void *p, unsigned long n) __attribute__((weak));   /* vp_probes.c, where linked */",
                "static void *vp_rr_regrow(unsigned char *o, unsigned long off, unsigned long size, unsigned long n, "
                "const unsigned short *ra, const unsigned char *rv, unsigned nr, const unsigned char *g, unsigned long ng, "
                "const unsigned char *pre, const unsigned char *b, unsigned long nb)", "{",
                "    unsigned char *p = o;",
                "    if (!o) return vp_rr_iblock(pre, off, b, nb, size);",
                "    if (!vp_sink_resize || vp_sink_resize(o, size) <= 0) {",
                "        if (!(p = malloc(size))) return p;",
                "        memcpy(p, o, n);",
                "    }",
                "    for (unsigned i = 0; i < nr; i++) " + cp % ("p + ra[i]", "rv + i", "1"),
                "    if (ng) " + cp % ("p + n", "g", "ng"),
                "    return p + off;", "}"]
    put = "vp_rr_put((char *)p + %d, w, %d);" if keep else "memcpy((char *)p + %d, w, %d);"
    # the writes a call made into the carved regions that no other line restores (VPR RW), applied
    # when the call returns, in recorded order; a byte on the input is left to the input
    by_base = {int(r_["base_addr"]): rid for rid, r_ in carve.regions.items()}
    bound = bound_globals(carve)
    ret_glob = any(r.get("ret_global") for nm in names for r in rec[nm])
    if bound or ret_glob:
        out.append("__attribute__((weak)) void *vp_module_storage_cur(unsigned key, unsigned long n, int ro_ok);   "
                   "/* the module's own storage of a global in the running variant (vp_undolog.c) */")
    if bound:
        nreg = max(carve.regions) + 1
        out += ["/* the carved regions that are the module's own file-scope objects (%s): a recorded write lands in the"
                % ", ".join(bound[r][0] for r in sorted(bound)),
                "   running variant's own storage of the object, where the module reads it, else in the harness's copy */",
                "static const unsigned vp_rr_gkey[%d] = {%s};" % (
                    nreg, ", ".join("0x%xU" % bound[r][1] if r in bound else "0U" for r in range(nreg))),
                "static const unsigned long vp_rr_gsz[%d] = {%s};" % (
                    nreg, ", ".join("%dUL" % int(carve.regions[r]["size"]) if r in bound else "0UL" for r in range(nreg))),
                "static unsigned char *vp_rr_at(int r)", "{",
                "    void *q = vp_rr_gkey[r] && vp_module_storage_cur ? vp_module_storage_cur(vp_rr_gkey[r], vp_rr_gsz[r], 0) : 0;",
                "    return q ? (unsigned char *)q : vp_rr_reg[r];", "}"]
    if ret_glob:
        out += ["/* a result pointing into one of the program's globals (a table entry): the running variant's own, at the",
                "   recorded offset; the PoC run's address where the module has no such global */",
                "static unsigned long long vp_rr_mod(unsigned key, unsigned long off, unsigned long long raw)", "{",
                "    void *q = vp_module_storage_cur ? vp_module_storage_cur(key, off + 1, 1) : 0;",
                "    return q ? (unsigned long long)(unsigned long)((unsigned char *)q + off) : raw;", "}"]
    rw_fn, rw_on_input = {}, 0
    for c, nm in enumerate(names):
        for r in rec[nm]:
            stmts = []
            for w in r.get("rwrites") or []:
                rid = by_base.get(int(w["base"]))
                b = bytes.fromhex(w["hex"])
                off = int(w["off"])
                if rid is None or off + len(b) > int(carve.regions[rid]["size"]):
                    continue
                at = ("vp_rr_at(%d)" if rid in bound else "vp_rr_reg[%d]") % rid
                if w.get("delta") is not None and len(b) == 8:
                    # a pointer the call moved (VPR RWP): moved by as much here, wherever it points in this run
                    stmts.append("    { unsigned long vp_pw; if (vp_rr_reg[%d]) { memcpy(&vp_pw, %s + %d, 8); "
                                 "vp_pw += (unsigned long)(%dL); memcpy(%s + %d, &vp_pw, 8); } }"
                                 % (rid, at, off, int(w["delta"]), at, off))
                    continue
                rw_on_input += sum(1 for i in range(len(b)) for kr, ko, kn in keep
                                   if kr == rid and ko <= off + i < ko + kn)
                stmts.append("    { static const unsigned char w[] = {%s}; if (vp_rr_reg[%d]) %s }" % (
                    ", ".join("0x%02x" % x for x in b), rid,
                    ("vp_rr_put(%s + %d, w, %d);" if keep else "memcpy(%s + %d, w, %d);")
                    % (at, off, len(b))))
            if stmts:
                fn = "vp_rr_rw%d_%d" % (c, int(r["seq"]))
                rw_fn[(c, int(r["seq"]))] = fn
                out += ["static void %s(void)" % fn, "{"] + stmts + ["}"]
    import capture as _cap
    n_w, who_w, unch_w = _cap.unreplayed_writes(rec)
    out.append("/* vp_recording: %s */" % json.dumps({
        "unreplayed_writes": n_w, "callees": who_w, "unchecked_calls": unch_w,
        "rw_on_input": rw_on_input, "aliases_not_kept": _cap.aliases_not_kept(rec)}, sort_keys=True))
    out += ["unsigned long long vp_rr_ret(int c)", "{",
            "    unsigned k = vp_rr_seq[c]++;",
            "    switch (c) {"]
    for c, nm in enumerate(names):
        out.append("    case %d: switch (k) {  /* %s */" % (c, nm))
        for r in rec[nm]:
            ov = owned.get("rv:%s:%d" % (nm, int(r["seq"])))
            if ov:
                rwf = rw_fn.get((c, int(r["seq"])))
                out.append("        case %d: { unsigned long long vp_v = 0; memcpy(&vp_v, %s, sizeof %s); "
                           "%sreturn vp_v; }" % (int(r["seq"]), ov, ov, (rwf + "(); ") if rwf else ""))
                continue
            val = _rr_value(carve, r, tr, blocks.get((c, int(r["seq"]))))
            pv = blocks.get((c, int(r["seq"]), "obj"))
            if pv:
                val = "(unsigned long long)(unsigned long)vp_rr_obj((void *)(unsigned long)(%s), %s, sizeof %s)" % (
                    val, pv, pv)
            if 0 in nested.get((c, int(r["seq"])), {}) and ("vp_rr_block(" in val or "vp_rr_iblock(" in val or pv):
                val = "(unsigned long long)(unsigned long)%s((void *)(unsigned long)(%s))" % (
                    nested[(c, int(r["seq"]))][0], val)
            elif target_hook and val.startswith("(unsigned long long)(unsigned long)(vp_rr_reg[%d] + " % tr):
                # the target object handed back by the call: the hook (VP_RR_ON_TARGET) sees it
                val = "(unsigned long long)(unsigned long)vp_rr_tgt((void *)(unsigned long)%s)" % val
            rwf = rw_fn.get((c, int(r["seq"])))
            out.append(("        case %d: %s(); return %s;" % (int(r["seq"]), rwf, val)) if rwf
                       else "        case %d: return %s;" % (int(r["seq"]), val))
        out.append("        } break;")
    # past the recording (an input that calls more often than the PoC did): zero, as a stub
    # returns, the same in both versions; a fault here is charged to neither
    # a recorded write lands inside the carved region its argument points into, inside the allocation the
    # harness holds whole for a non-target region (region_alloc_size: an opaque struct bfd carved at 40 of its
    # 304 bytes, objalloc writing at +177), or not at all; the target's extent is M's
    rep = int((carve.d.get("crash") or {}).get("object_size") or 0)
    sizes = [(min(int(carve.regions[r]["size"]), rep) if (r == tr and rep) else int(carve.regions[r]["size"]))
             if r in carve.regions else 0 for r in range(max(carve.regions) + 1)]
    allocs = [sizes[r] if r == tr or r not in carve.regions else max(sizes[r], region_alloc_size(carve.regions[r]))
              for r in range(len(sizes))]
    out += ["    }",
            "    if (vp_rr_past_c) vp_rr_past_c(c); else if (vp_rr_past) vp_rr_past();   /* counted and named (engine: past_recording) */",
            "    return 0;   /* past the recording: a stub's zero */", "}"]
    out += rr_arg_check(rec, names, (carve.d.get("calls") or {}).get("params"))
    if any(nm.startswith("vpic:") for nm in names) or os.environ.get("VP_STUB_MODE", "havoc") == "havoc":
        # the records left for a key: an indirect call past its recording is the boundary
        # (stubs.redirect_indirect), not a zero
        out += ["static const unsigned vp_rr_count[%d] = {%s};" % (len(names), ", ".join(
                    "%dU" % len(rec[nm]) for nm in names)),
                "int vp_rr_left(int c)", "{", "    return vp_rr_seq[c] < vp_rr_count[c];", "}"]
    out += [
            "static const unsigned long vp_rr_size[%d] = {%s};" % (len(sizes), ", ".join("%dUL" % z for z in sizes)),
            "static const unsigned long vp_rr_alloc[%d] = {%s};" % (len(allocs), ", ".join("%dUL" % z for z in allocs)),
            "__attribute__((weak)) void vp_write_check(const void *p, const void *q, unsigned long long n);",
            "__attribute__((weak)) void vp_replay_dropped(void);",
            "/* a recorded write of n bytes at p + off: checked against M as an access based on p (vp_probes.c);",
            "   applied where it lies inside the recorded object, or inside the allocation the harness holds whole",
            "   for another region; past the target object M has failed and it is not applied; past another",
            "   region's allocation the path ends with that cause (vp_replay_dropped) */",
            "static int vp_rr_fits(const void *p, unsigned long off, unsigned long n)", "{",
            "    const unsigned char *q = (const unsigned char *)p;", "    unsigned r;",
            "    if (vp_write_check) vp_write_check(p, q + off, n);",
            "    for (r = 0; r < %d; r++)" % len(sizes),
            "        if (vp_rr_reg[r] && q >= vp_rr_reg[r] && q < vp_rr_reg[r] + vp_rr_size[r]) {",
            "            if (q + off + n <= vp_rr_reg[r] + vp_rr_size[r]) return 1;",
            "            if (r != %d && q + off + n <= vp_rr_reg[r] + vp_rr_alloc[r]) return 1;"
            % (tr if tr is not None else -1),
            "            if (r != %d && vp_replay_dropped) vp_replay_dropped();" % (tr if tr is not None else -1),
            "            return 0;",
            "        }",
            "    return 1;   /* not a carved region: as recorded */", "}",
            "void vp_rr_out(int c, int a, void *p)", "{",
            "    unsigned k = vp_rr_seq[c];", "    if (!p) return;", "    switch (c) {"]
    for c, nm in enumerate(names):
        cases = [r for r in rec[nm] if r.get("writes")]
        if not cases:
            continue
        out.append("    case %d: switch (k) {" % c)
        for r in cases:
            stmts = []
            for k, w in enumerate(r["writes"]):
                b = bytes.fromhex(w["hex"])
                ov = owned.get("ww:%s:%d:%d" % (nm, int(r["seq"]), k))
                if ov:
                    stmts.append("if (a == %d) memcpy((char *)p + %d, %s, sizeof %s);"
                                 % (int(w["arg"]), int(w["off"]), ov, ov))
                    continue
                rel = _rr_word(carve, b) if int(w["off"]) == 0 else None
                if rel:
                    # a pointer the callee set into a carved region (data advanced past a field)
                    stmts.append("if (a == %d && vp_rr_fits(p, 0, sizeof(void *))) { void *q = %s; "
                                 "memcpy(p, &q, sizeof q); }" % (int(w["arg"]), rel))
                    continue
                if keep and len(b) > 1 and b[-1] == 0:
                    # a string the callee wrote stays terminated: its NUL is written whatever the
                    # input holds before it (fgets)
                    stmts.append("if (a == %d && vp_rr_fits(p, %d, %d)) { static const unsigned char w[] = {%s}; "
                                 "vp_rr_put((char *)p + %d, w, %d); ((char *)p)[%d] = 0; }"
                                 % (int(w["arg"]), int(w["off"]), len(b), ", ".join("0x%02x" % x for x in b),
                                    int(w["off"]), len(b) - 1, int(w["off"]) + len(b) - 1))
                    continue
                stmts.append(("if (a == %d && vp_rr_fits(p, %d, %d)) { static const unsigned char w[] = {%s}; "
                              + put + " }")
                             % (int(w["arg"]), int(w["off"]), len(b), ", ".join("0x%02x" % x for x in b),
                                int(w["off"]), len(b)))
            # a heap block written through the argument: a fresh copy, never the PoC run's address;
            # a carved region where the block is one (the reported object, say)
            for wb, var in wblocks.get((c, int(r["seq"])), []):
                at = _region_at(carve, _wb_addr(r, wb))
                q = ("vp_rr_reg[%d] + %d" % at if at else
                     "vp_rr_block(%s, sizeof %s, %d)" % (var, var, int(wb["size"])))
                ch = nested.get((c, int(r["seq"])), {}).get(wb.get("root"))
                if ch and not at:
                    q = "%s(%s)" % (ch, q)
                elif target_hook and at and at[0] == tr:
                    q = "vp_rr_tgt(%s)" % q
                stmts.append("if (a == %d && vp_rr_fits(p, %d, sizeof(void *))) { void *q = %s; "
                             "memcpy((char *)p + %d, &q, sizeof q); }"
                             % (int(wb["arg"]), int(wb["off"]), q, int(wb["off"])))
            out.append("        case %d: %s break;" % (int(r["seq"]), " ".join(stmts)))
        out.append("        } break;")
    out += ["    }", "}", ""]
    regs = ["    vp_rr_reg[%d] = (unsigned char *)%s;" % (rid, _region_var(rid, tr))
            for rid in sorted(carve.regions)]
    # every run of F replays from the first recorded call: reset per input, and tracked so the
    # restore between the two versions rewinds the counters too
    regs += ["    memset(vp_rr_seq, 0, sizeof vp_rr_seq);", "    vp_track(vp_rr_seq, sizeof vp_rr_seq);"]
    # the tables of each record's tree of copies are written during F's run: tracked too
    regs += ["    vp_track(%s_t, sizeof %s_t);" % (v, v) for v in sorted(
        re.findall(r"^static unsigned char \*(\w+)_t\[\d+\];$", "\n".join(out), re.M))]
    if cutn:
        # the cut addresses this harness hands out, for the engine (engine.cut_table)
        regs += ["#ifdef VP_UNDER_KLEE",
                 "    { void klee_print_expr(const char *, ...); klee_print_expr(\"vp_cut\", 0x%xUL); "
                 "klee_print_expr(\"vp_cut_end\", 0x%xUL); }" % (RR_CUT_BASE, rr_cut(cutn - 1) + RR_CUT_STRIDE),
                 "#endif"]
    return out, ["    /* the restored regions, for the replayed results that point into them */"] + regs, names

def emit_harness(carve: Carve, plan: dict, closure_text: str, signature: dict, blob_dir=None) -> str:
    """Build harness.c from the carve, the analysis plan and the kept closure.

    `plan` fields:
      layout            "OWN" (the default)
      n                 the fallback VP_N (the engine overrides with -DVP_N)
      decide_region     region id the deciding bytes are written into
      decide_off        byte offset within that region
      decide_len        optional: at most this many symbolic bytes are copied there
      assume            None, or {idx_region, idx_off, idx_width, base_off,
                                   stride, field_off, acc_width, size, rz}
      reason            a one-line note, kept as a comment
      impact            contract C_p only: {"values": [{region, off, width}, ...],
                                         "introduced_symbolic": [{name, size}, ...]}
    `signature` is the target's {ret, params:[[type,name]...], tags:[...]}.
    """
    tr = carve.target_region
    regs = carve.regions
    ret = signature["ret"]
    params = signature["params"]
    tags = signature.get("tags") or []
    fn = carve.d["function"]

    # The non-target regions, in id order, each malloc'd and tracked.
    non_target = [rid for rid in sorted(regs) if rid != tr]

    out = []
    out.append("/* harness.c */")
    out.append("/* generated by materialize.py (carve spike).")
    out.append(" * Pre-state carved from the PoC run (test carving); only the deciding")
    out.append(" * bytes are symbolic (selective symbolic execution). Relocation, not")
    out.append(" * fixed addresses: each region is allocated and its pointer words patched.")
    out.append(" * %s" % plan.get("reason", ""))
    out.append(" */")
    out.append('#include "vp_harness.h"')
    out.append('#include <string.h>')
    out.append('#include <stdlib.h>')
    out.append('#include <stdint.h>')
    out.append("")
    bound = bound_globals(carve)
    if bound:
        out.append("/* vp_bound_globals: %s */" % ", ".join(bound[r][0] for r in sorted(bound)))
        out.append("__attribute__((weak)) int vp_bind_global(unsigned key, const void *bytes, unsigned long n);   "
                   "/* a carved module global's pre-state into the module's own storage (vp_undolog.c) */")
        out.append("")

    # Forward declarations the signature needs, then the prototype of F. A by-value aggregate
    # argument needs its type complete: the harness then takes the definition from the headers
    # the engine's unit defines F under, and F's own spelling, so both units lower the call alike.
    byval = [i for i, (t, _n) in enumerate(params) if _by_value(t, carve.arg(i))]
    if byval:
        for h in signature.get("headers") or []:
            out.append('#include "%s"' % h)
    for t in tags:
        out.append(t)
    if not byval:
        ret = _harness_type(ret)
        params = [[_harness_type(t, (carve.arg(i) or {}).get("kind")), n] if "(" not in t else [t, n]
                  for i, (t, n) in enumerate(params)]
    decl_params = ", ".join(_decl(t, n) for t, n in params)
    out.append("%s %s(%s);" % (ret, fn, decl_params))
    out.append("")

    # OWN layout: the deciding bytes are their own symbolic object; the target
    # object keeps the carve.
    out.append("#ifndef VP_N")
    out.append("#define VP_N %d" % int(plan["n"]))
    out.append("#endif")
    out.append("#define VP_INPUT_LAYOUT VP_INPUT_OWN")
    out.append("")

    # Zero definitions for the file-scope extern objects the closure declares,
    # so the harness TU satisfies the closure's stubs.
    externs = closure_externs(closure_text)
    if externs:
        out.append("/* definitions for the objects closure.h declares extern */")
        sized = plan.get("global_bytes") or {}
        for k, (d, name, arr) in enumerate(externs):
            if not _BASIC_DECL.match(d) and name in sized:
                # a type only the project's headers name (bfd's asection): the module's bytes
                d = "unsigned char %s[%d] __attribute__((aligned(16)));" % (name, sized[name])
                externs[k] = (d, name, True)
            out.append(d)
        out.append("")

    # The carved bytes, one object per region, pointer words zeroed. A large region is
    # linked as binary (write_region_blobs writes it, _region_object links it); a small one
    # is inlined. blob_dir is where the .bin files sit beside the harness (absolute, so the
    # native build finds them from any cwd); None inlines every region (the tests).
    nunres = sum(len(regs[r].get("unresolved_pointers") or []) for r in regs)
    if nunres:
        out.append("/* %d unresolved pointer word(s) left null (cut by the capture's budget or depth) */"
                   % nunres)
    if tr in regs:
        out.append(_region_object("vp_obj_bytes", tr, carve.materialized_bytes(tr), blob_dir))
    for rid in non_target:
        out.append(_region_object("vp_r%d_bytes" % rid, rid, carve.materialized_bytes(rid), blob_dir))
    out.append("")

    # One global per call argument, set in setup and read in the call.
    for i, (t, name) in enumerate(params):
        out.append("static void *vp_a%d;" % i)
    for i in byval:
        t, a = params[i][0], carve.arg(i) or {}
        raw = bytearray.fromhex(a.get("hex") or "") if a.get("kind") == "bytes" else bytearray()
        for p_ in a.get("pointers") or []:                 # patched in setup, or cut
            o = int(p_["off"]); raw[o:o + 8] = bytes(len(raw[o:o + 8]))
        init = ", ".join("0x%02x" % b for b in raw) or "0"
        out.append("/* argument %d, %s, by value: the carved bytes under the program's own type */" % (i, t))
        out.append("static union { %s v; unsigned char b[%d]; } vp_u%d = {.b = {%s}};"
                   % (re.sub(r"^const\s+", "", t), max(1, len(raw)), i, init))
        if raw:
            out.append('_Static_assert(sizeof(%s) == %d, "the carved size of argument %d");'
                       % (t, len(raw), i))
    out.append("")

    intro = (plan.get("impact") or {}).get("introduced_symbolic") or []
    if intro:
        out.append("/* contract C_p: variables the candidate introduces and reads; its own definition")
        out.append(" * replaces each at link, and the setup makes it symbolic */")
        for v in intro:
            out.append("__attribute__((weak)) unsigned char %s[%d];" % (v["name"], int(v["size"])))
        out.append("")
    rets = plan.get("callee_returns") or {}
    # the replay of F's recorded calls; a callee-return leaf is replayed too, except the call
    # whose result is the leaf (plan["callee_return_seq"]), which returns the input's bytes
    in_blocks = {p_["region"] for p_ in plan.get("parts") or []
                 if p_["kind"] == "region" and (p_["region"] in carve.blocks or p_["region"] in getattr(carve, "outs", {}))}
    se = plan.get("sym_extent")
    rr_defs, rr_regs, rr_names = replay_runtime(carve, writable=in_blocks, keep=input_bytes(carve, plan),
                                                target_hook=bool(se))
    if se and rr_defs:
        # the object's symbolic extent, declared when the replayed call hands the object back
        out.append("static void vp_sym_extent(void);")
        out.append("#define VP_RR_ON_TARGET(p) ((void)(p), vp_sym_extent())")
    out.extend(rr_defs)
    if se and rr_defs:
        import symextent
        out.append("static void vp_sym_extent(void)")
        out.append("{")
        out.extend(l[4:] if l.startswith("    ") else l
                   for l in symextent.emit(se, lambda rid: "vp_rr_reg[%d]" % int(rid)))
        out.append("}")
    leaf_seq = plan.get("callee_return_seq") or {}
    if rets:
        out.append("/* leaves: what these callees return is an input of F; F's calls to them are")
        out.append(" * redirected here, never to the real name; the leaf's call returns the input */")
        ctype = {8: "unsigned char", 16: "unsigned short", 32: "unsigned int", 64: "unsigned long long"}
        import stubs                              # noqa: E402 (common/, on the path)
        ext = {b["callee"]: b["kind"] for b in plan.get("ret_bounds") or [] if b.get("rule") == "extent"}
        if ext:
            out.extend(EXTENT_BOUND)
        for g, bits in sorted(rets.items()):
            t = ctype.get(int(bits), "unsigned long long")
            # every leaf is defined under the redirect name and F's calls to it are rewritten there
            # (stubs.RR_DEFINED): defining the real name conflicts with the header's own prototype
            nm = stubs.RR_DEFINED + g
            out.append("static unsigned char vp_ret_%s[8];" % g)
            # a replayed leaf whose calls wrote through an argument takes the callee's own parameters and makes those
            # writes before it takes its result, as the replay stub it replaces would (leaf_replay)
            c = rr_names.index(g) if g in rr_names and g in leaf_seq else None
            ps = leaf_params(carve, g) if c is not None else None
            pre = leaf_replay(carve, g, c, ps) if ps and (g not in ext or _ir_ptr(ps[0][1])) else ""
            # a length callee's leaf takes the pointer it measures: its domain value stays below that object's
            # extent from the pointer on (vp_extent_str/vec), the extent the sink object's or a tracked region's
            if pre:
                prm, pv = ", ".join(("%svp_p%d" if ct.endswith("*") else "%s vp_p%d") % (ct, k)
                                    for k, (ct, _t) in enumerate(ps)), "vp_p0"
            else:
                prm, pv = ("const void *vp_p" if g in ext else ""), "vp_p"
            bnd = " vp_extent_%s(%s, (unsigned long long)vp_v);" % (ext[g], pv) if g in ext else ""
            if c is not None:
                out.append("%s %s(%s) { %sunsigned vp_k = vp_rr_seq[%d]; %s vp_v = (%s)vp_rr_ret(%d); "
                           "if (vp_k == %du) { memcpy(&vp_v, vp_ret_%s, sizeof vp_v);%s } return vp_v; }"
                           % (t, nm, prm, pre + " " if pre else "", c, t, t, c, int(leaf_seq[g]), g, bnd))
            else:
                out.append("%s %s(%s) { %s vp_v = 0; memcpy(&vp_v, vp_ret_%s, sizeof vp_v);%s return vp_v; }"
                           % (t, nm, prm, t, g, bnd))
        out.append("")
    out.append("void vp_harness_setup(void)")
    out.append("{")
    tsz = int(regs[tr]["size"]) if tr in regs else 0
    reported = int((carve.d.get("crash") or {}).get("object_size") or 0)
    if tr not in regs:
        # no region holds the object: a local of F that F fills itself (vp_sink_local)
        out.append("    /* the engine's object (vp_sink_object), a local of F that F fills */")
        out.append("    unsigned char *vp_obj = (unsigned char *)vp_sink_object();")
        out.append("    (void)vp_obj;")
    elif plan.get("sink_local"):
        # the sink is F's own local, which the module takes from the engine (vp_sink_local):
        # the carved target is not that object, so it is an ordinary region
        reported = 0
        out.append("    /* the engine's object stands for F's local (vp_sink_local); the carved")
        out.append("       target object is an ordinary region, allocated and tracked */")
        out.append("    (void)vp_sink_object();")
        out.append("    unsigned char *vp_obj = (unsigned char *)malloc(%d);" % tsz)
        out.append("    vp_track(vp_obj, %d);" % tsz)
        out.append("    memcpy(vp_obj, vp_obj_bytes, %d);" % tsz)
    else:
        out.append("    /* the engine's object (vp_sink_object), filled with the carve */")
        out.append("    unsigned char *vp_obj = (unsigned char *)vp_sink_object();")
        if input_extent(carve):
            out.append("#if defined(VP_S) && VP_S < %d" % tsz)
            out.append('#error "the input buffer is backed by %d bytes, more than the engine object (VP_S bytes)"'
                       % tsz)
            out.append("#endif")
        if not reported:
            # with no reported size to cut at, a carve wider than the engine's object is refused
            out.append("#if defined(VP_S) && defined(VP_RZ) && VP_S + VP_RZ < %d" % tsz)
            out.append('#error "the carved target object (%d bytes) is larger than the engine '
                       'object (VP_S bytes), so it is not the sink object"' % tsz)
            out.append("#endif")
        # the engine's object is VP_S bytes, the report's size, else N where the report sizes none
        if tsz > (reported or int(plan.get("n") or tsz)) and not carve.d.get("split"):
            # a carved region wider than it (a shadow span past the object, such as 616 bytes for a
            # 9-byte object or a 16-byte key for an 8-byte local) is cut there
            out.append("#ifdef VP_S")
            out.append("    memcpy(vp_obj, vp_obj_bytes, %d < VP_S ? %d : VP_S);" % (tsz, tsz))
            out.append("#else")
            out.append("    memcpy(vp_obj, vp_obj_bytes, %d);" % tsz)
            out.append("#endif")
        else:
            out.append("    memcpy(vp_obj, vp_obj_bytes, %d);" % tsz)
    if non_target:
        out.append("    /* the other carved regions: allocated before vp_arm (pre-state), tracked */")
    # a region the PoC run holds inside another is that region's memory, laid there after it
    held = held_regions(carve, set(non_target))
    depth = lambda r: 0 if r not in held else 1 + depth(held[r][0])
    for rid in sorted(non_target, key=lambda r: (depth(r), r)):
        sz = int(regs[rid]["size"])
        full = region_alloc_size(regs[rid])
        if rid in held:
            out.append("    unsigned char *vp_r%d = vp_r%d + %d;   /* inside region %d in the PoC run */"
                       % (rid, held[rid][0], held[rid][1], held[rid][0]))
        elif full > sz:
            # a region the capture cut short is the program's whole object, its captured bytes first and zeros past
            # them, so a read past the cut is a read inside the object
            out.append("    unsigned char *vp_r%d = (unsigned char *)calloc(1, %d);   /* captured %d of %d */"
                       % (rid, full, sz, full))
            out.append("    vp_track(vp_r%d, %d);" % (rid, full))
        else:
            out.append("    unsigned char *vp_r%d = (unsigned char *)malloc(%d);" % (rid, sz))
            out.append("    vp_track(vp_r%d, %d);" % (rid, sz))
        out.append("    memcpy(vp_r%d, vp_r%d_bytes, %d);" % (rid, rid, sz))

    # The closure's extern objects are harness-defined pre-state the module may
    # write during the call (e.g. vp_log_sink via LM_ERR); register each so the
    # undo log can restore it, or the run is HARNESS_UNSOUND.
    if externs:
        out.append("    /* the closure's extern objects: pre-state the call may write */")
        for _d, nm, is_arr in externs:
            if is_arr:
                out.append("    vp_track(%s, sizeof %s);" % (nm, nm))
            else:
                out.append("    vp_track(&%s, sizeof %s);" % (nm, nm))

    out.extend(rr_regs)
    # Patch every recorded pointer word to the relocated base + to_off.
    patches = []
    for rid in sorted(regs):
        base = _region_var(rid, tr)
        for p in regs[rid].get("pointers") or []:
            if rid == tr and reported and tsz > reported and int(p["off"]) + 8 > reported:
                continue                       # past the engine's object, which was cut there
            dst = _region_var(p["to_region"], tr)
            patches.append("    *(void **)((char *)%s + %d) = (char *)%s + %d;"
                           % (base, int(p["off"]), dst, int(p["to_off"])))
    if patches:
        out.append("    /* relocate the carved pointer words */")
        out.extend(patches)
    fptrs = []
    for rid in sorted(regs):
        if rid == tr:
            continue          # the report's object is data; its function words stay null
        for f in regs[rid].get("functions") or []:
            if f.get("function"):
                fptrs.append("    *(void **)((char *)%s + %d) = vp_program_function(0x%08xu, \"%s\");"
                             % (_region_var(rid, tr), int(f["off"]), program_function_key(f["function"]),
                                f["function"]))
    if fptrs:
        out.append("    /* the program's functions the carved state points to */")
        out.extend(fptrs)

    # The deciding bytes: vp_input() after vp_sink_object(), copied to the one
    # place F reads them (OWN layout).
    out.append("    /* the deciding bytes: symbolic, copied where F reads them */")
    out.append("    unsigned char *vp_in = (unsigned char *)vp_input();")
    parts = plan.get("parts")
    if parts is not None and len(parts) > int(plan["n"]):
        raise ValueError("the plan names %d deciding byte(s) and declares n=%d: the placement of byte %d onward "
                         "would be guarded past the input's length and never run"
                         % (len(parts), int(plan["n"]), int(plan["n"])))
    if plan.get("dynamic_bound"):
        out.append("    /* an access past the object's redzone excludes the input (bounded at the access) */")
        out.append("    vp_dynamic_bound();")
    if parts is not None:
        out.append("    /* leaves: input byte k is the k-th deciding byte, dealt low-order first */")
        for k, p_ in enumerate(parts):
            if p_["kind"] == "region" and p_["region"] == tr and reported and tsz > reported \
                    and int(p_["off"]) >= reported:
                continue                       # past the engine's object, which was cut there
            if p_["kind"] == "region" and p_["region"] in carve.blocks:
                # a block a call hands back: the replay returns a copy of these bytes
                out.append("    if (vp_input_size() > %d) %s[%d] = vp_in[%d];"
                           % (k, _block_var(carve, p_["region"], rr_names), int(p_["off"]), k))
            elif p_["kind"] == "region" and p_["region"] in getattr(carve, "outs", {}):
                # a recorded result or written bytes: the replay hands these bytes back
                out.append("    if (vp_input_size() > %d) %s[%d] = vp_in[%d];"
                           % (k, _out_var(carve, p_["region"], rr_names), int(p_["off"]), k))
            elif p_["kind"] == "region":
                out.append("    if (vp_input_size() > %d) ((unsigned char *)%s)[%d] = vp_in[%d];"
                           % (k, _region_var(p_["region"], tr), int(p_["off"]), k))
            elif p_["kind"] == "ret":
                out.append("    if (vp_input_size() > %d) vp_ret_%s[%d] = vp_in[%d];"
                           % (k, p_["callee"], int(p_["byte"]), k))
        for b_ in (plan.get("count_bounds") or []) + extent_fields(carve, parts, plan.get("count_bounds") or []):
            # a count beside the array it counts holds at most the carved array's elements
            out.append(count_bound_line(b_, tr))
        for b_ in [b for b in plan.get("ret_bounds") or [] if b.get("rule") == "predicate"]:
            # a callee-return leaf F uses only through a zero/nonzero test is a predicate: the honest
            # domain is {0,1}, so the bytes past it decide nothing F can see
            out.append(predicate_assume(b_))
        for (rid, off), bytes_ in _ptr_parts(parts, "ptr").items():
            w = carve.pointer_at(rid, off)
            out.append("    { long vp_po = %dL;" % int(w["to_off"]))
            for k, b in bytes_:
                out.append("      if (vp_input_size() > %d) ((unsigned char *)&vp_po)[%d] = vp_in[%d];" % (k, b, k))
            out.append(_po_inside(carve, int(w["to_region"]), int(w["to_off"])))
            out.append("      *(void **)((char *)%s + %d) = (char *)%s + vp_po; }"
                       % (_region_var(rid, tr), off, _region_var(int(w["to_region"]), tr)))
    elif plan.get("decide_len") is None:
        out.append("    memcpy((char *)%s + %d, vp_in, vp_input_size());"
                   % (_region_var(plan["decide_region"], tr), int(plan["decide_off"])))
    else:
        dbase = _region_var(plan["decide_region"], tr)
        dl = int(plan["decide_len"])
        out.append("    memcpy((char *)%s + %d, vp_in, vp_input_size() < %d ? vp_input_size() : %d);"
                   % (dbase, int(plan["decide_off"]), dl, dl))
        if plan.get("terminate_at") is not None:
            out.append("    ((unsigned char *)%s)[%d] = 0;   /* the string's terminator */"
                       % (dbase, int(plan["terminate_at"])))

    # A terminated-string scan keeps the captured length: the deciding bytes vary which
    # character precedes the terminator but never become the terminator, so the domain
    # holds only strings of this length (a shorter string is a different caller state).
    if plan.get("scan_nonzero"):
        out.append("    /* the scan's deciding bytes are never the terminator (captured length kept) */")
        out.append("    for (unsigned vp_k = 0; vp_k < vp_input_size(); vp_k++)")
        out.append("        klee_assume(vp_in[vp_k] != 0); /* vp_domain_rule: scan terminator kept */")

    # The mechanical assume, only when an index would overshoot the redzone window.
    asm = plan.get("assume")
    if asm:
        ibase = _region_var(asm["idx_region"], tr)
        limit = (int(asm["size"]) + int(asm["rz"]) - int(asm["base_off"])
                 - int(asm["field_off"]) - int(asm["acc_width"])) // int(asm["stride"])
        out.append("    /* narrow the domain so the index keeps the access in [base, obj_end):")
        out.append("     *   0 <= idx && base_off + idx*stride + field_off + width <= size + rz")
        out.append("     * base_off=%d stride=%d field_off=%d width=%d size=%d rz=%d"
                   % (int(asm["base_off"]), int(asm["stride"]), int(asm["field_off"]),
                      int(asm["acc_width"]), int(asm["size"]), int(asm["rz"])))
        out.append("     */")
        out.append("    {")
        out.append("        uint64_t vp_idx = 0;")
        out.append("        memcpy(&vp_idx, (char *)%s + %d, %d);"
                   % (ibase, int(asm["idx_off"]), int(asm["idx_width"])))
        out.append("        klee_assume((long long)vp_idx >= 0); /* vp_domain_rule: index within the redzone window */")
        out.append("        klee_assume(vp_idx <= (uint64_t)%d); /* vp_domain_rule: index within the redzone window */" % limit)
        if asm.get("split"):
            # Case split on the index: one path per admitted value, each storing its value
            # concretely, so F reads the object at a concrete offset. The path conditions
            # still range over the declared input bytes, so the counts are unchanged.
            out.append("        /* split paths on the index value: each path reads the object at a concrete offset */")
            out.append("        uint64_t vp_v = 0;")
            out.append("        while (vp_v < (uint64_t)%d && vp_idx != vp_v) vp_v++;" % limit)
            out.append("        memcpy((char *)%s + %d, &vp_v, %d);"
                       % (ibase, int(asm["idx_off"]), int(asm["idx_width"])))
        out.append("    }")

    sp_ = plan.get("split_index")
    if sp_:
        ibase = _region_var(sp_["idx_region"], tr)
        out.append("    /* split paths on the in-object indices; the path conditions still range over")
        out.append("     * the input bytes, so the counts are unchanged */")
        out.append("    {")
        out.append("        uint64_t vp_idx = 0, vp_v = 0;")
        out.append("        memcpy(&vp_idx, (char *)%s + %d, %d);"
                   % (ibase, int(sp_["idx_off"]), int(sp_["idx_width"])))
        out.append("        while (vp_v <= (uint64_t)%d && vp_idx != vp_v) vp_v++;" % int(sp_["last"]))
        out.append("        if (vp_v <= (uint64_t)%d) memcpy((char *)%s + %d, &vp_v, %d);"
                   % (int(sp_["last"]), ibase, int(sp_["idx_off"]), int(sp_["idx_width"])))
        out.append("    }")

    # Wire the arguments: a pointer into a region, an integer value, null or opaque.
    out.append("    /* the arguments the call reads */")
    for i, (t, name) in enumerate(params):
        a = carve.arg(i)
        if i in byval and (a is None or a.get("kind") in ("null", "opaque")):
            out.append("    vp_a%d = (void *)&vp_u%d;  /* not carved: zero */" % (i, i))
        elif a is None or a.get("kind") == "null":
            out.append("    vp_a%d = (void *)0;" % i)
        elif a["kind"] == "ptr" and a.get("to_region") is None:
            # a pointer the carve could not tie to any region (cut); left null, like an
            # unresolved pointer word. materialized_bytes nulls such words already.
            out.append("    vp_a%d = (void *)0;  /* %s: cut pointer, left null */" % (i, name))
        elif a["kind"] == "ptr" and (i,) in _ptr_parts(parts, "argptr"):
            base = _region_var(a["to_region"], tr)
            out.append("    { long vp_po = %dL;" % int(a.get("to_off", 0)))
            for k, b in _ptr_parts(parts, "argptr")[(i,)]:
                out.append("      if (vp_input_size() > %d) ((unsigned char *)&vp_po)[%d] = vp_in[%d];" % (k, b, k))
            out.append(_po_inside(carve, a["to_region"], int(a.get("to_off", 0))))
            out.append("      vp_a%d = (void *)((char *)%s + vp_po); }" % (i, base))
        elif a["kind"] == "ptr":
            base = _region_var(a["to_region"], tr)
            out.append("    vp_a%d = (void *)((char *)%s + %d);" % (i, base, int(a.get("to_off", 0))))
        elif a["kind"] == "int" and any(p_["kind"] == "arg" and p_["index"] == i for p_ in parts or []):
            out.append("    { uint64_t vp_v = (uint64_t)(%sULL);" % _int_literal(a["value"]))
            for k, p_ in enumerate(parts):
                if p_["kind"] == "arg" and p_["index"] == i:
                    out.append("      if (vp_input_size() > %d) ((unsigned char *)&vp_v)[%d] = vp_in[%d];"
                               % (k, int(p_["byte"]), k))
            out.append("      vp_a%d = (void *)(uintptr_t)vp_v; }" % i)
            for b_ in plan.get("arg_offset_rules") or []:   # an offset into a carved object: the tool's own bound
                if int(b_["index"]) == i:
                    out.append(arg_bound_line(b_))
        elif a["kind"] == "int":
            out.append("    vp_a%d = (void *)(uintptr_t)(%sULL);" % (i, _int_literal(a["value"])))
        elif a["kind"] == "float":
            out.append("    vp_a%d = (void *)(uintptr_t)(%sULL);  /* the double's bits */"
                       % (i, _int_literal(a["bits"])))
        elif i in byval:
            for p_ in a.get("pointers") or []:
                if p_.get("to_region") is not None and int(p_["to_region"]) >= 0:
                    out.append("    *(void **)(vp_u%d.b + %d) = (char *)%s + %d;"
                               % (i, int(p_["off"]), _region_var(int(p_["to_region"]), tr),
                                  int(p_["to_off"])))
            out.append("    vp_a%d = (void *)&vp_u%d;" % (i, i))
        else:  # opaque
            out.append("    vp_a%d = (void *)0;" % i)
    if bound:
        out.append("    /* the module's own file-scope objects the carve holds: their pre-state, the input's bytes included,")
        out.append("       into each variant's storage, after the per-run restore of the program's initial globals */")
        for rid in sorted(bound):
            out.append("    if (vp_bind_global) vp_bind_global(0x%xU, %s, %d);   /* %s */"
                       % (bound[rid][1], _region_var(rid, tr), int(regs[rid]["size"]), bound[rid][0]))
    out.extend(impact_tail(carve, plan))
    out.append("}")
    out.append("")

    # The call: cast each global back to its parameter type.
    call_args = []
    for i, (t, name) in enumerate(params):
        a = carve.arg(i)
        bare = t.strip()
        if i in byval:
            call_args.append("vp_u%d.v" % i)
        elif a is not None and a.get("kind") == "int":
            call_args.append("(%s)(uintptr_t)vp_a%d" % (bare, i))
        elif (a is not None and a.get("kind") == "float") or \
                re.match(r"^(const\s+)?(float|double|long double)$", bare):
            call_args.append("(%s)vp_double((uintptr_t)vp_a%d)" % (bare, i))
        else:
            call_args.append("(%s)vp_a%d" % (bare, i))
    if any("vp_double(" in c for c in call_args):
        out.append("static double vp_double(uint64_t u) { double d; memcpy(&d, &u, sizeof d); return d; }")
    call = "%s(%s)" % (fn, ", ".join(call_args))
    pairs = locked_pairs(carve, plan, parts, len(params))
    if pairs:
        out += PAIR_BOUND
    out.append("int vp_harness_call(void)")
    out.append("{")
    for p, k in pairs:
        out.append("    vp_pair_bound(vp_a%d, (unsigned long long)(uintptr_t)vp_a%d);   /* vp_domain_rule: length "
                   "of its pointer */" % (p, k))
    ie = input_extent(carve)
    if ie and tr in regs and not plan.get("sink_local") and int(ie["arg"]) < len(params):
        out.append("    vp_sink_extent((size_t)(uintptr_t)vp_a%d);   /* the input buffer ends at its length */"
                   % int(ie["arg"]))
    if " ".join(ret.split()) == "void":
        out.append("    %s;" % call)
        out.append("    return 0;")
    else:
        out.append("    return (int)(intptr_t)(%s);" % call)
    out.append("}")
    out.append("")
    return "\n".join(out)


# A length argument F gets beside the pointer it measures (arg_pairs) is at most what is left of the object that
# pointer points into, from the pointer on (a widened location is bounded by its object's extent).
# In locked text: the call and this function.
PAIR_BOUND = [
    "__attribute__((weak)) unsigned long vp_object_end(const void *p);",
    "static void vp_pair_bound(const void *p, unsigned long long n)",
    "{",
    "    unsigned long e = vp_object_end ? vp_object_end(p) : 0;",
    "    if (e && e >= (unsigned long)(uintptr_t)p)",
    "        klee_assume(n <= (unsigned long long)(e - (unsigned long)(uintptr_t)p));",
    "}",
]
# A length callee's result is less than what is left of the object its pointer points into, where the object
# ends what is counted before its own end: a string's terminator, a vector's NULL slot. A string the object does not
# terminate is read on past it by the callee (the bug itself), so its length is not bounded. The
# extent is the sink object's, a tracked carve region's (vp_object_end) or a replayed block's as recorded (vp_eph_end),
# never the recorded value; an unknown object, or a symbolic byte before the terminator, is not bounded.
EXTENT_BOUND = [
    "__attribute__((weak)) unsigned long vp_object_end(const void *p);",
    "__attribute__((weak)) unsigned long vp_eph_end(const void *p);",
    "static unsigned long vp_extent_end(const void *p)",
    "{",
    "    unsigned long e = vp_object_end ? vp_object_end(p) : 0;",
    "    if (!e && vp_eph_end) e = vp_eph_end(p);",
    "    return e > (unsigned long)(uintptr_t)p ? e : 0;",
    "}",
    "static void vp_extent_str(const void *p, unsigned long long v)",
    "{",
    "    unsigned long e = vp_extent_end(p), n = e ? e - (unsigned long)(uintptr_t)p : 0, i;",
    "    const unsigned char *q = (const unsigned char *)p;",
    "    for (i = 0; i < n; i++) {",
    "        if (klee_is_symbolic((uintptr_t)q[i])) return;",
    "        if (!q[i]) { klee_assume(v < (unsigned long long)n); return; } /* vp_domain_rule: length within its object */",
    "    }",
    "}",
    "static void vp_extent_vec(const void *p, unsigned long long v)",
    "{",
    "    unsigned long e = vp_extent_end(p), n = e ? (e - (unsigned long)(uintptr_t)p) / sizeof(void *) : 0, i;",
    "    void *const *q = (void *const *)p;",
    "    for (i = 0; i < n; i++) {",
    "        if (klee_is_symbolic((uintptr_t)q[i])) return;",
    "        if (!q[i]) { klee_assume(v < (unsigned long long)n); return; } /* vp_domain_rule: count within its vector */",
    "    }",
    "}",
]
IMPACT_BEGIN = "    /* vp_impact_begin: contract C_p, the candidate's own symbolic locations */"
IMPACT_END = "    /* vp_impact_end */"


def impact_tail(carve, plan):
    """The impact extension C_p only, the last lines of setup (after the arguments and anything an
    agent's edit sets), one symbolic object vp_impact for all of them, so zero is C_vul's state:
      introduced globals the candidate reads, symbolic over their size;
      a captured value (candidate-read value): its captured value ^ a symbolic delta, assumed at most
      its bound where it is the length, count or bound of an object (extend.extent_bound);
      an integer argument (candidate-read value): the value the setup gave it ^ a symbolic delta,
      assumed at most its bound where it is the length of an object (extend.length_bound);
      a pointer the change compares (pointer offset): region base + k, k = captured offset ^ a
      symbolic delta, assumed in [0, extent], so the captured offset is inside the range."""
    imp = plan.get("impact") or {}
    tr = carve.target_region
    vals, args, ptrs = imp.get("values") or [], imp.get("arguments") or [], imp.get("pointers") or []
    intro = imp.get("introduced_symbolic") or []
    if not (vals or args or ptrs or intro):
        return []
    out = [IMPACT_BEGIN]
    for v in intro:
        out.append('    vp_make_symbolic(%s, %d, "vp_intro_%s");' % (v["name"], int(v["size"]), v["name"]))
    n = sum(int(v["width"]) for v in vals + args + ptrs)
    if n:
        out.append("    {")
        out.append("    static unsigned char vp_imp[%d];" % n)
        out.append('    vp_make_symbolic(vp_imp, sizeof vp_imp, "vp_impact");')
    k = 0
    if vals:
        out.append("    /* %d free captured value(s), captured value ^ symbolic delta */" % len(vals))
    for v in vals:
        base, off, w = _region_var(v["region"], tr), int(v["off"]), int(v["width"])
        for j in range(w):
            out.append("    ((unsigned char *)%s)[%d] ^= vp_imp[%d];" % (base, off + j, k + j))
        if "bound" in v:
            out.append("    { uint64_t vp_v = 0; memcpy(&vp_v, (unsigned char *)%s + %d, %d); "
                       "klee_assume(vp_v <= %dULL); } /* vp_domain_rule: length bound */"
                       % (base, off, w, int(v["bound"])))
        k += w
    for a in args:
        w = int(a["width"])
        out.append("    { uint64_t vp_d = 0; memcpy(&vp_d, vp_imp + %d, %d);  /* candidate-read value: argument %d */"
                   % (k, w, int(a["index"])))
        out.append("      vp_a%d = (void *)(uintptr_t)((uint64_t)(uintptr_t)vp_a%d ^ vp_d);%s }"
                   % (int(a["index"]), int(a["index"]),
                      "" if "bound" not in a else
                      "\n      klee_assume((uint64_t)(uintptr_t)vp_a%d <= %dULL); /* vp_domain_rule: length bound */"
                      % (int(a["index"]), int(a["bound"]))))
        k += w
    for p in ptrs:
        w = int(p["width"])
        dst = _region_var(int(p["to_region"]), tr)
        if p.get("kind") == "nullable":
            # the captured pointer, or null where the change tests for it (extend.py, "null or captured")
            out.append("    { unsigned char vp_z = vp_imp[%d]; klee_assume(vp_z <= 1); /* vp_domain_rule: null or captured */" % k)
            if "arg" in p:
                out.append("      if (vp_z) vp_a%d = (void *)0; }" % int(p["arg"]))
            else:
                out.append("      if (vp_z) *(void **)((char *)%s + %d) = (void *)0; }" % (_region_var(int(p["region"]), tr), int(p["off"])))
            k += w
            continue
        out.append("    { uint64_t vp_k = 0; memcpy(&vp_k, vp_imp + %d, %d); vp_k ^= %dULL;"
                   % (k, w, int(p["to_off"])))
        out.append("      klee_assume(vp_k <= %dULL); /* vp_domain_rule: pointer offset */" % int(p["extent"]))
        if "arg" in p:
            out.append("      vp_a%d = (void *)((char *)%s + vp_k); }" % (int(p["arg"]), dst))
        else:
            out.append("      *(void **)((char *)%s + %d) = (char *)%s + vp_k; }"
                       % (_region_var(int(p["region"]), tr), int(p["off"]), dst))
        k += w
    for a in args:
        j = a.get("joint")
        p = next((p for p in ptrs if j and p.get("arg") == j["pointer_arg"] and p.get("kind") == "offset"), None)
        if p is not None:
            # a length and its pointer argument's offset describe one object together (extend.py)
            out.append("    klee_assume((uint64_t)((char *)vp_a%d - (char *)%s) + (uint64_t)(uintptr_t)vp_a%d <= %dULL);"
                       " /* vp_domain_rule: pointer and length */"
                       % (int(p["arg"]), _region_var(int(p["to_region"]), tr), int(a["index"]), int(j["size"])))
    for p in ptrs:
        j = p.get("joint_length")
        if j and "arg" in p and p.get("kind") == "offset":
            # the length is an input location of C_vul, which these lines do not assign (extend.py)
            out.append("    klee_assume((uint64_t)((char *)vp_a%d - (char *)%s) + (uint64_t)(uintptr_t)vp_a%d <= %dULL);"
                       " /* vp_domain_rule: pointer and length */"
                       % (int(p["arg"]), _region_var(int(p["to_region"]), tr), int(j["arg"]), int(j["size"])))
    if n:
        out.append("    }")
    out.append(IMPACT_END)
    return out


def split_impact_tail(text):
    """(the harness without its impact tail, the tail's lines joined), or (text, "")."""
    i, j = text.find(IMPACT_BEGIN), text.find(IMPACT_END)
    if i < 0 or j < i:
        return text, ""
    j += len(IMPACT_END)
    if text[j:j + 1] == "\n":
        j += 1
    return text[:i] + text[j:], text[i:j]


def insert_impact_tail(text, tail):
    """The tail placed back as the last lines of vp_harness_setup's body."""
    m = re.search(r"\bvoid\s+vp_harness_setup\s*\(\s*(?:void)?\s*\)\s*\{", text)
    if not m:
        raise ValueError("no vp_harness_setup to end with the impact tail")
    depth, i = 1, m.end()
    while i < len(text) and depth:
        depth += (text[i] == "{") - (text[i] == "}")
        i += 1
    if depth:
        raise ValueError("vp_harness_setup's body does not close")
    close = i - 1
    line_start = text.rfind("\n", 0, close) + 1
    return text[:line_start] + tail.rstrip("\n") + "\n" + text[line_start:]


def write_region_blobs(carve: Carve, out_dir):
    """Write region_<id>.bin for every region emit_harness links as binary (large enough to
    be .incbin'd, not inlined), beside the harness in out_dir. The bytes are
    materialized_bytes (pointer words zeroed, patched in setup), so a linked region holds
    exactly what an inlined one would; a region with no pointers is byte-identical to the
    carve's own region_<id>.bin. Returns the ids written."""
    os.makedirs(out_dir, exist_ok=True)
    written = []
    for rid in sorted(carve.regions):
        raw = carve.materialized_bytes(rid)
        if len(raw) < LINK_MIN_BYTES:
            continue
        with open(os.path.join(out_dir, _blob_name(rid)), "wb") as fh:
            fh.write(raw)
        written.append(rid)
    return written


_C_WORDS = frozenset("""void char short int long unsigned signed float double _Bool bool const
volatile restrict size_t ssize_t ptrdiff_t intptr_t uintptr_t off_t wchar_t
int8_t int16_t int32_t int64_t uint8_t uint16_t uint32_t uint64_t""".split())


def _harness_type(t, kind=None):
    """`t` as the harness can spell it without the program's headers: a type the harness does
    not know (a typedef such as LIBSSH2_SESSION) becomes void * behind a pointer and int
    otherwise; struct, union and enum tags are declared by the signature's tags. A typedef the
    carve recorded as a pointer (`kind` ptr or null: gconstpointer) is void *, never a truncating int."""
    t = " ".join(t.split())
    if re.match(r"(const\s+)?(struct|union|enum)\s", t):
        return t
    words = re.findall(r"[A-Za-z_]\w*", t)
    if all(w in _C_WORDS for w in words):
        # bool is stdbool.h's macro, which the harness does not include
        return re.sub(r"\bbool\b", "_Bool", t)
    return "void *" if "*" in t or kind in ("ptr", "null") else "int"


def _by_value(t, a):
    """Whether an argument of type `t` (carved as `a`) is a struct or union passed by value."""
    t = " ".join(t.split())
    if (a or {}).get("kind") == "bytes":
        return True
    return "*" not in t and "(" not in t and bool(re.match(r"(const\s+)?(struct|union)\s", t))


def _decl(t, n):
    """`n` declared of type `t`, the pointer/array group handled like targetspec."""
    m = re.search(r"\(\*+\)", t)
    return (t[:m.end() - 1] + n + t[m.end() - 1:] if m else "%s %s" % (t, n)).strip()


def _int_literal(v):
    """A C unsigned-long-long literal for an integer argument value."""
    if isinstance(v, str):
        v = int(v, 0) if v.strip().lower().startswith("0x") else int(v)
    return "%d" % (int(v) & 0xFFFFFFFFFFFFFFFF)


# --------------------------------------------------------------------------- #
# Closure externs: a zero definition per file-scope `extern` object it declares.
# --------------------------------------------------------------------------- #

_COMMENTS = re.compile(r'/\*.*?\*/|//[^\n]*', re.S)
# a file-scope `extern <type> <name>;` object declaration (not a function, not a
# definition with an initializer)
_EXTERN = re.compile(
    r'^\s*extern\s+(?P<decl>[^;{=]*?\b(?P<name>[A-Za-z_]\w*)\s*(?:\[[^\]]*\])*)\s*;',
    re.M)


# a declaration whose type the harness knows without the project's headers
_BASIC_DECL = re.compile(r"^(?:(?:const|volatile|static|unsigned|signed|short|long|char|int|float|"
                         r"double|_Bool|void|u?int(?:8|16|32|64|ptr)_t|size_t|ssize_t)\b\s*\**\s*)+"
                         r"[A-Za-z_]\w*\s*(?:\[[^\]]*\]\s*)*;$")


def closure_externs(closure_text):
    """Each file-scope extern OBJECT the closure declares, as (definition, name,
    is_array). closure.h declares them; the harness TU must define them or the
    link is undefined. Functions are left to the engine's stubs.

    The module may write such an object during the call (an error path that
    writes a log sink), so it is pre-existing state the
    harness has to register with vp_track, or the undo log cannot restore it and
    the run is HARNESS_UNSOUND. The caller emits both the definition and the
    vp_track.
    """
    if not closure_text:
        return []
    text = _COMMENTS.sub(" ", closure_text)
    out, seen = [], set()
    for m in _EXTERN.finditer(text):
        decl = " ".join(m.group("decl").split())
        name = m.group("name")
        # a function declaration has parentheses in the declarator; skip it
        if "(" in decl or name in seen:
            continue
        seen.add(name)
        # drop the `extern`; keep volatile/const/type and the declarator so the
        # definition matches (e.g. `volatile long vp_log_sink;`)
        out.append((decl + ";", name, bool(re.search(r"\[", decl))))
    return out


# --------------------------------------------------------------------------- #
# analyse(): derive the plan with the tool (slice + oracle) and the layout engine.
# --------------------------------------------------------------------------- #

def object_decide_len(raw, off, string):
    """How many of the object's bytes at `off` the symbolic input may cover.

    The object's end, except a C string stops at its carved NUL terminator, which stays
    concrete: a caller only ever produces a terminated
    tag, so the domain holds only terminated tags; making the terminator symbolic admits
    unterminated ones no caller makes and flips the verdict. The bytes before the
    terminator are the ones the scan rule says decide the access, so only those go symbolic.
    """
    avail = len(raw) - off
    if string:
        nul = raw.find(b"\0", off)
        if nul >= 0:
            avail = nul - off
    return avail


def object_decide_window(raw, base_off, n, string, tail):
    """(decide_off, decide_len): where the N symbolic bytes sit in the carved object.

    A scan over the object (Rule 1, "a scan over the object") runs to the carved
    terminator (a C string's NUL) or the object's end, and the bytes that decide whether it
    runs off are the N immediately before that boundary: decide_off = max(base_off,
    nul_off - N), the boundary and everything after it left concrete (object_decide_len
    already keeps the terminator concrete; this moves WHERE the window sits). The
    empty-string case (the terminator at base_off) clamps decide_off to base_off, so no byte
    is made symbolic. Otherwise (Rule 2, "bytes read from the object", and the left-side
    scan whose first byte decides) the window starts at base_off and spans object_decide_len,
    with N capping the copy. n is the engine's VP_N, the symbolic input's size.
    """
    avail = object_decide_len(raw, base_off, string)   # base_off .. terminator/end
    if tail:
        nul_off = base_off + avail
        decide_off = max(base_off, nul_off - max(0, int(n)))
        return decide_off, nul_off - decide_off
    return base_off, avail


def sink_at_end(carve, sl):
    """True when the slice's sink parameter points at or past the end of its carved object."""
    so = (sl.get("sink") or {}).get("origin") or {}
    a = carve.arg(so["index"]) if so.get("kind") == "param" and so.get("index") is not None else None
    return bool(a and a.get("kind") == "ptr" and a.get("to_region") in carve.regions
                and int(a.get("to_off") or 0) >= len(carve.region_bytes(a["to_region"])))


def window_hit(raw, region, base_off, n, string, tail, avoid=()):
    """True when a byte of the object's window is in `avoid` (a round found it all crashing)."""
    off, ln = object_decide_window(raw, base_off, n, string, tail)
    av = set(map(tuple, avoid or ()))
    return any((region, off + k) in av for k in range(min(ln, n)))


def window_avoiding(raw, region, base_off, n, string, tail, avoid=()):
    """object_decide_window, except that a window a previous round found crashing on every
    input (its bytes in `avoid`) gives way to the other end's: (decide_off, decide_len, tail)."""
    off, ln = object_decide_window(raw, base_off, n, string, tail)
    if window_hit(raw, region, base_off, n, string, tail, avoid):
        alt = object_decide_window(raw, base_off, n, string, not tail)
        if alt[1] and not window_hit(raw, region, base_off, n, string, not tail, avoid):
            return alt[0], alt[1], not tail
    return off, ln, tail


def _ensure_tool_on_path(tool_src=None):
    """Put the tool's modules (targetspec, slice, oracle, from_task) on sys.path.

    `tool_src` names a tool src/ tree when the generator runs standalone.
    Inside the tool, materialize.py already sits in contract_synthesis/, so vp_layout
    sets up the rest of the path."""
    if tool_src:
        for d in ("common", "contract_synthesis"):
            p = os.path.join(tool_src, d)
            if p not in sys.path:
                sys.path.insert(0, p)
        return
    here = os.path.dirname(os.path.abspath(__file__))
    common = os.path.join(os.path.dirname(here), "common")
    if os.path.isdir(common) and common not in sys.path:
        sys.path.insert(0, common)
    try:
        import vp_layout            # noqa: F401  adds SRC, contract_synthesis, common
    except ImportError:
        if here not in sys.path:
            sys.path.insert(0, here)


def local_extent(plan):
    """`plan` without a neighbouring block's extent where the engine's object stands for F's local
    (sink_local): that block is an ordinary region, and VP_S is the local's size."""
    if plan.get("sink_local") and (plan.get("extent") or {}).get("neighbour"):
        del plan["extent"]
    return plan


def _takes_local(target):
    """Whether F's module takes its sink object from vp_sink_local() (a local of F) or vp_sink_global()
    (an array at file scope F names)."""
    import from_task
    try:
        with open(from_task.module_path(target.directory)) as fh:
            lines = fh.read().split("\n")
        a, b, _ = from_task.function_by_name(lines, target.function)
    except (OSError, SystemExit):
        return False
    return any("vp_sink_local()" in ln or "vp_sink_local_push()" in ln or "vp_sink_global()" in ln
               for ln in lines[a - 1:b])


def carved_global(carve, name=None):
    """Whether the carve's target region is the reported global itself (NAME where given): the engine's object
    is then that region, filled with its bytes, also where the module takes it from vp_sink_global()."""
    cr = carve.d.get("crash") or {}
    got = (carve.regions.get(carve.target_region) or {}).get("global_name")
    return bool(got and cr.get("object_kind") == "global" and got == cr.get("object_name")
                and name in (None, got))


def stands_for_own(txt, origin, carve):
    """Whether the engine's object stands for an object of the module no carved region is: F's local the module
    takes from vp_sink_local(), or its global from vp_sink_global() where the carve does not hold that global.
    TXT is the module's IR, ORIGIN the sink's origin."""
    def by(kind, callee):
        return bool(re.search(r"@%s\b" % callee, txt)) and (origin.get("kind") == kind or (
            origin.get("kind") == "call" and origin.get("callee") == callee))
    return (by("local", "vp_sink_local") or by("local", "vp_sink_local_push")
            or (by("global", "vp_sink_global") and not carved_global(carve)))


def _global_refusal(target, name):
    """Why the module's own global NAME is not the engine's object (local_rewrite.rewrite_global), as a clause."""
    import local_rewrite
    try:
        local_rewrite.rewrite_global_versions(target.directory, name or "", write=False, only=())
    except local_rewrite.Refused as e:
        return f"; a global F names directly is M's object only where local_rewrite.py can take it, and it cannot: {e}"
    return "; the module does not take it from the engine (synthesize.take_global)"


class NoTarget(RuntimeError):
    """The carve does not say which object the faulting access reads (CARVE_NO_TARGET)."""


from symextent import ExtentTooLarge          # noqa: E402  (CARVE_EXTENT_TOO_LARGE)


def analyse(target_dir, carve: Carve, n_job, tool_src=None, work=None, avoid=()):
    """Compile F's module with the kept closure, run the tool's own slice and
    oracle, and compute the deciding location and the assume mechanically.

    Imports the tool (targetspec, slice, oracle, from_task); runs where it is on the
    path, i.e. inside the image. `n_job` is the job's N, the VP_N the engine passes.
    Returns (plan, env) for emit_harness().
    """
    tried = {}
    try:
        try:
            plan, env = _analyse(target_dir, carve, n_job, tool_src, work, avoid, tried=tried)
        except RuntimeError:
            if not tried.get("field_leaves"):
                raise
            # the leaves of a field of a local decide nothing, and the carve located the report's
            # object: that object is the input
            plan, env = _analyse(target_dir, carve, n_job, tool_src, work, avoid, field_input=True)
    except (NoTarget, ExtentTooLarge):
        raise
    except RuntimeError as e:
        # nothing placed, but the object's size expression reads bytes of its own: they are the input
        plan, env = extent_plan(carve, n_job, str(e), avoid), None
        if plan is None:
            raise
    need = fault_rz(carve)
    if need > int(plan.get("rz") or _vp_rz()):
        plan["rz"] = need
    adopt_sym_extent(carve, plan)
    if _LAST_LL.get("fn") == carve.d.get("function") and _LAST_LL.get("text"):
        pairs = [[p, k] for p, k in arg_pairs(_LAST_LL["text"], _LAST_LL["fn"])
                 if (carve.arg(p) or {}).get("kind") == "ptr" and (carve.arg(p) or {}).get("to_region") is not None
                 and (carve.arg(k) or {}).get("kind") == "int" and pair_holds(carve, p, k)]
        if pairs:
            plan["arg_pairs"] = pairs
        rules = ret_rules(carve, _LAST_LL["fn"], _LAST_LL.get("ssa") or "")
        if rules:
            plan["ret_rules"] = rules
        cur = cursor_rules(carve, _LAST_LL["fn"], _LAST_LL.get("ssa") or "")
        if cur:
            plan["cursor_rules"] = cur
        cnt = counter_rules(carve, _LAST_LL["fn"], _LAST_LL.get("ssa") or "", _LAST_LL.get("fault"))
        if cnt:
            plan["counter_rules"] = cnt
        ext = extent_rules(carve, _LAST_LL["fn"], _LAST_LL.get("ssa") or "", _LAST_LL.get("fault"))
        if ext:
            plan["extent_rules"] = ext
        aor = arg_offset_rules(carve, _LAST_LL["fn"], _LAST_LL.get("ssa") or "")
        if aor:
            plan["arg_offset_rules"] = aor
    with_pair_extent(carve, plan)
    return plan, env


_PAIRS = {}


def extent_fields(carve, parts, have=()):
    """[{"region", "off", "width", "max", "rule"}]: an aligned 8, 4 or 2 bytes the input stands for whose captured value is
    the measured extent of an object it describes, the target object or the object a pointer word of its region points
    to: it stays at most that extent, as a count beside its array does (count_bounds; extend.extent_bound in phase 2).
    Fields `have` already bounds are left out."""
    tr, size = carve.target_region, object_size(carve)
    offs = {}
    for p_ in parts or []:
        if p_.get("kind") == "region" and p_.get("region") in carve.regions:
            offs.setdefault(int(p_["region"]), set()).add(int(p_["off"]))
    out = []
    for rid, got in offs.items():
        raw = carve.region_bytes(rid)
        exts = {size} | {(size if int(q["to_region"]) == tr else int(carve.regions[int(q["to_region"])]["size"]))
                         - int(q.get("to_off") or 0)
                         for q in carve.regions[rid].get("pointers") or [] if int(q["to_region"]) in carve.regions}
        done = set()
        for o in sorted(got):
            for w in (8, 4, 2):
                if o in done or o % w or o + w > len(raw) or not all(o + j in got for j in range(w)):
                    continue
                v = int.from_bytes(raw[o:o + w], "little")
                if v > 1 and v in exts and not any(int(h["region"]) == rid and int(h["off"]) == o for h in have):
                    out.append({"region": rid, "off": o, "width": w, "max": v, "rule": "length"})
                    done |= {o + j for j in range(w)}
                    break
    return out


def extent_pairs(carve, parts):
    """[(P, K)]: an integer parameter K the input stands for whose captured value is the measured extent of the object
    pointer parameter P points into, from P on. That is the carve's evidence that K is the object's length, so K stays
    at most it (vp_pair_bound), also where F only compares offsets against it
    and arg_pairs never sees the pair."""
    out = []
    for k in sorted({int(p_["index"]) for p_ in parts or [] if p_.get("kind") == "arg"}):
        a = carve.arg(k) or {}
        if a.get("kind") != "int" or a.get("value") is None:
            continue
        for p in carve.d.get("args") or []:
            if p.get("kind") != "ptr" or p.get("index") == k or p.get("to_region") is None:
                continue
            r2 = int(p["to_region"])
            if r2 not in carve.regions:
                continue
            size = object_size(carve) if r2 == carve.target_region else int(carve.regions[r2]["size"])
            if 0 < size - int(p.get("to_off") or 0) == int(a["value"]):
                out.append((int(p["index"]), k))
                break
    return out


def pair_holds(carve, p, k):
    """Whether the PoC run's own values keep vp_pair_bound(vp_aP, vp_aK): K's captured value is at most what is left of
    the object P points into, from P on. A pair they break is no length beside its pointer, and its locked bound would
    exclude the PoC. The object is the one vp_object_end finds in the harness: the engine's
    object, else the tracked allocation of P's region or of the region the PoC run holds it in. Where the
    carve does not hold P's object, nothing refutes the pair."""
    a, b = carve.arg(p) or {}, carve.arg(k) or {}
    if a.get("to_region") is None or b.get("value") is None or int(a["to_region"]) not in carve.regions:
        return True
    r2, off = int(a["to_region"]), int(a.get("to_off") or 0)
    if r2 == carve.target_region:
        size = object_size(carve)
    else:
        held = held_regions(carve, set(carve.regions) - {carve.target_region})
        while r2 in held:
            r2, d = held[r2]
            off += d
        size = region_alloc_size(carve.regions[r2])
    return int(_int_literal(b["value"])) <= size - off


def locked_pairs(carve, plan, parts, n):
    """[(P, K)] the harness locks with vp_pair_bound: the plan's arg_pairs and the carve's extent_pairs among F's n
    parameters, each one the PoC run's own values keep (pair_holds)."""
    pairs = [(int(p), int(k)) for p, k in plan.get("arg_pairs") or [] if 0 <= int(p) < n and 0 <= int(k) < n]
    pairs += [pk for pk in extent_pairs(carve, parts) if pk not in pairs and pk[0] < n and pk[1] < n]
    ie = input_extent(carve)
    if ie and (int(ie["ptr"]), int(ie["arg"])) not in pairs and max(int(ie["ptr"]), int(ie["arg"])) < n:
        pairs.append((int(ie["ptr"]), int(ie["arg"])))       # the input buffer and its length
    return [pk for pk in pairs if pair_holds(carve, *pk)]


def arg_pairs(ll_text, fn):
    """[(P, K)]: F's integer parameter K is the length of the object its pointer parameter P points into, where F
    passes them to one call with P's value the nearest pointer argument before K's (memchr(data, '<', length);
    mrb_memsearch_qs(x0, m, y0, n): n is y0's, m is x0's), or indexes P by K, or takes from K the distance a
    pointer into P's object has from P (distance_pairs). Values carried through the argument slots, loads,
    casts and, for a pointer, the address arithmetic on it, at -O0."""
    key = (hash(ll_text), fn)
    if key in _PAIRS:
        return _PAIRS[key]
    import slice as vp_slice
    try:
        params, lines, _t = vp_slice._function(vp_slice.ssa_form(ll_text), fn)
    except Exception:
        return []
    lines = [_DBGRX.sub("", ln).strip() for ln in lines]

    def derived(v0, pointer):
        d, slots = {v0}, set()
        for _ in range(8):
            n0 = len(d) + len(slots)
            for ln in lines:
                m = re.match(r"store (?:volatile )?[^,]+ (%[\w.$-]+), [^,]+ (%[\w.$-]+)", ln)
                if m and m.group(1) in d:
                    slots.add(m.group(2))
                m = re.match(r"(%[\w.$-]+) = load (?:volatile )?[^,]+, [^,]+ (%[\w.$-]+)", ln)
                if m and m.group(2) in slots:
                    d.add(m.group(1))
                m = re.match(r"(%[\w.$-]+) = (?:sext|zext|trunc|bitcast|ptrtoint|inttoptr|addrspacecast) \S+ "
                             r"(%[\w.$-]+) to", ln)
                if m and m.group(2) in d:
                    d.add(m.group(1))
                m = re.match(r"(%[\w.$-]+) = getelementptr (?:inbounds )?[^,]+, \S+ (%[\w.$-]+)", ln)
                if pointer and m and m.group(2) in d:
                    d.add(m.group(1))
            if len(d) + len(slots) == n0:
                break
        return d
    ptr_of = {i: derived(p, True) for i, p in enumerate(params)}
    int_of = {i: derived(p, False) for i, p in enumerate(params)}
    out = set()
    for ln in lines:
        m = re.search(r"\bcall [^@]*@[\w.$\"]+\((.*)\)\s*(?:#\d+)?$", ln)
        if m:
            args = vp_slice._split_top(m.group(1))
            for j, a in enumerate(args):
                v = a.split()[-1] if a.split() else ""
                if not re.match(r"i\d+\s", a.strip()):
                    continue                                   # a length is an integer argument
                for k, dk in int_of.items():
                    if v not in dk:
                        continue
                    for i in range(j - 1, -1, -1):
                        ty = args[i].split()[0] if args[i].split() else ""
                        if not (ty.endswith("*") or ty == "ptr"):
                            continue
                        vi = args[i].split()[-1]
                        hit = [p for p, dp in ptr_of.items() if vi in dp and p != k]
                        if hit:
                            out.add((hit[0], k))
                        break
        m = re.match(r"%[\w.$-]+ = getelementptr (?:inbounds )?[^,]+, \S+ (%[\w.$-]+), (.*)$", ln)
        if m:
            idx = set(re.findall(r"%[\w.$-]+", m.group(2)))
            for p, dp in ptr_of.items():
                if m.group(1) in dp:
                    out |= {(p, k) for k, dk in int_of.items() if k != p and idx & dk}
    out |= distance_pairs(lines, params, _t)
    _PAIRS[key] = sorted(out)
    return _PAIRS[key]


def _carried(lines, v0, gep=False, arith=False):
    """The values that carry v0 through slots, casts and a phi every incoming value of which carries it; with
    `gep` a pointer's address arithmetic too, with `arith` an integer plus or minus a constant."""
    val, banned = r"(%[\w.$-]+)", set()
    while True:
        d, slots, phis = {v0}, set(), {}
        for _ in range(16):
            n0 = len(d) + len(slots)
            for ln in lines:
                m = re.match(r"store (?:volatile )?[^,]+ %s, [^,]+ %s" % (val, val), ln)
                if m and m.group(1) in d:
                    slots.add(m.group(2))
                m = re.match(r"%s = load (?:volatile )?[^,]+, [^,]+ %s" % (val, val), ln)
                if m and m.group(2) in slots:
                    d.add(m.group(1))
                m = re.match(r"%s = (?:sext|zext|trunc|bitcast|ptrtoint|inttoptr|addrspacecast) \S+ %s to"
                             % (val, val), ln)
                if m and m.group(2) in d:
                    d.add(m.group(1))
                m = re.match(r"%s = getelementptr (?:inbounds )?[^,]+, \S+ %s" % (val, val), ln)
                if gep and m and m.group(2) in d:
                    d.add(m.group(1))
                m = re.match(r"%s = (?:add|sub)(?: nsw| nuw)* i\d+ %s, -?\d+$" % (val, val), ln)
                if arith and m and m.group(2) in d:
                    d.add(m.group(1))
                m = re.match(r"%s = phi " % val, ln)
                if m and m.group(1) not in banned:
                    phis[m.group(1)] = re.findall(r"\[ ([^,\]]+), %[\w.$-]+ \]", ln)
                    if any(x in d for x in phis[m.group(1)]):
                        d.add(m.group(1))
            if len(d) + len(slots) == n0:
                break
        bad = {p for p, inc in phis.items() if p in d and any(x not in d for x in inc)}
        if not bad:
            return d
        banned |= bad


def distance_pairs(lines, params, types):
    """{(P, K)}: F takes from its integer parameter K, less or plus a constant, the distance a pointer into P's
    object has from P, so K counts what P's object holds (buf_remaining = buf_size - 1;
    buf_remaining -= (s - buf))."""
    subs = [m.groups() for m in (re.match(r"(%[\w.$-]+) = sub(?: nsw| nuw)* i\d+ (%[\w.$-]+), (%[\w.$-]+)$", ln)
                                 for ln in lines) if m]
    dist = {}
    for p, t in enumerate(types):
        if not subs or not (t.endswith("*") or t == "ptr"):
            continue
        into, base = _carried(lines, params[p], gep=True), _carried(lines, params[p])
        for v, a, b in subs:
            if a in into and b in base:
                for x in _carried(lines, v):
                    dist.setdefault(x, p)
    out = set()
    for k, t in enumerate(types):
        if dist and re.fullmatch(r"i\d+", t):
            dk = _carried(lines, params[k], arith=True)
            out |= {(dist[b], k) for _v, a, b in subs if a in dk and b in dist}
    return out


def cursor_rule_applies(why):
    """Whether the leaves plan's reason admits the cursor bound (leaves_plan): the access has no dynamic index of its
    own, or reaches its base through one. The bound is the
    object's size, one past its end included, so it excludes no violating input."""
    return why.startswith("the faulting access has 0 dynamic") or "is reached through a dynamic index" in why


def target_sym_extent(carve):
    """The target region's size expression (carve.json sym_extent; for an older carve, the
    string-block rule applied here), or None."""
    import symextent
    r = carve.regions.get(carve.target_region)
    if r is None:
        return None
    if r.get("sym_extent"):
        return r["sym_extent"]
    se = symextent.string_block(r, carve.region_bytes(carve.target_region))
    if se:
        r["sym_extent"] = se
    return se


def extent_plan(carve, n_job, why, avoid=()):
    """The plan over the target's size expression where the access's own analysis placed
    nothing: a strlen term's string is the input (N symbolic bytes, a NUL after them, so every
    length 0..N is in the domain), a leaf term's low N bytes otherwise. None without one, and None for a
    read-only object (a string literal, const data), whose size no run changes."""
    if (carve.regions.get(carve.target_region) or {}).get("read_only"):
        return None
    se = target_sym_extent(carve)
    if not se or not se.get("terms"):
        return None
    t = se["terms"][0]
    n = int(n_job)
    if any((t["region"], int(t["off"]) + k) in set(map(tuple, avoid)) for k in range(n)):
        return None
    raw = carve.region_bytes(t["region"]) if t["region"] in carve.regions else b""
    plan = {"layout": "OWN", "n": n, "assume": None, "oracle": {}, "rz": _vp_rz(),
            "decide_region": t["region"], "decide_off": int(t["off"])}
    if t["kind"] == "strlen":
        plan["decide_len"] = n
        plan["terminate_at"] = int(t["off"]) + n
        plan["reason"] = ("object size expression: %d symbolic byte(s) of the string at region %d offset %d, "
                          "a NUL after them; the object's extent is its length + %d (%s)"
                          % (n, t["region"], int(t["off"]), int(se.get("add") or 0), why[:120]))
    else:
        plan["decide_len"] = min(n, int(t["width"]))
        plan["reason"] = ("object size expression: %d symbolic byte(s) of the integer at region %d offset %d "
                          "(%s)" % (plan["decide_len"], t["region"], int(t["off"]), why[:120]))
    plan["poc"] = list(raw[int(t["off"]):int(t["off"]) + plan["decide_len"]].ljust(plan["decide_len"], b"\0"))
    return plan


def adopt_sym_extent(carve, plan):
    """plan["sym_extent"] (with its cap) and the engine's object sized at the cap, where the
    target's size expression reads an input byte; else the plan is left as it is (the object
    keeps its fixed PoC-run size)."""
    import symextent
    se = target_sym_extent(carve)
    if not se:
        return plan
    ins = input_bytes(carve, plan)
    if plan.get("terminate_at") is not None and plan.get("decide_region") is not None:
        # the concrete NUL after the input is part of the scanned string
        ins = ins + [(plan["decide_region"], int(plan["terminate_at"]), 0)]
    if not symextent.overlaps(se, ins):
        return plan
    symextent.check_size(se)
    region_bytes = (lambda rid: carve.region_bytes(rid) if rid in carve.regions else b"")
    se = dict(se, cap=symextent.cap_for(se, ins, region_bytes))
    plan["sym_extent"] = se
    plan["rz"] = int(plan.get("rz") or _vp_rz())
    plan["extent"] = dict(plan.get("extent") or {}, object_size=int(se["cap"]), sym_extent=True,
                          sym_site=se.get("site"))
    plan["reason"] = (plan.get("reason") or "") + ("; the object's extent is symbolic: %s (cap %d bytes)"
                                                   % (se.get("site"), int(se["cap"])))
    return plan


def fault_rz(carve):
    """The redzone that holds the PoC's faulting address beside the target object, where the
    fault lies off it by more than VP_RZ, up to
    VP_RZ_MAX; else 0. The gate and the sanitizer see an access only within the redzone."""
    fa = int((carve.d.get("faulting") or {}).get("fault_addr") or 0)
    r = carve.regions.get(carve.target_region)
    if not fa or r is None or carve.d.get("split"):
        return 0
    base, size = int(r["base_addr"]), object_size(carve)
    # the faulting address itself (its first byte): a wide access starting in the redzone is seen
    need = base - fa if fa < base else (fa + 1 - (base + size) if fa >= base + size else 0)
    need = (need + 7) // 8 * 8
    return need if _vp_rz() < need <= _rz_max() else 0


_LAST_LL = {}            # F's module as _analyse compiled it last, for analyse's argument pairs


def _analyse(target_dir, carve, n_job, tool_src=None, work=None, avoid=(), field_input=False,
             tried=None):
    """analyse; `field_input` takes an object reached through a field of a local as the
    input, and `tried` records that its leaves were tried first."""
    import subprocess, tempfile
    _ensure_tool_on_path(tool_src)
    import targetspec                                    # noqa: E402
    tgt = targetspec.TARGETS[carve.d["target"]]
    if carve.target_region not in carve.regions and _takes_local(tgt):
        # the object is a local of F the module takes from vp_sink_local(): F fills it itself
        carve.d["crash"]["object_size"] = (carve.d["crash"].get("object_size")
                                           or ((tgt.report or {}).get("object") or {}).get("size"))
    elif carve.target_region not in carve.regions and not (carve.d.get("split") or {}).get("size"):
        cr = carve.d["crash"]
        if cr.get("object_kind"):
            # M's object is the report's; no other object stands in for it
            raise NoTarget("the report's object, the %s %s (%s bytes), is in no carved region%s"
                           % (cr["object_kind"], "'%s'" % cr["object_name"] if cr.get("object_name") else "block",
                              cr.get("object_size"), _global_refusal(tgt, cr.get("object_name"))
                              if cr["object_kind"] == "global" else ""))
        raise NoTarget("the carve names no target region: the report sizes no object (%s) and "
                       "no criteria rule carved the faulting access's object"
                       % (cr.get("kind") or "no report"))
    _ensure_tool_on_path(tool_src)
    import targetspec            # noqa: E402
    import slice as vp_slice     # noqa: E402
    import oracle                # noqa: E402
    import from_task             # noqa: E402

    name = carve.d["target"]
    target = targetspec.TARGETS[name]
    fn = target.function
    global POC_SOURCE
    POC_SOURCE = (target, carve, n_job)
    report = dict(target.report or {}, function=fn)
    frame = report.get("frame") or []
    fault_line = frame[3] if len(frame) > 3 else carve.d["crash"]["line"]
    is_write = bool(carve.d["crash"].get("write"))

    work = work or tempfile.mkdtemp(prefix="vp_mat_")
    os.makedirs(work, exist_ok=True)
    ll = os.path.join(work, "vul.ll")
    import vp_layout as L
    r = subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-Wno-everything",
                        *target.cflags, f"-I{L.klee_include()}", target.path(target.vulnerable), "-o", ll],
                       capture_output=True, text=True)
    if r.returncode:
        first = next((l for l in r.stderr.splitlines() if ": error:" in l), r.stderr[-200:])
        raise RuntimeError("the module did not compile with the kept closure: " + first[:200])
    txt = open(ll).read()
    _LAST_LL.update(fn=fn, text=txt, ssa="", fault=None)

    crash = target.path(os.path.join("task", "crash.txt"))
    if os.path.exists(crash):
        rtext = open(crash, errors="replace").read()
        import local_rewrite
        col = local_rewrite.module_column(target.path(target.vulnerable), fault_line,
                                          vp_slice.report_column(rtext, fn, fault_line))
        fault_line = vp_slice.at(fault_line, col, vp_slice.report_size(rtext))
    names = [n[2:] if n.startswith("a_") else n for _, n in target.params]
    sl = vp_slice.analyse(txt, fn, fault_line, is_write, names)
    if sl is None:
        raise RuntimeError("the slice did not find the reported access at line %s" % fault_line)
    env = oracle.environment(report, sl, [t for t, _ in target.params])

    ssa = vp_slice.ssa_form(txt)
    _LAST_LL["ssa"] = ssa
    _LAST_LL["fault"] = (fault_line, is_write)
    lay = Layout(parse_structs(ssa))
    params_ssa, lines, _types = vp_slice._function(ssa, fn)
    defs = defs_of(lines)
    pset = set(params_ssa)

    dom = env["domain"]
    sink_is_input = (dom.get("sink_is_input") is True)
    if sink_is_input and sink_at_end(carve, sl):
        # no byte of the object lies ahead of the sink pointer: where it points
        # decides, a leaf of the access's address
        sink_is_input = False
    tr = carve.target_region
    size = object_size(carve)
    plan = {"layout": "OWN", "n": int(n_job), "assume": None,
            "oracle": {"status": dom.get("status"), "n": dom.get("n"), "rule": dom.get("rule"),
                       "reason": dom.get("reason")}}
    if sink_is_input and (carve.regions.get(tr) or {}).get("read_only"):
        # a read-only object (a string literal, const data): the program never changes its bytes, so they keep the
        # PoC's even where they decide the access; the leaves of the access decide instead
        sink_is_input = False
        plan["read_only"] = [tr]
    # the carved integers that size an allocation in F: the engine concretizes such a size, so
    # the probe never takes their bytes (CarveProposer.probed)
    try:
        plan["alloc_sized"] = sorted([lf[1], lf[2], lf[3]] for lf in _alloc_size_leaves(
            _functions(ssa), lay, carve, fn) if lf[0] == "load" and lf[1] in carve.regions)
    except Exception:
        plan["alloc_sized"] = []
    if carve.d.get("split"):
        plan["extent"] = extent_record(carve)
    elif carve.d["crash"].get("reported_object"):
        # the report named a neighbouring allocation, the access's own object is the sink
        # object (capture.build_carve_json); its size is VP_S for every phase (carve_plan.json)
        plan["extent"] = {"object_size": size, "neighbour": True,
                          "object_size_reported": carve.d["crash"]["reported_object"].get("size")}
    # the module's external objects' sizes, for closure externs of a project-only type
    plan["global_bytes"] = {}
    for m in re.finditer(r"^@([\w.$-]+) = external (?:dso_local )?global (.+?)(?:, align \d+)?$", ssa, re.M):
        try:
            sz = lay.size_align(m.group(2).strip())[0]
        except Exception:
            continue
        if sz:
            plan["global_bytes"][m.group(1)] = int(sz)
    # the reported object is F's own local, which the rewritten module takes from the engine
    # (vp_sink_local): no carved region is it
    so = (env.get("sink") or {}).get("origin") or (sl.get("sink") or {}).get("origin") or {}
    if stands_for_own(txt, so, carve):
        plan["sink_local"] = True
        plan["reads_through"] = list((env.get("access") or {}).get("reads_through") or [])
        # the local's size, as the report gives it (the carved target region is another object)
        ls_ = ((env.get("sink") or {}).get("size")
               or ((target.report or {}).get("object") or {}).get("size"))
        if ls_:
            plan["local_size"] = int(ls_)
        local_extent(plan)

    def reported_object():
        """(region, offset, the argument into it) of the report's object as the carve located
        it (its allocation is the report's size), for an origin the slice did not follow to an
        argument; None where the carve did not."""
        rsz = carve.d["crash"].get("object_size")
        r = carve.regions.get(tr) or {}
        if not rsz or int(r.get("alloc_size") or -1) != int(rsz):
            return None
        k = next((a["index"] for a in carve.d.get("args") or []
                  if a.get("kind") == "ptr" and a.get("to_region") == tr), None)
        return tr, 0, k

    so = (sl.get("sink") or {}).get("origin") or {}
    if (sink_is_input and not field_input and so.get("kind") == "field"
            and (so.get("of") or {}).get("index") is None):
        # a field of a local, not of a parameter:
        # the leaves of the access follow the slot to the argument
        sink_is_input = False
        if tried is not None and reported_object():
            tried["field_leaves"] = True

    past_end = False
    if sink_is_input:
        # object-is-input: the object's own bytes are the input. base_off is the object's
        # base within its region, where the sink argument points in the carve (the slice
        # names which parameter the sink is). Which bytes decide the access is the rule's.
        origin = sl["sink"]["origin"]
        if origin.get("kind") == "field":
            # the object hangs off a field of an argument (`(x->p)[i]`): its base is
            # where the faulting access's own base pointer points in the carved state
            pidx = (origin.get("of") or {}).get("index")
            acc = vp_slice.crash_access(lines, vp_slice._line_of(
                lines, {m.group(1): int(m.group(2)) for m in vp_slice.DBG_LINE.finditer(ssa)}),
                fault_line, is_write, vp_slice.cols_of(lines, ssa))
            if (acc is None or pidx is None) and reported_object():
                region, base_off, pidx = reported_object()
            elif acc is None or pidx is None:
                raise RuntimeError("object-is-input through a field, but the faulting access "
                                   "was not found")
            else:
                fbase = base_offset(defs, lay, acc[2], pset)[0]
                region, base_off = eval_location(defs, lay, fbase, params_ssa, carve)
        elif origin.get("kind") != "param" and reported_object():
            region, base_off, pidx = reported_object()
        elif origin.get("kind") != "param":
            raise RuntimeError("object-is-input, but the origin is not a parameter: %r" % origin)
        else:
            pidx = origin["index"]
            a = carve.arg(pidx)
            if a is None or a.get("kind") != "ptr":
                raise RuntimeError("argument %d (the sink pointer) is not a carved pointer" % pidx)
            region, base_off = a["to_region"], int(a.get("to_off", 0))
        raw = carve.region_bytes(region)
        # a sink pointer at or past the object's end reads no
        # byte of the object before the fault, so the leaves of its address decide instead
        past_end = base_off >= len(raw)
    if sink_is_input and not past_end:
        string = pidx is not None and from_task.is_string(target.params, pidx,
                                                          from_task.pick_length(target.params, pidx))
        # Rule 1 ("a scan over the object") walks the object to the carved terminator, so for
        # a right-side overflow the deciding bytes are the N immediately before it, not at
        # offset 0; the left-side scan (whose first byte makes it return zero) and Rule 2
        # ("bytes read from the object") decide at the base. Keyed off the oracle's rule
        # (index is a loop or a scan) and the crash side, not the target's name.
        side = (carve.d["crash"].get("side") or "").lower()
        scans = bool(sl["sink"]["index_loop"]) or oracle._scan_on_index(sl) is not None
        tail = scans and side != "left"
        if window_hit(raw, region, base_off, int(n_job), string, tail, avoid):
            # every input of the object's window crashed: the leaves of the access's address and
            # length, where they are loads
            acc = vp_slice.crash_access(lines, vp_slice._line_of(
                lines, {m.group(1): int(m.group(2)) for m in vp_slice.DBG_LINE.finditer(ssa)}),
                fault_line, is_write, vp_slice.cols_of(lines, ssa))
            if acc is not None:
                try:
                    lp = leaves_plan(dict(plan), carve, ssa, lay, fn, params_ssa, _types, defs, acc,
                                     _type_bytes(acc[3], lay), int(n_job),
                                     "every input of the object's window crashed", avoid)
                    # a value read from the object, not only where an argument points: moving
                    # a pointer the caller bounds by a length it passes is not a caller's state
                    if any(lf[0] in ("load", "arg", "ret") for lf in lp.get("leaves") or []):
                        return lp, env
                except RuntimeError:
                    pass
        decide_off, decide_len, tail = window_avoiding(raw, region, base_off, int(n_job), string,
                                                       tail, avoid)
        nul = raw.find(b"\0", base_off) if string else -1
        boundary = "the carved terminator" if nul >= 0 else "its end"
        # The PoC's string is empty: the window would hold no byte and the domain only the
        # PoC. The N bytes at the base go symbolic with a concrete terminator after them, so
        # the domain is every terminated string of up to N bytes, the empty one included.
        empty = string and nul == base_off and decide_len == 0 and len(raw) - base_off > int(n_job)
        if empty:
            decide_len = int(n_job)
            plan["terminate_at"] = base_off + decide_len
        plan.update(decide_region=region, decide_off=decide_off, decide_len=decide_len)
        # A scan reads to the carved terminator, so the state the caller produced is a
        # string of this length. The deciding bytes vary which character sits before the
        # terminator, not whether the string is shorter: an interior terminator would be a
        # different, shorter caller state (a different carve), not a value of this one. So
        # for a terminated-string scan the deciding bytes exclude the terminator value,
        # which the engine lists as excluded inputs like any assume.
        if tail and string and nul >= 0 and decide_len > 0 and not empty:
            plan["scan_nonzero"] = True
        if empty:
            plan["reason"] = ("object-is-input: the PoC's string is empty; %d symbolic byte(s) at offset "
                              "%d, a terminator at %d" % (decide_len, decide_off, plan["terminate_at"]))
        elif decide_off > base_off:
            plan["reason"] = ("object-is-input (scan over the object): %d symbolic byte(s) at offset %d, "
                              "the deciding bytes before %s (object base %d), none the terminator"
                              % (plan["n"], decide_off, boundary, base_off))
        else:
            plan["reason"] = ("object-is-input: %d symbolic byte(s) at offset %d of the carved object "
                              "(at most %d before %s)"
                              % (plan["n"], decide_off, decide_len, boundary))
        if decide_len < plan["n"]:
            plan["finding"] = ("N=%d exceeds the %d byte(s) F reads there; the rest of the input "
                               "is never read" % (plan["n"], decide_len))
        return plan, env

    # index rule: where F reads the deciding index, and the array the access steps.
    acc = vp_slice.crash_access(lines, vp_slice._line_of(
        lines, {m.group(1): int(m.group(2)) for m in vp_slice.DBG_LINE.finditer(ssa)}),
        fault_line, is_write, vp_slice.cols_of(lines, ssa))
    if acc is None:
        raise RuntimeError("the slice found no crash access to walk for the index")
    _i, _kind, fault_ptr, acc_type = acc
    acc_width = _type_bytes(acc_type, lay)
    fbase, foff, fdyn, fdyn_ty = base_offset(defs, lay, fault_ptr, pset)

    def by_leaves(why):
        # Not one loaded index over the target array: the deciding bytes are the integer
        # leaves of the access's address (and length), and the domain is bounded at the access.
        return leaves_plan(plan, carve, ssa, lay, fn, params_ssa, _types, defs, acc, acc_width,
                           int(n_job), why, avoid), env
    if len(fdyn) != 1:
        return by_leaves("the faulting access has %d dynamic indices" % len(fdyn))
    stride = lay._round(*lay.size_align(fdyn_ty[0]))
    field_off = foff                                   # constant offset within the element

    # the index: a load (through integer casts) from a place in the carve
    idx_ssa = _through_int_casts(defs, fdyn[0])
    m = re.match(r'load (?:volatile )?(\S+), \S+\*? (%[\w.$-]+|@[\w.$-]+)', _rhs(defs, idx_ssa))
    if not m:
        return by_leaves("the index %s is not a load" % idx_ssa)
    idx_width = _type_bytes(m.group(1), lay)
    try:
        idx_region, idx_off = eval_location(defs, lay, m.group(2), params_ssa, carve)
        obj_region, base_off = eval_location(defs, lay, fbase, params_ssa, carve)
    except RuntimeError as e:
        return by_leaves(str(e))
    if obj_region != tr:
        return by_leaves("the array the access indexes is in region %d, not the target region %d"
                         % (obj_region, tr))
    if (carve.regions.get(idx_region) or {}).get("read_only"):
        return by_leaves("the index is read-only data (region %d), whose bytes keep the PoC's" % idx_region)
    if any((idx_region, idx_off + k) in set(map(tuple, avoid)) for k in range(idx_width)):
        return by_leaves("every input of the index's bytes crashes (DOMAIN_ALL_CRASHING)")
    plan.update(decide_region=idx_region, decide_off=idx_off, decide_len=idx_width)
    rz = _vp_rz()
    plan["index"] = {"region": idx_region, "off": idx_off, "width": idx_width,
                     "carved_value": int.from_bytes(
                         carve.region_bytes(idx_region)[idx_off:idx_off + idx_width], "little"),
                     "array_base_off": base_off, "stride": stride, "field_off": field_off,
                     "access_width": acc_width}
    # The domain holds every value of the index's symbolic bytes. An access based on the
    # object that leaves it fails the assertion M at run time, so nothing bounds the index.
    plan["rz"] = rz
    plan["reason"] = ("index: %d symbolic byte(s) at region %d offset %d (an i%d field); array "
                      "at object offset %d, stride %d, field %d"
                      % (plan["n"], idx_region, idx_off, 8 * idx_width, base_off, stride, field_off))
    # The PoC is the PoC run's own index, as the capture recorded it.
    plan["poc"] = list(carve.region_bytes(idx_region)[idx_off:idx_off + min(int(plan["n"]), idx_width)])
    # For speed only: one path per index whose access stays in the object, each reading it at a
    # concrete offset; every other value stays symbolic on one path, which fails M.
    i0, _past = _first_past(base_off, stride, field_off, acc_width, size)
    if 0 < i0 <= _split_max():
        plan["split_index"] = {"idx_region": idx_region, "idx_off": idx_off,
                               "idx_width": idx_width, "last": i0 - 1}
        plan["reason"] += "; paths split on indices 0..%d" % (i0 - 1)
    if plan.get("extent") and (carve.d.get("split") or {}).get("by") == "report":
        plan["reason"] += ("; the object is the report's %d byte(s) at offset %d of the %d-byte carved span"
                           % (size, plan["extent"]["off"], plan["extent"]["region_size"]))
    elif plan.get("extent") and carve.d.get("split"):
        plan["reason"] += ("; the object is the program allocator's %d bytes at block offset %d, "
                           "not the %d-byte block" % (size, plan["extent"]["off"],
                                                      plan["extent"]["object_size_reported"]))
    return plan, env


# --------------------------------------------------------------------------- #
# Leaves: the deciding bytes of an access that is not one loaded index over the array.
# --------------------------------------------------------------------------- #

_DBGRX = re.compile(r',?\s*!dbg ![0-9]+')
_LOADRX = re.compile(r'^load (?:volatile )?([^,]+), \S+\*? (%[\w.$-]+|@[\w.$-]+)')
_CALLRX = re.compile(r'^(?:tail )?call (?:\w+ )*?([^@(]+?)\s*(?:\([^@]*\))?\s*@([\w.$-]+)\((.*)\)')
# How deep a same-file callee is followed for the value it returns.
LEAF_CALL_DEPTH = 4


def _int_bytes(ty):
    m = re.fullmatch(r'i(\d+)', (ty or "").strip())
    return max(1, int(m.group(1)) // 8) if m else None


def _functions(ssa):
    """name -> (params, body lines, types, defs) of every function the module defines."""
    import slice as vp_slice
    out = {}
    for m in vp_slice.DEFINE.finditer(ssa):
        params, lines, types = vp_slice._function(ssa, m.group(1))
        if lines is not None:
            out[m.group(1)] = (params, lines, types, defs_of(lines))
    return out


def _resolve_from(carve, r, o, hops, term_off):
    """(region, off) at the end of a hop chain started at (r, o) in the carve."""
    for hop in hops:
        loc = o + int(hop["off"])
        w = carve.pointer_at(r, loc)
        if w is None:
            raise RuntimeError("the word at region %s offset %d is not a carved pointer" % (r, loc))
        r, o = int(w["to_region"]), int(w["to_off"])
    return r, o + int(term_off)


class LocalSlot(RuntimeError):
    """A pointer into a local of function `fn` (an alloca), which the carve does not hold."""
    def __init__(self, fn, frame, slot, off):
        RuntimeError.__init__(self, "%s points into a local (%s)" % (slot, fn))
        self.fn, self.frame, self.slot, self.off = fn, frame, slot, off


def _phi_in(rhs):
    return [_VAR.findall(e)[0] for e in re.findall(r"\[\s*([^,\]]+),", rhs) if _VAR.findall(e)]


def _out_blocks(carve, lines, slot):
    """Where the heap blocks F's recorded calls wrote into local `slot` (passed as an argument)
    are: a carved region (the reported object, say) or a block of the carve, as (region, 0)."""
    import slice as vp_slice
    out = []
    recs = (carve.d.get("calls") or {}).get("records") or {}
    for ln in lines:
        cl = _CALLRX.match(re.sub(r"^%[\w.$-]+ = ", "", _DBGRX.sub("", ln.strip())))
        if not cl:
            continue
        args = [vp_slice._value(a) for a in vp_slice._split_top(cl.group(3))]
        for k, a in enumerate(args):
            if a != slot:
                continue
            for r in recs.get(cl.group(2)) or []:
                for b in r.get("blocks") or []:
                    if int(b["arg"]) != k or int(b["off"]) != 0:
                        continue
                    at = _region_at(carve, _wb_addr(r, b))
                    bid = "rr:%s:%d:%d:0" % (cl.group(2), int(r["seq"]), k)
                    if at:
                        out.append(at)
                    elif bid in carve.blocks:
                        out.append((bid, 0))
    return out


_OPEN_SLOTS = set()   # the locals _locate_walk is locating, as (function, slot, frame)


def _locate_walk(fns, lay, carve, fn, ptr, frame, depth=0):
    """_locate past what a carve rule names: a pointer F got from a recorded call (its result
    or a block it wrote through an out-parameter), one kept in a local slot (the values stored
    there, but for those computed from the slot), and a pointer walked in a loop (a phi), located where the walk starts: the lowest
    place its incoming values not computed from the phi itself reach in one object. A pointer
    into a local raises LocalSlot."""
    import carvecrit
    if depth > 16:
        raise RuntimeError("pointer chain deeper than 16")
    params, lines, _t, defs = fns[fn]
    base, off, dyn, _dt = base_offset(defs, lay, ptr, set(params))
    if dyn:
        raise RuntimeError("%s is reached through a dynamic index (%s)" % (ptr, dyn[0]))
    rhs = _rhs(defs, base)
    if base in params:
        if frame is None:
            a = carve.arg(params.index(base)) or {}
            if a.get("kind") != "ptr" or a.get("to_region") is None:
                raise RuntimeError("argument %d is not a carved pointer" % params.index(base))
            return a["to_region"], int(a.get("to_off") or 0) + off
        caller, args, cframe = frame
        r, o = _locate(fns, lay, carve, caller, args[params.index(base)], cframe, depth + 1)
        return r, o + off
    if rhs.startswith("alloca "):
        raise LocalSlot(fn, frame, base, off)
    m = _LOADRX.match(rhs)
    if m and _rhs(defs, m.group(2)).startswith("alloca ") and not _int_bytes(m.group(1)):
        # a pointer kept in a local: the values stored there, and blocks calls wrote into it
        slot = m.group(2)
        if (fn, slot, frame) in _OPEN_SLOTS:
            raise RuntimeError("%s is computed from the local it is stored in" % ptr)
        locs = set()
        _OPEN_SLOTS.add((fn, slot, frame))
        try:
            for v in defs.get(("stores", slot)) or []:
                if v.startswith("%"):
                    try:
                        locs.add(_locate(fns, lay, carve, fn, v, frame, depth + 1))
                    except (RuntimeError, ValueError, KeyError):
                        pass
        finally:
            _OPEN_SLOTS.discard((fn, slot, frame))
        if frame is None:
            locs |= set(_out_blocks(carve, lines, slot))
        if len(locs) != 1:
            raise RuntimeError("the local %s holds %s" % (
                slot, "no pointer the carve places" if not locs else "%d different pointers" % len(locs)))
        r, o = locs.pop()
        return r, o + off
    if m:
        r, o = _locate(fns, lay, carve, fn, m.group(2), frame, depth + 1)
        w = carve.pointer_at(r, o)
        if w is None:
            raise RuntimeError("the word at region %s offset %d is not a carved pointer" % (r, o))
        return int(w["to_region"]), int(w["to_off"]) + off
    m = _CALLRX.match(rhs)
    if m and frame is None:
        # the recorded result of F's call: a carved region or a block the replay hands back
        recs = ((carve.d.get("calls") or {}).get("records") or {}).get(m.group(2)) or []
        line = _call_line(lines, base)
        at = [r_ for r_ in recs if line is not None and r_.get("line") == line] or recs
        for r_ in at[:1]:
            raw = bytes.fromhex(r_.get("ret") or "")
            v = int.from_bytes(raw, "little") if len(raw) == 8 else 0
            loc = _region_at(carve, v)
            if loc:
                return loc[0], loc[1] + off
            b = "rr:%s:%d" % (m.group(2), int(r_["seq"]))
            if b in carve.blocks:
                return b, off
        raise RuntimeError("%s's result is no pointer the carve or the replay holds" % m.group(2))
    if rhs.startswith("phi "):
        locs, local = set(), []
        for v in _phi_in(rhs):
            if carvecrit._depends_on(defs, v, {base}):
                continue
            try:
                locs.add(_locate(fns, lay, carve, fn, v, frame, depth + 1))
            except LocalSlot as ls:
                local.append(ls)
            except (RuntimeError, ValueError, KeyError):
                continue
        if local and not locs and len({(ls.fn, ls.slot) for ls in local}) == 1:
            ls = min(local, key=lambda x: x.off)
            raise LocalSlot(ls.fn, ls.frame, ls.slot, ls.off + off)
        if not locs or len({r for r, _o in locs}) != 1:
            raise RuntimeError("the walk %s starts in %s" % (base, "no carved object" if not locs
                                                            else "%d objects" % len({r for r, _o in locs})))
        r, o = min(locs, key=lambda x: x[1])
        return r, o + off
    raise RuntimeError("%s is neither a parameter nor a load (%s)" % (base, rhs[:60]))


def _locate(fns, lay, carve, fn, ptr, frame, depth=0):
    """Where pointer `ptr` of function `fn` points in the carved state. `frame` is None for F
    itself, else (caller name, the call's argument values, the caller's frame)."""
    try:
        return _locate_rule(fns, lay, carve, fn, ptr, frame)
    except (RuntimeError, ValueError) as e:
        try:
            return _locate_walk(fns, lay, carve, fn, ptr, frame, depth)
        except LocalSlot:
            raise
        except (RuntimeError, ValueError, KeyError):
            raise e


def _locate_rule(fns, lay, carve, fn, ptr, frame):
    """_locate along a carve rule (carvecrit.access_chain)."""
    import carvecrit
    params, _l, _t, defs = fns[fn]
    if frame is None:
        return eval_location(defs, lay, ptr, params, carve)
    try:
        root, hops, term_off, _ct, dyn, _dt = carvecrit.access_chain(defs, lay, ptr, params)
    except ValueError as e:
        raise RuntimeError(str(e))
    if dyn:
        raise RuntimeError("%s is reached through a dynamic index (%s)" % (ptr, dyn[0]))
    if "param" not in root:
        raise RuntimeError("%s is a global, not a carved argument" % root.get("global"))
    caller, args, cframe = frame
    r, o = _locate(fns, lay, carve, caller, args[root["param"]], cframe)
    return _resolve_from(carve, r, o, hops, term_off)


# The module the current leaves plan is taken over, for debug locations (leaves_plan sets it).
_CUR_SSA = ""

# The PoC run's reads per load site (pocreads.record), for a load whose address has a dynamic index: set by
# _analyse as (target, carve, n) and recorded on first use; _POC_LOCS the current module's debug locations;
# _POC_PLACED what leaves_plan placed that way, for the plan's record.
POC_SOURCE = None
_POC_READS = {}
_POC_LOCS = None
_POC_PLACED = []


def poc_reads():
    """The PoC run's reads per load site for POC_SOURCE, recorded once per carve; {} without one."""
    if POC_SOURCE is None:
        return {}
    target, carve, n = POC_SOURCE
    key = (getattr(target, "name", None), id(carve))
    if key not in _POC_READS:
        try:
            import pocreads
            _POC_READS[key] = pocreads.record(target, carve, n, os.path.join(target.directory, "pocreads"))
        except Exception as e:                     # no PoC run: the load stays unresolved
            print("  pocreads: not recorded (%s)" % str(e)[:160], flush=True)
            _POC_READS[key] = {}
    return _POC_READS[key]


def poc_placed(defs, lay, params, x, ptr, w):
    """(region, offset) of the load `x` = load `ptr` (w bytes) where its address has a dynamic index the static walk
    cannot place: the last carved location the PoC run read at that load (its source location and width) before
    the vulnerable access, the read that feeds the access on the PoC path. None where the address has no dynamic
    index, the run is not recorded or never read there."""
    global _POC_LOCS
    try:
        _b, _o, dyn, _t = base_offset(defs, lay, ptr, set(params))
    except Exception:
        return None
    if not dyn:
        return None
    reads = poc_reads()
    if not reads:
        return None
    import pocreads
    if _POC_LOCS is None:
        _POC_LOCS = pocreads.locations(_CUR_SSA)
    k = pocreads.key_of(_POC_LOCS, defs.get(x, ""), w)
    seen = reads.get(k) or []
    if not seen:
        return None
    at = tuple(seen[-1])
    _POC_PLACED.append({"site": "%s:%d:%d" % (k[0], k[1], k[2]), "width": w, "region": at[0], "off": at[1],
                        "reads_on_poc_run": len(seen), "distinct": len(set(map(tuple, seen)))})
    return at


def _call_line(lines, x):
    """The source line of the instruction defining `x`, from its !dbg location, or None."""
    for ln in lines:
        if re.match(r"\s*" + re.escape(x) + r"\s*=", ln):
            m = re.search(r"!dbg !(\d+)", ln)
            if not m:
                return None
            d = re.search(r"^!" + m.group(1) + r" = !DILocation\(line: (\d+)", _CUR_SSA, re.M)
            return int(d.group(1)) if d else None
    return None


def _stores_to(fns, lay, carve, fn, frame, r, o, w):
    """The values `fn` stores with width `w` to carved location (r, o)."""
    _params, lines, _types, _defs = fns[fn]
    vals = []
    for ln in lines:
        st = re.match(r"\s*store (?:volatile )?(\S+) (%[\w.$-]+), \S+\*? (%[\w.$-]+)",
                      _DBGRX.sub("", ln))
        if not st or _int_bytes(st.group(1)) != w:
            continue
        try:
            if _locate(fns, lay, carve, fn, st.group(3), frame) == (r, o):
                vals.append(st.group(2))
        except (RuntimeError, ValueError, KeyError):
            pass
    return vals


def _feeds(defs, val, x, limit=64):
    """Whether SSA value `x` is among the operands `val` is computed from in its function."""
    seen, todo = set(), [val]
    while todo and len(seen) < limit:
        v = todo.pop()
        if v == x:
            return True
        if v in seen or not v.startswith("%"):
            continue
        seen.add(v)
        rhs = _rhs(defs, v) or ""
        if rhs.startswith(("load ", "alloca ", "call ")):
            continue
        todo += _VAR.findall(rhs)
    return False


def _stores_through(lines, ptr):
    """(values a function stores through pointer `ptr` itself or a cast of it, whether it also
    writes through a pointer computed from it, a byte of it at a time, which is not followed)."""
    names, vals, part = {ptr}, [], False
    for ln in lines:
        t = _DBGRX.sub("", ln.strip())
        c = re.match(r"(%[\w.$-]+) = (bitcast|getelementptr)\b.*?\S+\*? (%[\w.$-]+)(?: to |,)", t)
        if c and c.group(3) in names:
            if c.group(2) == "getelementptr":
                part = True
            else:
                names.add(c.group(1))
        st = re.match(r"store (?:volatile )?\S+ (%[\w.$-]+|-?\d+), \S+\*? (%[\w.$-]+)(?:,|$)", t)
        if st and st.group(2) in names and st.group(1).startswith("%"):
            vals.append(st.group(1))
    return vals, bool(part)


_MEMCPYRX = re.compile(r"^(?:%[\w.$-]+ = )?(?:tail )?call [^@]*@(?:llvm\.mem(?:cpy|move)\.[\w.]+|"
                       r"(?:shim_)?mem(?:cpy|move))\((.*)\)")


def _local_defs(fns, lay, carve, ls, w):
    """What a load of `w` bytes from a local reads: the values its function stores there
    (in that function's frame), and the carved bytes a memcpy into the local copied there."""
    import slice as vp_slice
    params, lines, _t, defs = fns[ls.fn]
    vals, leaves = [], []
    for ln in lines:
        t = _DBGRX.sub("", ln.strip())
        st = re.match(r"store (?:volatile )?(\S+) (%[\w.$-]+), \S+\*? (%[\w.$-]+)", t)
        if st and _int_bytes(st.group(1)) == w:
            b, o, dyn, _ = base_offset(defs, lay, st.group(3), set(params))
            if b == ls.slot and o == ls.off and not dyn:
                vals.append(st.group(2))
            continue
        mc = _MEMCPYRX.match(t)
        if not mc:
            continue
        a = [vp_slice._value(x) for x in vp_slice._split_top(mc.group(1))]
        if len(a) < 3:
            continue
        b, d0, dyn, _ = base_offset(defs, lay, a[0], set(params))
        n = int(a[2]) if re.fullmatch(r"\d+", a[2]) else None
        if b != ls.slot or dyn or not (d0 <= ls.off and (n is None or ls.off + w <= d0 + n)):
            continue
        try:
            r, o = _locate(fns, lay, carve, ls.fn, a[1], ls.frame)
            leaves.append(("load", r, o + ls.off - d0, w))
        except (RuntimeError, ValueError, KeyError) as e:
            leaves.append(("unresolved", re.sub(r"%[\w.$-]+", "%_", str(e))[:100]))
    return vals, leaves


def _pure_record(carve, g, line):
    """Whether the capture recorded F's call to `g` at `line` (any, where the line is unknown)
    and every recorded call to `g` only returned: no write through an argument, no block, so a
    harness definition that returns the recorded value replays all of it."""
    recs = ((carve.d.get("calls") or {}).get("records") or {}).get(g) or []
    at = [r for r in recs if line is None or r.get("line") == line]
    return bool(at) and all(not r.get("writes") and not r.get("block") and not r.get("blocks")
                            and r.get("ret") for r in recs)


def _fdepth(frame):
    return 0 if frame is None else 1 + _fdepth(frame[2])


def access_leaves(fns, lay, carve, fn, values, frame=None, depth=0, slots=None, memo=None):
    """The integer leaves the values of `fn` are computed from, through arithmetic, casts,
    compares, selects, phis, geps and the return values of same-file callees: one record per
    leaf, ("load", region, off, width) for a captured integer, ("arg", index, width) for an
    integer argument of F, ("unresolved", why) otherwise. Pointers keep their captured value."""
    params, _lines, types, defs = fns[fn]
    slots = set() if slots is None else slots
    # one walk per (function, values, frame): a callee called in a loop is not walked again
    memo = {} if memo is None else memo
    key = (fn, tuple(values), frame)
    if key in memo:
        return list(memo[key])
    memo[key] = []
    out = memo[key]
    seen, todo = set(), list(values)
    while todo:
        x = todo.pop()
        if x in seen or not x.startswith("%"):
            continue
        seen.add(x)
        if x in params:
            k = params.index(x)
            if frame is None:
                w = _int_bytes(types[k])
                a = carve.arg(k) or {}
                if w:
                    out.append(("arg", k, w))
                elif a.get("kind") == "ptr" and a.get("to_region") == carve.target_region:
                    # a pointer into the target object: where it points is a leaf (scan)
                    out.append(("argptr", k, int(a.get("to_off") or 0)))
            else:
                caller, args, cframe = frame
                out += access_leaves(fns, lay, carve, caller, [args[k]], cframe, depth, slots, memo)
            continue
        rhs = _rhs(defs, x)
        if not rhs or rhs.startswith("alloca "):
            continue
        m = _LOADRX.match(rhs)
        if m and _rhs(defs, m.group(2)).startswith("alloca "):
            # a local whose address is taken: the values F stores into it, and what a callee
            # given its address writes there (named, since the capture holds no value for it)
            slot = m.group(2)
            for ln in _lines:
                t = _DBGRX.sub("", ln.strip())
                st = re.match(r"store (?:volatile )?\S+ (%[\w.$-]+|-?\d+), \S+\*? " + re.escape(slot) + r"(?:,|$)", t)
                if st and st.group(1).startswith("%"):
                    todo.append(st.group(1))
                cl = _CALLRX.match(re.sub(r"^%[\w.$-]+ = ", "", t))
                if not cl or cl.group(2).startswith("llvm.") or not re.search(re.escape(slot) + r"\b", cl.group(3)):
                    continue
                g = cl.group(2)
                if g in fns and _fdepth(frame) < LEAF_CALL_DEPTH:
                    # a same-file callee given its address: the values it stores through it
                    import slice as vp_slice
                    args = tuple(vp_slice._value(a) for a in vp_slice._split_top(cl.group(3)))
                    gp = fns[g][0]
                    vals = []
                    for j in [j for j, a in enumerate(args) if a == slot and j < len(gp)]:
                        v, part = _stores_through(fns[g][1], gp[j])
                        vals += v
                        if part:
                            out.append(("unresolved", "a local %s writes a part of through its "
                                                      "out-parameter" % g))
                    out += access_leaves(fns, lay, carve, g, vals, (fn, args, frame), depth + 1,
                                         slots, memo)
                else:
                    out.append(("unresolved", "a local set through %s's out-parameter" % g))
            continue
        if m:
            w = _int_bytes(m.group(1))
            if not w:
                # a pointer read from memory: where it points is a leaf when it points into the
                # target object (a cursor the caller left there); any other keeps its value
                try:
                    r, o = _locate(fns, lay, carve, fn, m.group(2), frame)
                    pw = carve.pointer_at(r, o)
                    if pw is not None and int(pw["to_region"]) == carve.target_region:
                        out.append(("ptr", r, o, int(pw["to_off"])))
                except (RuntimeError, ValueError, KeyError):
                    pass
                continue
            try:
                r, o = _locate(fns, lay, carve, fn, m.group(2), frame)
            except LocalSlot as ls:
                # a field of a local: what F stores there or copies there from the carve
                if (ls.fn, ls.slot, ls.off) not in slots:
                    slots.add((ls.fn, ls.slot, ls.off))
                    vals, lv = _local_defs(fns, lay, carve, ls, w)
                    out += lv
                    if vals:
                        out += access_leaves(fns, lay, carve, ls.fn, vals, ls.frame, depth, slots, memo)
                    if not vals and not lv:
                        out.append(("unresolved", "a local of %s F neither stores nor copies" % ls.fn))
                continue
            except (RuntimeError, ValueError, KeyError) as e:
                at = poc_placed(defs, lay, params, x, m.group(2), w)
                if at is not None:
                    # a load at a dynamic index: where the PoC run read it last before the access
                    out.append(("load", at[0], at[1], w))
                    continue
                out.append(("unresolved", re.sub(r"%[\w.$-]+", "%_", str(e))[:100]))
                continue
            # the function writes this location itself before it reads it back
            # (session->len = ntohu32(s); ... memcpy(.., session->len)): the captured value is
            # overwritten, and the leaves are those of the values stored there
            stored = _stores_to(fns, lay, carve, fn, frame, r, o, w)
            if stored:
                todo += stored
            # a counter F steps in place (proc->nest_depth++): the captured value is where it starts
            if not stored or any(_feeds(defs, v, x) for v in stored):
                out.append(("load", r, o, w))
            continue
        m = _CALLRX.match(rhs)
        if m:
            g = m.group(2)
            if not _int_bytes(m.group(1).split()[-1] if m.group(1).split() else ""):
                continue                      # a pointer a call returns keeps its value
            if g not in fns and not g.startswith(("llvm.", "vp_", "klee_", "__")):
                # a callee the module does not define: its return is an input of F (the
                # callee-return rule), made symbolic by a definition in the harness
                out.append(("ret", g, _call_line(_lines, x), _int_bytes(m.group(1).split()[-1])))
                continue
            if g in fns and _fdepth(frame) < LEAF_CALL_DEPTH:
                import slice as vp_slice
                args = tuple(vp_slice._value(a) for a in vp_slice._split_top(m.group(3)))
                rets = [vp_slice._value(_DBGRX.sub("", ln.strip())[len("ret "):]) for ln in fns[g][1]
                        if ln.strip().startswith("ret ") and not ln.strip().startswith("ret void")]
                sub = access_leaves(fns, lay, carve, g, rets, (fn, args, frame), depth + 1, slots, memo)
                out += sub
                line = _call_line(_lines, x)
                if frame is None and any(lf[0] == "unresolved" for lf in sub) \
                        and _pure_record(carve, g, line):
                    # part of what the callee computes it from is not in the captured state, but
                    # the PoC run recorded what F's call got back: that return is a leaf, the call
                    # replayed in F (stubs.RR_DEFINED), used only where no other leaf is free
                    out.append(("dret", g, line, _int_bytes(m.group(1).split()[-1])))
            else:
                out.append(("unresolved", "the value %s returns, which this module does not "
                                          "define, so the captured state holds none" % g
                            if g not in fns else "the value %s returns, past the follow depth" % g))
            continue
        if rhs.startswith("phi "):
            todo += [_VAR.findall(e)[0] for e in re.findall(r"\[\s*([^,\]]+),", rhs)
                     if _VAR.findall(e)]
            continue
        todo += [t for t in _VAR.findall(rhs) if not t.startswith("%struct.")
                 and not t.startswith("%union.")]
    return out


# the size operands of the allocators a function calls: {callee: argument indices}
_ALLOC_SIZE = {"malloc": (0,), "calloc": (0, 1), "realloc": (1,), "reallocarray": (1, 2),
               "aligned_alloc": (1,)}


def _alloc_size_leaves(fns, lay, carve, fn):
    """The leaves of F's allocation sizes (malloc(8 + count)): the engine concretizes a
    symbolic size to one value, so such a leaf cannot range over its domain."""
    import slice as vp_slice
    vals = []
    for ln in fns[fn][1]:
        m = _CALLRX.match(re.sub(r"^%[\w.$-]+ = ", "", _DBGRX.sub("", ln.strip())))
        a = m and re.fullmatch(r"(?:\w*_)?(%s)(?:_\w+)?" % "|".join(_ALLOC_SIZE), m.group(2))
        if a:                         # a stand-in too (closure.h's rb_realloc, h_malloc_exact)
            args = [vp_slice._value(x) for x in vp_slice._split_top(m.group(3))]
            vals += [args[k] for k in _ALLOC_SIZE[a.group(1)] if k < len(args)]
    return set(access_leaves(fns, lay, carve, fn, vals)) if vals else set()


def target_holders(carve):
    """The carved regions that hold a pointer word to the target region."""
    tr = carve.target_region
    return {rid for rid, r in carve.regions.items() if rid != tr
            and any(int(w.get("to_region", -1)) == tr for w in r.get("pointers") or [])}


def _guard_pointer_args(fns, carve, fn, conds):
    """[(region, offset, bytes)] for each pointer argument of F the conditions `conds` depend
    on (through arithmetic, loads and call arguments), carved: where it points, and the bytes
    from there to its region's end, or to a byte string's terminator, which stays concrete."""
    params, lines, types, defs = fns[fn]
    seen, todo, hit = set(), list(conds), set()
    while todo:
        x = todo.pop()
        if x in seen or not x.startswith("%"):
            continue
        seen.add(x)
        if x in params:
            hit.add(params.index(x))
            continue
        rhs = _rhs(defs, x)
        if rhs.startswith("alloca "):
            # a -O0 slot: the values stored into it
            for ln in lines:
                st = re.match(r"\s*store (?:volatile )?\S+ (%[\w.$-]+), \S+\*? " + re.escape(x) + r"(?:,|$)",
                              _DBGRX.sub("", ln))
                if st:
                    todo.append(st.group(1))
            continue
        todo += [t for t in _VAR.findall(rhs) if not t.startswith(("%struct.", "%union."))]
    out = []
    for k in sorted(hit):
        a = carve.arg(k) or {}
        # a byte string only: a struct's bytes hold pointer words and counts of its own
        if a.get("kind") != "ptr" or a.get("to_region") not in carve.regions or k >= len(types) \
                or (types[k] or "").strip() != "i8*":
            continue
        r, off = a["to_region"], int(a.get("to_off") or 0)
        raw = carve.region_bytes(r)
        end = len(raw)
        if (types[k] or "").strip() == "i8*" and raw.find(b"\0", off) >= 0:
            end = raw.find(b"\0", off)
        if end > off:
            out.append((r, off, end - off))
    return out


def leaves_plan(plan, carve, ssa, lay, fn, params_ssa, types, defs, acc, acc_width, n, why, avoid=()):
    global _CUR_SSA, _POC_LOCS
    if ssa != _CUR_SSA:
        _POC_LOCS = None
    _CUR_SSA = ssa
    del _POC_PLACED[:]
    """The plan for an access that is not one loaded index over the target array: the integer
    leaves of its address (and of its length, for a bulk write), each made symbolic where F reads
    it, the input's bytes dealt to them low-order byte first in turn. The domain is bounded at the
    access instead of in closed form: an access past the object's redzone excludes the input."""
    import slice as vp_slice
    fns = _functions(ssa)
    _i, kind, ptr, size = acc
    values = [ptr] + ([size] if kind.startswith("bulk:") and str(size).startswith("%") else [])
    found = access_leaves(fns, lay, carve, fn, values)
    if _POC_PLACED:
        plan["poc_placed"] = [dict(p) for p in _POC_PLACED]
    # a module-defined callee's recorded return: a "ret" leaf the harness defines as the
    # redirected callee (stubs.RR_DEFINED), used only where no other leaf is free
    dret = {lf[1] for lf in found if lf[0] == "dret"}
    found = [("ret",) + tuple(lf[1:]) if lf[0] == "dret" else lf for lf in found]
    leaves, unresolved = [], []
    avoid = set(map(tuple, avoid or ()))
    # a leaf in read-only data (a string literal, const data) keeps the PoC's value: the program never changes it
    ro = {rid for rid, r in carve.regions.items() if r.get("read_only")}
    kept = sorted({lf[1] for lf in found if lf[0] == "load" and lf[1] in ro})
    if kept:
        plan["read_only"] = sorted(set(plan.get("read_only") or []) | set(kept))
    found = [lf for lf in found
             if not (lf[0] == "load" and lf[1] in ro)
             and not (lf[0] == "load" and any((lf[1], lf[2] + k) in avoid for k in range(lf[3])))
             and not (lf[0] in ("arg", "ret", "argptr") and (lf[0], lf[1]) in avoid)
             and not (lf[0] == "ptr" and ("ptr", lf[1], lf[2]) in avoid)]
    for lf in found:
        if lf[0] == "unresolved":
            if lf[1] not in unresolved:
                unresolved.append(lf[1])
        elif lf[0] == "load" and (lf[1] in carve.regions or lf[1] in carve.blocks) \
                and lf[2] + lf[3] <= carve.size(lf[1]) and lf not in leaves:
            leaves.append(lf)
        elif lf[0] == "arg" and lf not in leaves and (carve.arg(lf[1]) or {}).get("kind") == "int":
            leaves.append(lf)
        elif lf[0] == "ret" and lf not in leaves:
            leaves.append(lf)
        elif lf[0] in ("ptr", "argptr") and lf not in leaves:
            leaves.append(lf)
    # The determined-value rule: a leaf the captured state fixes stays at its captured value,
    # a count or length equal to the measured size of the object it reaches and a pointer at the object's base.
    size = object_size(carve) if carve.target_region in carve.regions else 0
    if plan.get("sink_local") and plan.get("local_size"):
        # the object is F's local, not the carved target region (memcpy(buf, recvbuf,
        # buflen) with buf the target): a count is determined only by the local's size
        size = int(plan["local_size"])
    determined, free = [], []
    # an integer leaf beside a pointer word read from memory is the cursor (md4c:
    # ctx->text + beg), so that pointer is the base the caller stored and stays as captured
    cursor = any(lf[0] in ("load", "arg", "ret") for lf in leaves)
    # a pointer into the object and a length from it to the object's end are the object's tail
    # as the caller passed it: both stay as captured
    def _ival(lf):
        if lf[0] == "load" and lf[1] in carve.regions:
            return int.from_bytes(carve.region_bytes(lf[1])[lf[2]:lf[2] + lf[3]], "little")
        if lf[0] == "arg":
            return int((carve.arg(lf[1]) or {}).get("value") or -1)
        return None
    for p in [lf for lf in leaves if lf[0] in ("ptr", "argptr")] if size else []:
        to = p[3] if p[0] == "ptr" else p[2]
        tl = [lf for lf in leaves if lf[0] in ("load", "arg") and 0 < to < size and _ival(lf) == size - to]
        if tl:
            determined += [p] + [lf for lf in tl if lf not in determined]
    leaves = [lf for lf in leaves if lf not in determined]
    for lf in leaves:
        if lf[0] in ("ptr", "argptr"):
            (determined if (cursor and lf[0] == "ptr") or (lf[3] if lf[0] == "ptr" else lf[2]) == 0
             else free).append(lf)
        elif lf[0] == "load" and size and int.from_bytes(
                carve.region_bytes(lf[1])[lf[2]:lf[2] + lf[3]], "little") in (size,):
            determined.append(lf)
        elif lf[0] == "arg" and size and int((carve.arg(lf[1]) or {}).get("value") or -1) == size:
            determined.append(lf)
        else:
            free.append(lf)
    # a leaf that also sizes an allocation in F keeps its captured value where others vary
    sized = _alloc_size_leaves(fns, lay, carve, fn)
    if any(lf not in sized for lf in free):
        determined += [lf for lf in free if lf in sized]
        free = [lf for lf in free if lf not in sized]
    dl = [lf for lf in free if lf[0] == "ret" and lf[1] in dret]
    free = [lf for lf in free if lf not in dl] or dl
    if free and free == dl:
        plan["defined_returns"] = sorted({lf[1] for lf in dl})
    leaves = free
    tr0 = carve.target_region
    guard_ptrs = []
    # the reachability guards rule: where the access is the same on every input once reached (F's
    # own local read past at a fixed address, as memcmp(..., &key, 16) from an 8-byte slot),
    # or every input of its own bytes crashed, the guards on its path decide whether it runs, and
    # their integers are the domain (the safe inputs are those that do not reach it)
    fixed_local = bool(plan.get("sink_local")) and not leaves
    if not leaves and ((avoid and tr0 in carve.regions) or fixed_local):
        st0 = 0 if fixed_local else next((lf[3] if lf[0] == "ptr" else lf[2] for lf in determined
                                          if lf[0] in ("ptr", "argptr")), 0)
        k0 = 0 if fixed_local else max(1, min(n, int(carve.regions[tr0]["size"]) - st0))
        if fixed_local or all((tr0, st0 + b) in avoid for b in range(k0)):
            plan["domain_rule"] = "reachability guards"
            # the bytes the access reads crashed on every input (DOMAIN_ALL_CRASHING): the
            # integers the guards on its path compare decide
            sdefs, sblocks = vp_slice._defs(fns[fn][1])
            conds = [c for c, _r, _t in vp_slice.guards(sdefs, sblocks, fns[fn][1], _i)]
            guard_ptrs = _guard_pointer_args(fns, carve, fn, conds)
            for lf in access_leaves(fns, lay, carve, fn, conds):
                if lf in leaves:
                    continue
                if lf[0] == "load" and lf[1] in carve.regions and lf[1] not in ro \
                        and lf[2] + lf[3] <= int(carve.regions[lf[1]]["size"]) \
                        and not any((lf[1], lf[2] + j) in avoid for j in range(lf[3])):
                    leaves.append(lf)
                elif lf[0] == "arg" and (carve.arg(lf[1]) or {}).get("kind") == "int" \
                        and ("arg", lf[1]) not in avoid:
                    leaves.append(lf)
                elif lf[0] in ("ret", "dret") and ("ret", lf[1]) not in avoid \
                        and _int_return(ssa, lf[1]) and ("ret",) + tuple(lf[1:]) not in leaves:
                    # a recorded call's integer result the guard compares: the input-following
                    # replay bytes, never a fresh value (a pointer result stays as recorded)
                    leaves.append(("ret",) + tuple(lf[1:]))
                    if lf[0] == "dret":
                        dret.add(lf[1])
            # as for the access's leaves: one that also sizes an allocation stays captured
            # where others vary
            if any(lf not in sized for lf in leaves):
                determined += [lf for lf in leaves if lf in sized]
                leaves = [lf for lf in leaves if lf not in sized]
            # a field of the object that holds the pointer to the target describes the target
            # (its element count): varied alone it makes a pre-state no caller produces
            hold = target_holders(carve)
            determined += [lf for lf in leaves if lf[0] == "load" and lf[1] in hold]
            leaves = [lf for lf in leaves if not (lf[0] == "load" and lf[1] in hold)]
    gp = [g for g in guard_ptrs if g[0] not in ro and not any((g[0], g[1] + b) in avoid for b in range(g[2]))]
    if not leaves and gp:
        # no integer of the guards is in the captured state: the bytes F reads through the
        # pointer argument the guards depend on, its terminator left concrete
        r, start, k = gp[0]
        k = min(k, n)
        plan.update(parts=[{"kind": "region", "region": r, "off": start + b} for b in range(k)],
                    poc=[carve.region_bytes(r)[start + b] for b in range(k)], rz=_vp_rz(),
                    callee_returns={}, leaves=[], determined_leaves=[list(lf) for lf in determined],
                    unresolved_leaves=[], decide_region=r, decide_off=start, decide_len=0)
        plan["reason"] = ("bytes the guards read (%s; the access's own bytes crashed on every input): "
                          "%d symbolic byte(s) at offset %d of region %s, read through an argument "
                          "the guards on the access's path depend on" % (why, k, start, r))
        return plan
    # F's own local has no carved target (capture): the region carved in the object's role is
    # where F reads from, never copied over the local
    tr_read = carve.target_region
    if tr_read not in carve.regions and plan.get("sink_local"):
        tr_read = next((int(r["id"]) for r in carve.d.get("regions") or []
                        if r.get("role") == "target" and int(r["id"]) in carve.regions), None)
    if not leaves and tr_read in carve.regions and not unresolved:
        # every leaf is determined, or there is none: the deciding bytes are the bytes the access
        # reads from the object (the rule "bytes read from the object"), from where it points
        tr = tr_read
        # where the object is F's local, the bytes F reads from the target region start where
        # an argument points into it (pdfi_read_cff_real(p, e, ..) with p deep in the buffer)
        into = sorted(int(a.get("to_off") or 0) for a in carve.d.get("args") or []
                      if a.get("kind") == "ptr" and a.get("to_region") == tr)
        start = next((lf[3] if lf[0] == "ptr" else lf[2] for lf in determined
                      if lf[0] in ("ptr", "argptr")), into[0] if plan.get("sink_local") and into else None)
        if start is None:
            # where the access's own base pointer points into the object, as the carve places
            # it
            start = 0
            try:
                pb_, _o, _dy, _t = base_offset(defs, lay, ptr, set(params_ssa))
                r_, o_ = _locate(fns, lay, carve, fn, pb_, None)
                if r_ == tr and 0 <= o_ < int(carve.regions[tr]["size"]):
                    start = o_
            except (RuntimeError, ValueError, KeyError):
                pass
        if plan.get("sink_local"):
            # or, where F reads through a pointer argument on the way to the access, the bytes
            # it reads there
            def data_at(r, o):
                """(region, offset) of the data F reads from (r, o): through a carved pointer
                word there (const uint8_t **ptr), or None where a pointer word is in the way."""
                for _ in range(4):
                    w = carve.pointer_at(r, o) if r in carve.regions else None
                    if w is None:
                        break
                    r, o = int(w["to_region"]), int(w["to_off"])
                reg = carve.regions.get(r) or {}
                words = [int(x["off"]) for x in (reg.get("pointers") or [])
                         + (reg.get("unresolved_pointers") or []) + (reg.get("functions") or [])]
                return None if not reg or any(x < o + n and o < x + 8 for x in words) else (r, o)
            got = [data_at(a["to_region"], int(a.get("to_off") or 0))
                   for o in plan.get("reads_through") or [] if o.get("kind") == "param"
                   for a in [carve.arg(o.get("index")) or {}]
                   if a.get("kind") == "ptr" and a.get("to_region") in carve.regions]
            got = [g for g in got if g]
            if got:
                tr, start = got[0]
        k = max(0, min(n, int(carve.regions[tr]["size"]) - start))
        if tr in ro:
            k = 0                       # read-only data keeps the PoC's bytes
            plan["read_only"] = sorted(set(plan.get("read_only") or []) | {tr})
        if k:
            parts = [{"kind": "region", "region": tr, "off": start + b} for b in range(k)]
            rz = _vp_rz()
            plan.update(parts=parts, poc=[carve.region_bytes(tr)[start + b] for b in range(k)],
                        rz=rz, callee_returns={}, leaves=[],
                        determined_leaves=[list(lf) for lf in determined], unresolved_leaves=[],
                        decide_region=tr, decide_off=start, decide_len=0)
            plan["reason"] = ("bytes read from the object (%s; the access's position is determined by "
                              "the captured state%s): %d symbolic byte(s) at offset %d of %s"
                              % (why, ", %d leaf/leaves determined" % len(determined) if determined else "",
                                 k, start, "the target object" if tr == carve.target_region
                                 else "region %d, read through an argument" % tr))
            return plan
    if not leaves:
        if unresolved:
            raise RuntimeError("%s, and no integer leaf of the access's address%s is in the "
                               "captured state: %s" % (why, " or length" if len(values) > 1 else "",
                                                       "; ".join(unresolved[:3])))
        raise RuntimeError("%s, and the access's address%s depends on no integer the input could "
                           "vary: every input reads the same range%s"
                           % (why, " and length" if len(values) > 1 else "",
                              "; the object it reads is read-only data, whose bytes keep the PoC's"
                              if carve.target_region in ro else ""))
    order = {"load": 0, "arg": 1, "ptr": 2, "argptr": 3, "ret": 4}
    leaves.sort(key=lambda lf: (order[lf[0]],) + tuple(map(str, lf[1:])))   # deterministic
    parts, poc = [], []
    seqs = {}                 # callee -> the recorded call whose result is the leaf
    width = {lf: (8 if lf[0] in ("ptr", "argptr") else lf[-1]) for lf in leaves}
    # how many input bytes each leaf gets, dealt in turn
    got, left = {lf: 0 for lf in leaves}, n
    for b in range(max(width.values())):
        for lf in leaves:
            if left > 0 and b < width[lf]:
                got[lf] += 1
                left -= 1
    # an integer whose captured value has a nonzero byte above the ones it gets keeps its low
    # bytes and varies the top ones up to that byte, so its values reach below the captured
    # magnitude
    shift = {}
    for lf in leaves:
        v = _ival(lf) if lf[0] in ("load", "arg") else None
        w = width[lf]
        if v is None or v < 0 or not got[lf] or v >= 1 << (8 * w - 1):
            continue
        # a narrower negative widened ((unsigned long)-7 as int, 0xfffffff9) is a sign
        # pattern, not a magnitude: its top byte is 0xff, and it keeps the low-order bytes
        if any(v >> (8 * k - 8) == 0xFF for k in (2, 4) if k < w):
            continue
        hi = max(0, (v.bit_length() - 1) // 8)
        shift[lf] = max(0, min(hi, w - 1) - (got[lf] - 1))
    for b0 in range(max(width.values())):
        for lf in leaves:
            if len(parts) >= n:
                break
            b = b0 + shift.get(lf, 0)
            if b0 < width[lf] and b < width[lf]:
                if lf[0] in ("ptr", "argptr"):
                    to_off = lf[3] if lf[0] == "ptr" else lf[2]
                    parts.append({"kind": lf[0], "byte": b, "to_off": to_off,
                                  **({"region": lf[1], "off": lf[2]} if lf[0] == "ptr" else {"index": lf[1]})})
                    poc.append((to_off >> (8 * b)) & 0xFF)
                elif lf[0] == "load":
                    parts.append({"kind": "region", "region": lf[1], "off": lf[2] + b})
                    poc.append(carve.region_bytes(lf[1])[lf[2] + b])
                elif lf[0] == "arg":
                    parts.append({"kind": "arg", "index": lf[1], "byte": b})
                    poc.append((int(carve.arg(lf[1])["value"]) >> (8 * b)) & 0xFF)
                else:
                    parts.append({"kind": "ret", "callee": lf[1], "byte": b})
                    # the PoC run's first return of this callee, where the capture recorded it
                    recs = ((carve.d.get("calls") or {}).get("records") or {}).get(lf[1]) or []
                    at = [r_ for r_ in recs if lf[2] is not None and r_.get("line") == lf[2]]
                    pick = (at or recs[:1])[-1] if (at or recs) else None
                    raw = bytes.fromhex(pick["ret"]) if pick and pick.get("ret") else b""
                    if pick is not None:
                        seqs[lf[1]] = int(pick["seq"])
                    poc.append(raw[b] if b < len(raw) else (0 if raw else None))
    rz = _vp_rz()
    first = next((p_ for p_ in parts if p_["kind"] == "region"), None)
    rets = {}
    for lf in leaves:
        if lf[0] == "ret":
            m = re.search(r"^declare (?:[\w]+ )*?(i\d+) @%s\(" % re.escape(lf[1]), ssa, re.M)
            rets[lf[1]] = int(m.group(1)[1:]) if m else 8 * lf[-1]
    poc_known = all(b is not None for b in poc)
    bounds = count_bounds(carve, leaves)
    bounds += [b for b in counter_bounds(fns, lay, carve, fn, leaves)
               if not any(x["region"] == b["region"] and x["off"] == b["off"] for x in bounds)]
    # A leaf the PoC run placed (a load at a dynamic index) on an access with no dynamic index of its own sets
    # the cursor the access starts from inside the target object. The caller left the cursor inside the object, so it is at most the object's size; a
    # larger one starts the access past the object in every version alike.
    if size and cursor_rule_applies(why) and plan.get("poc_placed"):
        placed = {(int(p_["region"]), int(p_["off"])) for p_ in plan["poc_placed"]}
        for lf in leaves:
            if lf[0] != "load" or (int(lf[1]), int(lf[2])) not in placed or any(
                    x["region"] == lf[1] and x["off"] == lf[2] for x in bounds):
                continue
            v = int.from_bytes(carve.region_bytes(lf[1])[lf[2]:lf[2] + lf[3]], "little")
            if v <= size:
                bounds.append({"region": lf[1], "off": lf[2], "width": lf[3], "max": int(size), "rule": "cursor"})
    if bounds:
        plan["count_bounds"] = bounds
    rb = ret_bounds(fns, carve, fn, leaves, ssa)
    if rb:
        plan["ret_bounds"] = predicate_poc(rb, carve, seqs)
    plan.update(parts=parts, poc=[b or 0 for b in poc] if poc_known else None, rz=rz,
                callee_returns=rets, callee_return_seq=seqs,
                determined_leaves=[list(lf) for lf in determined],
                leaves=[list(lf) for lf in leaves], unresolved_leaves=unresolved,
                decide_region=first["region"] if first else None,
                decide_off=first["off"] if first else 0, decide_len=0)
    plan["reason"] = ("leaves (%s): %d symbolic byte(s) over %d leaf/leaves of the access's address%s%s"
                      % (why, len(parts), len(leaves), " and length" if len(values) > 1 else "",
                         ", %s returned by the harness" % ", ".join(sorted(rets)) if rets else ""))
    if plan.get("domain_rule") == "reachability guards":
        plan["reason"] = ("reachability guards (the access is the same on every input once reached, so the "
                          "guards on its path decide): " + plan["reason"])
    if plan.get("poc_placed"):
        plan["reason"] += "; placed by the PoC run (a load at a dynamic index, where the run read it last before " \
            "the access): " + ", ".join("region %s offset %d (%s)" % (p_["region"], p_["off"], p_["site"])
                                        for p_ in plan["poc_placed"])
    return plan


def _int_return(ssa, callee):
    """Whether `callee` returns an integer, as the module declares or defines it."""
    return bool(re.search(r"^(?:declare|define) (?:[\w()]+ )*?i\d+ @%s\(" % re.escape(callee), ssa, re.M))


def counter_bounds(fns, lay, carve, fn, leaves):
    """A counter F steps by one in place (proc->nest_depth++) that decides the faulting access
    holds at most its captured value: counting up one at a time it passes through every smaller
    value, and the captured one, the PoC run's, already faults, so no run reaches a larger one.
    [{"region", "off", "width", "max"}]."""
    _params, lines, _types, defs = fns[fn]
    out = []
    for lf in leaves:
        if lf[0] != "load" or lf[1] not in carve.regions:
            continue
        for ln in lines:
            st = re.match(r"\s*store (?:volatile )?(\S+) (%[\w.$-]+), \S+\*? (%[\w.$-]+)", _DBGRX.sub("", ln))
            if not st or _int_bytes(st.group(1)) != lf[3]:
                continue
            try:
                if _locate(fns, lay, carve, fn, st.group(3), None) != (lf[1], lf[2]):
                    continue
            except (RuntimeError, ValueError, KeyError):
                continue
            m = re.match(r"add (?:nuw |nsw )*\S+ (%[\w.$-]+), 1$", _rhs(defs, st.group(2)) or "")
            ld = _LOADRX.match(_rhs(defs, m.group(1)) or "") if m else None
            try:
                same = ld is not None and _locate(fns, lay, carve, fn, ld.group(2), None) == (lf[1], lf[2])
            except (RuntimeError, ValueError, KeyError):
                same = False
            if same:
                v = int.from_bytes(carve.region_bytes(lf[1])[lf[2]:lf[2] + lf[3]], "little")
                out.append({"region": lf[1], "off": lf[2], "width": lf[3], "max": v})
                break
    return out


def _predicate_return(body, callee):
    """Whether F uses `callee`'s return only through a zero/nonzero test (icmp eq/ne ..., 0). Then the
    value decides nothing F can see beyond zero vs nonzero, so {0,1} is the honest domain. Each call's
    result must be consumed this way; a result also read as a number, an index or a wider comparison is
    not a predicate. A result F discards is not bounded (it decides nothing and this never invents 1)."""
    import re as _re
    calldef = _re.compile(r"\s*(%[\w.]+)\s*=\s*(?:tail\s+)?call\s[^\n]*@" + _re.escape(callee) + r"\(")
    defs = [m.group(1) for ln in body for m in [calldef.match(ln)] if m]
    if not defs:
        return False
    used = False
    for r in defs:
        er = _re.escape(r)
        rx = _re.compile(r"(?<![%\w.])" + er + r"(?![\w.])")
        pred = _re.compile(r"%[\w.]+\s*=\s*icmp\s+(?:eq|ne)\s+\w+\s+"
                           r"(?:" + er + r"\s*,\s*0|0\s*,\s*" + er + r")\s*(?:,|$)")
        for ln in body:
            t = ln.strip()
            if t.startswith(r + " ") or t.startswith(r + "="):       # its own def
                continue
            if "@llvm.dbg" in t:
                continue
            if not rx.search(t):
                continue
            used = True
            if not pred.match(t):
                return False
    return used


# Callees whose result counts the object at their pointer argument: a string's length ("str") and a
# NULL-terminated vector's count ("vec") are bounded by what is left of that object, where the object ends what they
# count. Not computed there: in a replayed harness the callees beside it answer from the recording, and a length
# computed on the current state falls out of step with them.
LEN_FAMILY = {"strlen": "str", "shim_strlen": "str", "strnlen": "str", "shim_strnlen": "str",
              "g_strv_length": "vec"}


def predicate_poc(rb, carve, seqs):
    """Each predicate bound learns the PoC run's return of its callee (the recorded occurrence the plan's input
    takes, else the first), as an unsigned integer of the bound's width; None where nothing was recorded."""
    recs = (carve.d.get("calls") or {}).get("records") or {}
    for b_ in rb:
        if b_.get("rule") != "predicate":
            continue
        lst = recs.get(b_["callee"]) or []
        at = [r_ for r_ in lst if int(r_.get("seq", -1)) == int(seqs.get(b_["callee"], -1))]
        pick = (at or lst[:1] or [None])[0]
        raw = bytes.fromhex(pick["ret"]) if pick and pick.get("ret") else b""
        b_["poc"] = int.from_bytes(raw[:int(b_["width"])], "little") if raw else None
    return rb


def predicate_assume(b_):
    """The harness line that holds a predicate leaf to its two classes. The PoC run's value is a member of the
    nonzero class, so where it exceeds the bound the class is represented by it, not by 1: a klee_assume
    that excludes the PoC's own value puts the proof-of-concept outside its own domain (a strcasecmp
    that returns 0x66)."""
    poc = b_.get("poc")
    if poc is not None and int(poc) > int(b_["max"]):
        return ("    { unsigned long long vp_rv = 0; memcpy(&vp_rv, vp_ret_%s, %d); klee_assume(vp_rv == 0ULL || vp_rv == %dULL); }"
                " /* vp_domain_rule: %s predicate; the PoC's value %d stands for the nonzero class */"
                % (b_["callee"], int(b_["width"]), int(poc), b_["callee"], int(poc)))
    return ("    { unsigned long long vp_rv = 0; memcpy(&vp_rv, vp_ret_%s, %d); klee_assume(vp_rv <= %dULL); } /* vp_domain_rule: %s %s */"
            % (b_["callee"], int(b_["width"]), int(b_["max"]), b_["callee"], b_.get("rule", "predicate")))


def ret_bounds(fns, carve, fn, leaves, ssa):
    """A bound on a callee-return leaf the tool derives from F's own IR. A call F uses only through a
    zero/nonzero test is a predicate: its result is 0 or 1 to F, whatever the callee can return, so the leaf's
    other values are behaviourally identical to 1 and only inflate the domain. Bound {0,1}; never below what the
    program produces (both 0 and 1 are kept). [{"callee", "width", "max", "rule"}]."""
    body = (fns.get(fn) or (None, None))[1] or []
    out, seen = [], set()
    for lf in leaves:
        if lf[0] != "ret" or lf[1] in seen:
            continue
        seen.add(lf[1])
        m = re.search(r"^declare (?:[\w]+ )*?(i\d+) @%s\(" % re.escape(lf[1]), ssa, re.M)
        bits = int(m.group(1)[1:]) if m else 8 * int(lf[-1])
        width = min(8, max(1, (bits + 7) // 8))
        if _predicate_return(body, lf[1]):
            out.append({"callee": lf[1], "width": width, "max": 1, "rule": "predicate"})
        elif lf[1] in LEN_FAMILY:
            out.append({"callee": lf[1], "width": width, "rule": "extent", "kind": LEN_FAMILY[lf[1]]})
    return out


_CURSOR_GEP = re.compile(r"^getelementptr (?:inbounds )?i8, i8\* (%[\w.$-]+), i\d+ (%[\w.$-]+)$")
_CURSOR_CAST = re.compile(r"^(?:sext|zext|trunc) i\d+ (%[\w.$-]+) to i\d+$")


def _only_compared(lines, x):
    """Whether every use of `x` in the body is an operand of a pointer comparison."""
    use = re.compile(re.escape(x) + r"(?![\w.$-])")
    uses = 0
    for ln in lines:
        t = _DBGRX.sub("", ln.strip())
        if t.startswith(x + " = ") or "@llvm.dbg." in t or not use.search(t):
            continue
        if not re.match(r"^%[\w.$-]+ = icmp ", t):
            return False
        uses += 1
    return uses > 0


def cursor_rules(carve, fn, ssa):
    """A count_bounds entry (rule "cursor") for every captured integer F adds to the start of the target object to
    form a pointer it only compares against (str_end = js + tokens[i].end): the end of what F reads, at most the
    object's size. For a plan that names the location itself (domain_gate.plan_for)."""
    global _CUR_SSA, _POC_LOCS, POC_SOURCE
    fns = _functions(ssa) if ssa else {}
    size = object_size(carve) if carve.target_region in carve.regions else 0
    if fn not in fns or not size:
        return []
    lay = Layout(parse_structs(ssa))
    lines, defs = fns[fn][1], fns[fn][3]
    placed, source = list(_POC_PLACED), POC_SOURCE
    if ssa != _CUR_SSA:
        _POC_LOCS, _CUR_SSA = None, ssa
    if source is not None and (getattr(source[0], "name", None), id(source[1])) not in _POC_READS:
        POC_SOURCE = None                          # no PoC run recorded for these rules alone
    out = []
    try:
        for x in sorted(k for k in defs if isinstance(k, str)):
            m = _CURSOR_GEP.match(_rhs(defs, x))
            if not m or not _only_compared(lines, x):
                continue
            v = m.group(2)
            c = _CURSOR_CAST.match(_rhs(defs, v))
            while c:
                v = c.group(1)
                c = _CURSOR_CAST.match(_rhs(defs, v))
            lm = _LOADRX.match(_rhs(defs, v))
            if not lm or not _int_bytes(lm.group(1)):
                continue
            try:
                base = access_leaves(fns, lay, carve, fn, [m.group(1)])
                idx = access_leaves(fns, lay, carve, fn, [v])
            except (RuntimeError, ValueError, KeyError):
                continue
            if len(base) != 1 or base[0][0] not in ("argptr", "ptr") or int(base[0][-1]) != 0:
                continue
            if len(idx) != 1 or idx[0][0] != "load":
                continue
            _k, r, o, w = idx[0]
            if int.from_bytes(carve.region_bytes(r)[o:o + w], "little") > size or any(
                    b["region"] == r and b["off"] == o for b in out):
                continue
            out.append({"region": r, "off": o, "width": w, "max": int(size), "rule": "cursor"})
    finally:
        _POC_PLACED[:] = placed
        POC_SOURCE = source
    return out


_GEP_ONE = re.compile(r"^getelementptr (?:inbounds )?[^,]+, [^,]+ (%[\w.$-]+), i\d+ (%[\w.$-]+)$")


def arg_offset_rules(carve, fn, ssa):
    """[{"index": K, "width": w, "region": r, "max": m, "rule": "cursor"}] for every integer argument K of F that
    forms, through casts and arithmetic alone, the one index of an address into a carved region: an offset into
    that region, at most the region's size from where the address starts (the offset bound rule). The address may be formed in F or in a callee F's module defines and F passes the argument to
    (tvb_get_guint8(tvb, offset)). The target object, and every other carved region unless
    VP_ARG_OFFSET_TARGET_ONLY=1. An index that also reads memory, and an argument the PoC run holds outside the
    bound, name no rule. For a plan that names the argument (domain_gate.plan_for)."""
    global _CUR_SSA, _POC_LOCS, POC_SOURCE
    import slice as vp_slice
    fns = _functions(ssa) if ssa else {}
    if fn not in fns:
        return []
    lay = Layout(parse_structs(ssa))
    only_target = os.environ.get("VP_ARG_OFFSET_TARGET_ONLY") == "1"
    placed, source = list(_POC_PLACED), POC_SOURCE
    if ssa != _CUR_SSA:
        _POC_LOCS, _CUR_SSA = None, ssa
    if source is not None and (getattr(source[0], "name", None), id(source[1])) not in _POC_READS:
        POC_SOURCE = None                          # no PoC run recorded for these rules alone
    found = {}
    try:
        todo, seen = [(fn, None)], set()
        while todo:
            g, frame = todo.pop()
            if (g, frame) in seen or _fdepth(frame) > 2:
                continue
            seen.add((g, frame))
            _params, lines, _types, defs = fns[g]
            for x in sorted(k for k in defs if isinstance(k, str)):
                m = _GEP_ONE.match(_rhs(defs, x))
                if not m:
                    continue
                try:
                    leaves = access_leaves(fns, lay, carve, g, [m.group(2)], frame)
                except (RuntimeError, ValueError, KeyError):
                    continue
                args = {(int(lf[1]), int(lf[2])) for lf in leaves if lf[0] == "arg"}
                if not args or any(lf[0] != "arg" for lf in leaves):
                    continue
                try:
                    r, o = _locate(fns, lay, carve, g, m.group(1), frame)
                except (RuntimeError, ValueError, KeyError):
                    continue
                if r not in carve.regions or (only_target and r != carve.target_region):
                    continue
                size = carve.size(r) - int(o)
                if size <= 0:
                    continue
                for k, w in args:
                    a = carve.arg(k) or {}
                    v = a.get("value")
                    if a.get("kind") != "int" or v is None or not 0 <= int(v) <= size:
                        continue
                    if k not in found or size < found[k]["max"]:
                        found[k] = {"index": k, "width": w, "region": int(r), "max": int(size), "rule": "cursor"}
            for ln in lines:                       # the callees the module defines, with the call's arguments as frame
                t = _DBGRX.sub("", ln.strip())
                cl = _CALLRX.match(re.sub(r"^%[\w.$-]+ = ", "", t))
                if cl and cl.group(2) in fns and not cl.group(2).startswith("llvm."):
                    todo.append((cl.group(2), (g, tuple(vp_slice._value(a) for a in vp_slice._split_top(cl.group(3))), frame)))
    finally:
        _POC_PLACED[:] = placed
        POC_SOURCE = source
    return [found[k] for k in sorted(found)]


def arg_bound_line(b_):
    """The harness line that holds an arg_offset_rules entry: the integer argument is at most its bound; a negative
    value, huge once unsigned, is excluded with it."""
    return ("    klee_assume((unsigned long long)(uintptr_t)vp_a%d <= %dULL); /* vp_domain_rule: cursor bound */"
            % (int(b_["index"]), int(b_["max"])))


def counter_rules(carve, fn, ssa, fault):
    """counter_bounds for the load leaves of the faulting access at `fault` (line, is_write), whatever plan the
    analysis took. For a plan that names the counter itself (domain_gate.plan_for)."""
    global _CUR_SSA, _POC_LOCS, POC_SOURCE
    import slice as vp_slice
    fns = _functions(ssa) if ssa else {}
    if fn not in fns or not fault:
        return []
    lay = Layout(parse_structs(ssa))
    lines = fns[fn][1]
    acc = vp_slice.crash_access(lines, vp_slice._line_of(
        lines, {m.group(1): int(m.group(2)) for m in vp_slice.DBG_LINE.finditer(ssa)}),
        fault[0], fault[1], vp_slice.cols_of(lines, ssa))
    if acc is None:
        return []
    _i, kind, ptr, size = acc
    values = [ptr] + ([size] if kind.startswith("bulk:") and str(size).startswith("%") else [])
    placed, source = list(_POC_PLACED), POC_SOURCE
    if ssa != _CUR_SSA:
        _POC_LOCS, _CUR_SSA = None, ssa
    if source is not None and (getattr(source[0], "name", None), id(source[1])) not in _POC_READS:
        POC_SOURCE = None                          # no PoC run recorded for these rules alone
    try:
        leaves = access_leaves(fns, lay, carve, fn, values)
        return counter_bounds(fns, lay, carve, fn, leaves)
    except (RuntimeError, ValueError, KeyError):
        return []
    finally:
        _POC_PLACED[:] = placed
        POC_SOURCE = source


_ORDERED = re.compile(r"= icmp (?:u|s)(?:lt|le|gt|ge) \S+ (\S+), (%[\w.$-]+|[^,\s]+)")


def access_strides(lay, defs, ptr):
    """The element sizes the address `ptr` is stepped by: 1, and the element type of every getelementptr on its way
    whose first index is not the constant 0."""
    out, v, seen = {1}, ptr, set()
    while v in defs and v not in seen:
        seen.add(v)
        rhs = _rhs(defs, v)
        m = re.match(r"getelementptr (?:inbounds )?(.*)$", rhs)
        if m:
            ops = _split_top(m.group(1))
            if len(ops) < 3 or not re.search(r"(%[\w.$-]+)$", ops[1].strip()):
                break
            if ops[2].split()[-1] != "0":
                try:
                    out.add(int(lay.size_align(ops[0].strip())[0]))
                except (KeyError, ValueError, TypeError):
                    pass
            v = ops[1].split()[-1]
            continue
        m = re.match(r"(?:bitcast|addrspacecast) .*?(%[\w.$-]+) to ", rhs)
        if not m:
            break
        v = m.group(1)
    return out


_ADDR_INT = re.compile(r"(?:inttoptr|ptrtoint) \S+ (%[\w.$-]+) to |xor i64 (%[\w.$-]+), [0-7]$")
_MUL = re.compile(r"mul (?:nsw |nuw )*i\d+ (%[\w.$-]+), (%[\w.$-]+)$")


def _leaf_set(fns, lay, carve, fn, v):
    """The leaves `v` is computed from, None where one is unresolved."""
    try:
        lv = set(access_leaves(fns, lay, carve, fn, [v]))
    except (RuntimeError, ValueError, KeyError):
        return None
    return None if any(l[0] == "unresolved" for l in lv) else lv


def _uncast(defs, v):
    c = _CURSOR_CAST.match(_rhs(defs, v)) if v in defs else None
    while c:
        v = c.group(1)
        c = _CURSOR_CAST.match(_rhs(defs, v)) if v in defs else None
    return v


def _same_index(fns, lay, carve, fn, a, b):
    """`a` and `b` are one value under casts, or are computed from the same leaves."""
    defs = fns[fn][3]
    if _uncast(defs, a) == _uncast(defs, b):
        return True
    la = _leaf_set(fns, lay, carve, fn, a)
    return bool(la) and la == _leaf_set(fns, lay, carve, fn, b)


def row_strides(fns, lay, carve, fn, ptr):
    """The steps of the address `ptr` that a captured integer scales: (bytes, (region, off, width, value), factor)
    for every getelementptr on its way whose index is the product of `factor` and one captured integer, bytes the
    element size times the captured value. The address is followed through its casts to and from an integer and an
    xor with a constant below 8 (a byte's place in its word)."""
    defs = fns[fn][3]
    out, v, seen = [], ptr, set()
    while v in defs and v not in seen:
        seen.add(v)
        rhs = _rhs(defs, v)
        m = re.match(r"getelementptr (?:inbounds )?(.*)$", rhs)
        if m:
            ops = _split_top(m.group(1))
            if len(ops) < 3 or not re.search(r"(%[\w.$-]+)$", ops[1].strip()):
                break
            idx = _uncast(defs, ops[2].split()[-1])
            mm = _MUL.match(_rhs(defs, idx)) if idx in defs else None
            try:
                each = int(lay.size_align(ops[0].strip())[0]) if mm else 0
            except (KeyError, ValueError, TypeError):
                each = 0
            for k, factor in ((mm.group(1), mm.group(2)), (mm.group(2), mm.group(1))) if each else ():
                lv = _leaf_set(fns, lay, carve, fn, k) or ()
                if len(lv) != 1 or next(iter(lv))[0] != "load":
                    continue
                _k, r, o, w = next(iter(lv))
                val = int.from_bytes(carve.region_bytes(r)[o:o + w], "little")
                if val > 0:
                    out.append((each * val, (r, o, w, val), factor))
            v = ops[1].split()[-1]
            continue
        m = re.match(r"(?:bitcast|addrspacecast) .*?(%[\w.$-]+) to ", rhs) or _ADDR_INT.match(rhs)
        if not m:
            break
        v = m.group(1) or m.group(2)
    return out


def extent_rules(carve, fn, ssa, fault):
    """A count_bounds entry for every captured integer F orders a value against that sits beside a pointer to the
    target object and whose captured value is what is left of that object from the pointer on, in bytes or in
    elements of the faulting access at `fault` (line, is_write): the object's length or count, at most its captured
    value (extent_fields, also for a value of 1 and for a count of elements). A count of rows is one too: its
    captured value times a step a captured integer scales (row_strides) is what is left, and F orders against it
    the step's other factor or a value computed from its leaves; the scaling integer is then at most its captured
    value as well. For a plan that names the location itself (domain_gate.plan_for)."""
    global _CUR_SSA, _POC_LOCS, POC_SOURCE
    import slice as vp_slice
    fns = _functions(ssa) if ssa else {}
    tr = carve.target_region
    if fn not in fns or not fault or tr not in carve.regions:
        return []
    size = object_size(carve)
    beside = {}
    for rid, r in carve.regions.items():
        for pw in r.get("pointers") or []:
            if pw.get("to_region") == tr:
                beside.setdefault(rid, []).append((int(pw["off"]), size - int(pw.get("to_off") or 0)))
    if not beside:
        return []
    lay = Layout(parse_structs(ssa))
    lines, defs = fns[fn][1], fns[fn][3]
    acc = vp_slice.crash_access(lines, vp_slice._line_of(
        lines, {m.group(1): int(m.group(2)) for m in vp_slice.DBG_LINE.finditer(ssa)}),
        fault[0], fault[1], vp_slice.cols_of(lines, ssa))
    if acc is None:
        return []
    strides = access_strides(lay, defs, acc[2])
    compared, against = set(), {}
    for ln in lines:
        m = _ORDERED.search(ln)
        for k, v in enumerate((m.group(1), m.group(2)) if m else ()):
            c = _CURSOR_CAST.match(_rhs(defs, v)) if v in defs else None
            while c:
                v = c.group(1)
                c = _CURSOR_CAST.match(_rhs(defs, v)) if v in defs else None
            lm = _LOADRX.match(_rhs(defs, v)) if v in defs else None
            if lm and _int_bytes(lm.group(1)):
                compared.add(v)
                against.setdefault(v, []).append(m.group(2 - k))
    placed, source = list(_POC_PLACED), POC_SOURCE
    if ssa != _CUR_SSA:
        _POC_LOCS, _CUR_SSA = None, ssa
    if source is not None and (getattr(source[0], "name", None), id(source[1])) not in _POC_READS:
        POC_SOURCE = None                          # no PoC run recorded for these rules alone
    out, rows = [], None
    try:
        for v in sorted(compared):
            try:
                lv = access_leaves(fns, lay, carve, fn, [v])
            except (RuntimeError, ValueError, KeyError):
                continue
            if len(lv) != 1 or lv[0][0] != "load" or lv[0][1] not in beside:
                continue
            _k, r, o, w = lv[0]
            val = int.from_bytes(carve.region_bytes(r)[o:o + w], "little")
            left = [e for p, e in beside[r] if not (o < p + 8 and p < o + w)]
            if val <= 0 or any(b["region"] == r and b["off"] == o for b in out):
                continue
            if not any(val * s == e for e in left for s in strides):
                if rows is None:
                    rows = row_strides(fns, lay, carve, fn, acc[2])
                for s, (sr, so, sw, sval), factor in rows:
                    if sr != r or (so < o + w and o < so + sw) or not any(val * s == e for e in left):
                        continue
                    if not any(_same_index(fns, lay, carve, fn, a, factor) for a in against.get(v) or ()):
                        continue
                    out.append({"region": r, "off": o, "width": w, "max": val})
                    if not any(b["region"] == sr and b["off"] == so for b in out):
                        out.append({"region": sr, "off": so, "width": sw, "max": sval})
                    break
                continue
            out.append(dict({"region": r, "off": o, "width": w, "max": val}, **({"rule": "length"} if val in left else {})))
    finally:
        _POC_PLACED[:] = placed
        POC_SOURCE = source
    return out


def pair_extent_rules(carve):
    """A count_bounds entry for the integer word that follows a pointer to the start of the target object in another
    captured region, a {pointer, length} pair such as resp.data and resp.data_len, where the word's captured value is at
    most the object's extent: the word is at most that extent (a widened location
    stays symbolic under a klee_assume at the object's extent). A word the carve records as a pointer,
    resolved or not, is no length."""
    tr = carve.target_region
    if tr not in carve.regions:
        return []
    size = object_size(carve)
    out = []
    for rid, r in sorted(carve.regions.items()):
        if rid == tr:
            continue
        ptrs = [int(q["off"]) for q in (r.get("pointers") or []) + (r.get("unresolved_pointers") or [])]
        try:
            data = carve.region_bytes(rid)
        except (KeyError, OSError, ValueError):
            continue
        for pw in r.get("pointers") or []:
            if pw.get("to_region") != tr or int(pw.get("to_off") or 0) != 0:
                continue
            o = int(pw["off"]) + 8
            if o + 8 > len(data) or any(q < o + 8 and o < q + 8 for q in ptrs):
                continue
            val = int.from_bytes(data[o:o + 8], "little")
            if val <= size:
                out.append({"region": rid, "off": o, "width": 8, "max": size, "rule": "pair extent"})
    return out


def with_pair_extent(carve, plan):
    """The plan with pair_extent_rules added to its extent_rules, a location an earlier rule already bounds left as
    that rule has it."""
    try:
        pex = pair_extent_rules(carve)
    except Exception:
        return plan
    have = list(plan.get("extent_rules") or [])
    add = [x for x in pex if not any(int(y["region"]) == x["region"] and int(y["off"]) == x["off"] for y in have)]
    if add:
        plan["extent_rules"] = have + add
    return plan


def ret_rules(carve, fn, ssa):
    """ret_bounds for every callee the PoC run recorded a return of: the bounds a plan that names its own return
    leaves takes (domain_gate.plan_for)."""
    recs = (carve.d.get("calls") or {}).get("records") or {}
    leaves = []
    for g in sorted(recs):
        r = next((x for x in recs[g] or [] if x.get("ret")), None)
        if r is not None:
            leaves.append(("ret", g, 0, len(bytes.fromhex(r["ret"]))))
    return ret_bounds(_functions(ssa), carve, fn, leaves, ssa) if ssa and leaves else []


def count_bounds(carve, leaves):
    """Bounds on the leaves that describe an object. A count: a captured integer beside the pointer to an array the faulting
    access walks element by element (a criteria hop with "each": Tables->nCurves beside
    Tables->TheCurves), whose captured value is the carved array's element count, counts that
    array. A larger count would read past the allocation the program made for it, so it is at most the captured count; a smaller one is a
    shorter use of the same array. [{"region", "off", "width", "max"}]."""
    out = []
    for rule in carve.d.get("criteria") or []:
        a = carve.arg((rule.get("root") or {}).get("param", -1)) or {}
        if a.get("kind") != "ptr" or a.get("to_region") is None:
            continue
        hops, rid, prev = rule.get("hops") or [], int(a["to_region"]), None
        for k, h in enumerate(hops):
            if h.get("each") and prev is not None and rid in carve.regions:
                count = int(carve.regions[rid]["size"]) // int(h["each"])
                pr, poff = prev
                for lf in leaves:
                    if lf[0] != "load" or lf[1] != pr or (lf[2] < poff + 8 and poff < lf[2] + lf[3]):
                        continue
                    v = int.from_bytes(carve.region_bytes(pr)[lf[2]:lf[2] + lf[3]], "little")
                    b = {"region": pr, "off": lf[2], "width": lf[3], "max": count}
                    if v == count and count > 0 and b not in out:
                        out.append(b)
                break
            w = carve.pointer_at(rid, int(h["off"])) if rid in carve.regions else None
            if not w or w.get("to_region") is None or int(w.get("to_off") or 0):
                break
            prev, rid = (rid, int(h["off"])), int(w["to_region"])
    # A field beside the pointer to the target object describes that object (its length, row
    # stride or count: leptonica's pix->wpl beside pix->data). A larger value than
    # the captured one describes a larger object than the one the program allocated, so the
    # access runs off the carved object in every version alike; it is at most its captured value.
    tr = carve.target_region
    for rid, r in carve.regions.items():
        for pw in r.get("pointers") or []:
            if pw.get("to_region") != tr or int(pw.get("to_off") or 0):
                continue
            poff = int(pw["off"])
            for lf in leaves:
                if lf[0] != "load" or lf[1] != rid or (lf[2] < poff + 8 and poff < lf[2] + lf[3]):
                    continue
                v = int.from_bytes(carve.region_bytes(rid)[lf[2]:lf[2] + lf[3]], "little")
                b = {"region": rid, "off": lf[2], "width": lf[3], "max": v}
                if v > 0 and not any(x["region"] == rid and x["off"] == lf[2] for x in out):
                    out.append(b)
    return out


# --------------------------------------------------------------------------- #
# The object extent: one object of the program's own allocator inside the block.
# --------------------------------------------------------------------------- #

REGION_ALLOC_CAP = 16 << 20       # a truncated region is allocated whole up to this


def region_alloc_size(r):
    """The bytes a non-target region is allocated with: its allocation's size where the capture cut it short
    (truncated, or capped with the allocation's size known), else what was captured."""
    sz, a = int(r.get("size") or 0), int(r.get("alloc_size") or 0)
    if a > sz and a <= REGION_ALLOC_CAP:
        return a
    return sz


def object_size(carve):
    """The sink object's size: a split carve's object, else the report's, else the target region's."""
    sp = carve.d.get("split") or {}
    return int(sp.get("size") or carve.d["crash"].get("object_size")
               or (carve.regions.get(carve.target_region) or {}).get("size") or 0)


def extent_rejection(carve, plan):
    """Why the carve's object_extent cannot be the sink object, or None.

    The program evaluated the agent's expressions; nothing the agent said is trusted. The
    object must start exactly where `plan` (derived over the whole block) puts the indexed
    array, lie inside the block, hold one element and less than the whole block, and leave
    the reported fault address outside it."""
    ext = carve.d.get("object_extent") or {}
    if ext.get("error") or ext.get("addr") is None or ext.get("size") is None:
        return ("the program did not evaluate the expressions: %s"
                % (ext.get("error") or "the carve records no measurement"))
    ix = plan.get("index") or {}
    if ix.get("array_base_off") is None:
        return "the faulting access indexes no array, so no object extent applies"
    tr = carve.target_region
    base, rsize = int(carve.regions[tr]["base_addr"]), int(carve.regions[tr]["size"])
    addr, size, stride = int(ext["addr"]), int(ext["size"]), int(ix["stride"])
    want = base + int(ix["array_base_off"])
    if addr != want:
        where = ("block offset %d" % (addr - base) if base <= addr < base + rsize
                 else "an address outside the %d-byte block" % rsize)
        return ("the pointer expression evaluates to %s, and the array the faulting access "
                "indexes starts at block offset %d" % (where, want - base))
    off = addr - base
    if off + size > rsize:
        return ("the size expression evaluates to %d bytes, and an object of that size at block "
                "offset %d runs past the %d-byte block" % (size, off, rsize))
    if size < stride:
        return ("the size expression evaluates to %d bytes, less than one %d-byte element"
                % (size, stride))
    if size >= rsize:
        return ("the size expression evaluates to %d bytes, the whole %d-byte block, so it "
                "bounds no object inside it" % (size, rsize))
    fault = (carve.d.get("faulting") or {}).get("fault_addr")
    if fault is None:
        return "the carve records no fault address to check the object against"
    if addr <= int(fault) < addr + size:
        return ("the reported fault address lies inside the %d-byte object at block offset %d, "
                "so the object does not explain the reported overflow" % (size, off))
    return None


def split_carve(carve, block_id=None, span=None):
    """The carve with the target region narrowed to its object_extent (validated first), or to
    `span`, the (offset, size) report_span gives.

    The sink object is the sub-range [off, off+size) of the reported block; the block becomes
    an ordinary region, of its own size and offsets, with the sub-range zeroed. A pointer word
    moves with the object holding it, and every pointer word and argument into the sub-range is
    relocated to the sink at (target - off); the rest into the block go to the block. The
    deciding bytes move with their object, since analyse() reads them through the relocated
    words. `block_id` gives the block region's id (a candidate's own carve, under the contract's ids)."""
    import copy
    tr = carve.target_region
    old = carve.regions[tr]
    base, rsize = int(old["base_addr"]), int(old["size"])
    if span is None:
        ext = carve.d["object_extent"]
        off, size = int(ext["addr"]) - base, int(ext["size"])
    else:
        off, size = int(span[0]), int(span[1])
    bid = max(carve.regions) + 1 if block_id is None else int(block_id)
    if bid in carve.regions:
        raise ValueError("region %d is taken; the block cannot take that id" % bid)

    def into(r, o):
        if r != tr:
            return r, o
        return (tr, o - off) if off <= o < off + size else (bid, o)

    def moved(words):
        out = []
        for w in words or []:
            w = dict(w)
            if w.get("to_region") is not None:
                w["to_region"], w["to_off"] = into(int(w["to_region"]), int(w["to_off"]))
            out.append(w)
        return out

    d = copy.deepcopy(carve.d)
    raw = carve.region_bytes(tr)
    hole = bytearray(raw)
    hole[off:off + size] = bytes(size)
    sink_ptrs, block_ptrs, sink_unres, block_unres = [], [], [], []
    for w in moved(old.get("pointers")):
        (sink_ptrs if off <= int(w["off"]) < off + size else block_ptrs).append(w)
    for w in old.get("unresolved_pointers") or []:
        (sink_unres if off <= int(w["off"]) < off + size else block_unres).append(dict(w))
    for w in sink_ptrs + sink_unres:
        w["off"] = int(w["off"]) - off
    sink = dict(old, size=size, alloc_size=size, truncated=False, base_addr=str(base + off),
                bytes_inline=raw[off:off + size].hex(), bytes_file=None,
                pointers=sink_ptrs, unresolved_pointers=sink_unres)
    block = dict(old, id=bid, role="block", bytes_inline=bytes(hole).hex(), bytes_file=None,
                 pointers=block_ptrs, unresolved_pointers=block_unres)
    regions = []
    for r in d["regions"]:
        if r["id"] == tr:
            regions.append(sink)
        else:
            r["pointers"] = moved(r.get("pointers"))
            regions.append(r)
    regions.append(block)
    d["regions"] = regions
    for a in d.get("args") or []:
        if a.get("kind") == "ptr" and a.get("to_region") is not None:
            a["to_region"], a["to_off"] = into(int(a["to_region"]), int(a.get("to_off", 0)))
    f = d.get("faulting") or {}
    if f.get("in_region") is not None:
        f["in_region"], f["in_region_off"] = into(int(f["in_region"]), int(f["in_region_off"]))
    d["split"] = {"region": tr, "off": off, "size": size, "block_region": bid,
                  "reported_size": int(carve.d["crash"].get("object_size") or rsize),
                  **({"by": "report", "region_size": rsize} if span is not None else {})}
    return Carve(d, carve.root)


def report_span(carve):
    """(offset, size) of the report's object inside a wider carved target region it does not
    start, or None. The report says where the object lies from the fault: P bytes to the right
    of an N-byte object puts its start at fault - P - N, P bytes to the left at fault + P.
    A
    region the object starts is cut at its size (emit_harness)."""
    d = carve.d
    cr = d.get("crash") or {}
    if d.get("split") or d.get("object_extent") or cr.get("reported_object"):
        return None
    r = carve.regions.get(carve.target_region)
    size, fa = int(cr.get("object_size") or 0), (d.get("faulting") or {}).get("fault_addr")
    if r is None or size <= 0 or fa is None or cr.get("past_bytes") is None or cr.get("side") not in ("left", "right"):
        return None
    base, rsize = int(r["base_addr"]), int(r["size"])
    lo = int(fa) - int(cr["past_bytes"]) - size if cr["side"] == "right" else int(fa) + int(cr["past_bytes"])
    off = lo - base
    if rsize <= size or not 0 < off <= rsize - size:
        return None
    return off, size


def narrow_to_report(carve):
    """The carve split to the report's object where report_span places it inside the target region."""
    sp = report_span(carve)
    return split_carve(carve, span=sp) if sp else carve


def extent_record(carve):
    """What a split carve's plan, carve_plan.json and the contract record of the object extent."""
    sp, ext = carve.d["split"], carve.d.get("object_extent") or {}
    return {"object_size": sp["size"], "object_size_reported": sp["reported_size"],
            "off": sp["off"], "block_region": sp["block_region"], "pointer": ext.get("pointer"),
            "size_expr": ext.get("size_expr"), "evidence": ext.get("evidence"),
            **({"by": "report", "region_size": sp["region_size"]} if sp.get("by") == "report" else {})}


def assume_for(base_off, stride, field_off, acc_width, size, rz, max_idx):
    """The mechanical assume for an access at base_off + idx*stride + field_off.

    None where no domain index takes the access past obj_end = size + rz. Otherwise
    the assume 0 <= idx <= limit, which keeps every admitted access in [base, obj_end),
    with the admitted indices whose access the gate scores as a violation (past `size`,
    inside the redzone). Returns (assume or None, finding or None); the finding says
    when no admitted index is a violation, so the domain cannot hold the crash.
    """
    if stride <= 0 or base_off + max_idx * stride + field_off + acc_width <= size + rz:
        return None, None
    limit = (size + rz - base_off - field_off - acc_width) // stride
    caught = [i for i in range(0, max(limit, -1) + 1)
              if base_off + i * stride + field_off + acc_width > size]
    asm = {"base_off": base_off, "stride": stride, "field_off": field_off,
           "acc_width": acc_width, "size": size, "rz": rz, "limit": limit,
           "violating_admitted": caught}
    if caught:
        return asm, None
    i0, past = _first_past(base_off, stride, field_off, acc_width, size)
    return asm, ("no admitted index puts the %d-byte access inside the redzone window: "
                 "the first index whose field reaches past the %d-byte object's end is %d, "
                 "and its field starts %d byte(s) past the end, beyond VP_RZ=%d"
                 % (acc_width, size, i0, past, rz))


def _first_past(base_off, stride, field_off, width, size):
    """(index, how far past the object's end its field starts) for the first element
    whose `width`-byte field reaches past the end."""
    i = max(0, (size - base_off - field_off - width) // stride + 1)
    return i, base_off + i * stride + field_off - size


def _rhs(defs, v):
    return re.sub(r',?\s*!dbg ![0-9]+', '', defs.get(v, ""))


def _through_int_casts(defs, v):
    """Follow sext/zext/trunc back to the value they widen or narrow."""
    for _ in range(16):
        m = re.match(r'(?:sext|zext|trunc) \S+ (%[\w.$-]+) to ', _rhs(defs, v))
        if not m:
            return v
        v = m.group(1)
    return v


def eval_location(defs, lay, v, params_ssa, carve, depth=0):
    """Where pointer `v` points in the carved state: (region, offset).

    Builds the access path with carvecrit.access_chain (the one chain builder the capture
    probe follows too, so a carved rule always resolves: no drift) and resolves it against
    the carve. The root is a carve argument; each hop reads the recorded pointer word at its
    offset in the current object; the terminal is the last object plus the trailing offset.
    A dynamic index, a global or an unresolved word stops it with the reason.
    """
    import carvecrit
    try:
        root, hops, term_off, _ct, dyn, _dt = carvecrit.access_chain(defs, lay, v, params_ssa)
    except ValueError as e:
        raise RuntimeError(str(e))
    if dyn:
        raise RuntimeError("%s is reached through a dynamic index (%s)" % (v, dyn[0]))
    return carvecrit.resolve_chain(root, hops, term_off, carve, lay)


def _type_bytes(ty, lay):
    """Byte width of an LLVM type as a scalar, or the access size for a pointer."""
    ty = ty.strip()
    m = re.fullmatch(r'i(\d+)', ty)
    if m:
        return (int(m.group(1)) + 7) // 8
    try:
        return lay.size_align(ty)[0]
    except Exception:
        return 8


def _vp_rz():
    try:
        return int(os.environ.get("VP_RZ", "8"))
    except ValueError:
        return 8


def _rz_max():
    """The widest redzone a carve may ask for (VP_RZ_MAX, default one page)."""
    try:
        return int(os.environ.get("VP_RZ_MAX", "4096"))
    except ValueError:
        return 4096


def _split_max():
    """The most index values the harness splits paths on (VP_SPLIT_MAX, default 4096)."""
    try:
        return int(os.environ.get("VP_SPLIT_MAX", "4096"))
    except ValueError:
        return 4096


def _round8(n):
    return max(0, (int(n) + 7) // 8 * 8)


# --------------------------------------------------------------------------- #
# Orchestration: carve + target dir -> harness.c and reply_<t>.md
# --------------------------------------------------------------------------- #

def _signature(target_dir, name):
    for p in (os.path.join(target_dir, "%s.json" % name),
              os.path.join(target_dir, name, "%s.json" % name)):
        if os.path.exists(p):
            d = json.load(open(p))
            return {"ret": d["ret"], "params": [list(x) for x in d["params"]],
                    "tags": (d.get("signature") or {}).get("tags") or [],
                    "headers": list(d.get("headers") or [])}
    raise FileNotFoundError("no target json for %s under %s" % (name, target_dir))


def reply_text(harness_c, closure_text):
    """The reply the tool consumes: two fenced c blocks, named by a first-line
    comment, which synthesize.extract_files parses."""
    cl = closure_text if closure_text.strip() else "/* closure.h */\n"
    if not cl.lstrip().startswith(("/* closure.h", "//")):
        cl = "/* closure.h */\n" + cl
    return "```c\n%s\n```\n\n```c\n%s\n```\n" % (harness_c.rstrip("\n"), cl.rstrip("\n"))


def generate(carve_dir, target_dir, out_dir, closure_path, n_job, tool_src=None):
    """Read the carve and the target, derive the plan, write harness.c and the
    reply file. The closure is the kept one (the final-run reply's closure.h), which
    must also be the target's closure.h so the module compiles for the slice.
    Returns the paths written."""
    carve = Carve.load(carve_dir)
    name = carve.d["target"]
    sig = _signature(target_dir, name)
    closure = open(closure_path).read()
    placed = os.path.join(target_dir, name, "closure.h")
    if not os.path.exists(placed) or open(placed).read() != closure:
        raise RuntimeError("%s is not the kept closure; the module would compile against "
                           "another one" % placed)
    plan, env = analyse(target_dir, carve, n_job, tool_src=tool_src)
    if carve.d.get("object_extent"):
        why = extent_rejection(carve, plan)
        if why:
            raise RuntimeError("the carve's object extent is refused: " + why)
        carve = split_carve(carve)
        plan, env = analyse(target_dir, carve, n_job, tool_src=tool_src)
    os.makedirs(out_dir, exist_ok=True)
    blob_dir = os.path.abspath(out_dir)
    harness = emit_harness(carve, plan, closure, sig, blob_dir=blob_dir)
    write_region_blobs(carve, blob_dir)
    hpath = os.path.join(out_dir, "harness.c")
    rpath = os.path.join(out_dir, "reply_%s.md" % name)
    with open(hpath, "w") as fh:
        fh.write(harness)
    with open(rpath, "w") as fh:
        fh.write(reply_text(harness, closure))
    with open(os.path.join(out_dir, "plan_%s.json" % name), "w") as fh:
        json.dump({"plan": plan, "domain": env.get("domain"),
                   "env_status": env.get("status")}, fh, indent=1, default=str)
    return {"harness": hpath, "reply": rpath}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--carve", required=True, help="the carve directory (carve.json + region_*.bin)")
    ap.add_argument("--target", required=True, help="the target set directory (json + closure.h)")
    ap.add_argument("--out", required=True, help="where to write harness.c and reply_<t>.md")
    ap.add_argument("--closure", required=True, help="the kept closure.h (the final-run reply's)")
    ap.add_argument("--n", type=int, required=True, help="the job's N (the VP_N the engine passes)")
    ap.add_argument("--tool-src", default=os.environ.get("VP_TOOL_SRC"),
                    help="the tool's src/ for slice and oracle (default: on PYTHONPATH)")
    a = ap.parse_args()
    paths = generate(a.carve, a.target, a.out, a.closure, a.n, tool_src=a.tool_src)
    for k, v in paths.items():
        print("%-8s %s" % (k, v))


if __name__ == "__main__":
    main()
