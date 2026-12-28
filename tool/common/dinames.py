"""dinames.py -- source names (`ctx->size`) for the structural paths patchdeps reports
(`param 1.0.2`), from -O0 -g debug info. A name is returned only when the walk lands on
exactly one member. Bitfields sharing a storage unit are grouped as the one LLVM element
they compile to, and the grouping is used only when it matches the LLVM element count:

    struct S { unsigned a : 3; unsigned b : 5; unsigned c; char arr[8]; };
    %struct.S = type { i8, i32, [8 x i8] }       three elements
    elements: !{a, b, c, arr}                    four members
"""
from __future__ import annotations
import re

_MD = re.compile(r"^!(\d+) = (?:distinct )?!(\w+)\((.*)\)$")
_TUPLE = re.compile(r"^!(\d+) = !\{(.*)\}$")
_REF = re.compile(r"!(\d+)")
_TYPEDEF_TAGS = ("DW_TAG_typedef", "DW_TAG_const_type", "DW_TAG_volatile_type",
                 "DW_TAG_restrict_type", "DW_TAG_atomic_type")


def _fields(body: str):
    """The `name: value` pairs of one metadata node, values left as written."""
    out, depth, key, buf = {}, 0, None, []
    i = 0
    while i < len(body):
        c = body[i]
        if c in "({[":
            depth += 1
        elif c in ")}]":
            depth -= 1
        if depth == 0 and c == ":" and key is None:
            key = "".join(buf).strip()
            buf = []
            i += 1
            continue
        if depth == 0 and c == "," and key is not None:
            out[key] = "".join(buf).strip()
            key, buf = None, []
            i += 1
            continue
        buf.append(c)
        i += 1
    if key is not None:
        out[key] = "".join(buf).strip()
    return out


class Debug:
    """The module's debug metadata, and the LLVM struct types beside it."""

    def __init__(self, ll: str):
        self.node, self.tuple, self.struct = {}, {}, {}
        for line in ll.split("\n"):
            m = _MD.match(line)
            if m:
                self.node[m.group(1)] = (m.group(2), _fields(m.group(3)))
                continue
            m = _TUPLE.match(line)
            if m:
                self.tuple[m.group(1)] = _REF.findall(m.group(2))
                continue
            m = re.match(r"^(%[\w.$\-]+) = type <?\{(.*)\}>?$", line)
            if m:
                self.struct[m.group(1)] = _split_top(m.group(2))

    # ---- walking types -------------------------------------------------------
    def _n(self, ref):
        return self.node.get(ref.lstrip("!")) if ref else None

    def _strip(self, ref):
        """Past typedefs and qualifiers to the type that has a shape."""
        for _ in range(16):
            n = self._n(ref)
            if not n:
                return None
            kind, f = n
            if kind == "DIDerivedType" and f.get("tag") in _TYPEDEF_TAGS:
                ref = f.get("baseType", "")
                continue
            return ref
        return None

    def _pointee(self, ref):
        ref = self._strip(ref)
        n = self._n(ref or "")
        if n and n[0] == "DIDerivedType" and n[1].get("tag") == "DW_TAG_pointer_type":
            return self._strip(n[1].get("baseType", ""))
        return ref

    def params(self, fn: str):
        """{argument index, zero based: (name, type ref)} for one function."""
        out = {}
        for kind, f in self.node.values():
            if kind != "DILocalVariable" or "arg" not in f:
                continue
            sp = self._n(f.get("scope", ""))
            if not sp or sp[0] != "DISubprogram" or sp[1].get("name", "").strip('"') != fn:
                continue
            out[int(f["arg"]) - 1] = (f.get("name", "").strip('"'), f.get("type", ""))
        return out

    def _members(self, ref):
        """Debug members of a struct or union, or None."""
        n = self._n(ref or "")
        if not n or n[0] != "DICompositeType":
            return None
        if n[1].get("tag") not in ("DW_TAG_structure_type", "DW_TAG_union_type"):
            return None
        elems = self.tuple.get(n[1].get("elements", "").lstrip("!"))
        if elems is None:
            return None
        out = []
        for e in elems:
            m = self.node.get(e)
            if m and m[0] == "DIDerivedType" and m[1].get("tag") == "DW_TAG_member":
                out.append(m[1])
        return out or None

    def _llvm_elements(self, ref):
        """How many elements the LLVM type for this struct has, or None."""
        n = self._n(ref or "")
        if not n:
            return None
        name = (n[1].get("name") or "").strip('"')
        if not name:
            return None
        cand = [k for k in self.struct
                if re.fullmatch(r"%(?:struct|union)\." + re.escape(name) + r"(?:\.\d+)?", k)]
        return len(self.struct[cand[0]]) if len(cand) == 1 else None

    def _grouped(self, ref):
        """Debug members grouped as the LLVM type packs them, or None when the
        grouping cannot be trusted. Each run of bitfields sharing a storage unit is
        the single element it compiles to."""
        members = self._members(ref)
        if not members:
            return None
        groups, run = [], None
        for m in members:
            bit = "DIFlagBitField" in (m.get("flags") or "")
            if bit and run is not None:
                run.append(m)
                continue
            if bit:
                run = [m]
                groups.append(run)
                continue
            run = None
            groups.append([m])
        want = self._llvm_elements(ref)
        if len(groups) != len(members) and (want is None or want != len(groups)):
            return None                  # a merge this cannot confirm
        if want is not None and want != len(groups):
            return None                  # the packing is not what this assumes
        return groups

    def resolve(self, fn: str, param: int, path):
        """`ctx->size` for one structural path, or None when it is not certain.

        `path` is the getelementptr indices patchdeps collected. The first index of a
        pointer walk selects the pointee and carries no field, so it is dropped.
        """
        ps = self.params(fn)
        if param not in ps:
            return None
        name, ty = ps[param]
        if not name:
            return None
        idx = [int(i) for i in path]
        if not idx:
            return name
        if idx[0] != 0:
            return None                  # an element of an array of structs, unnamed
        cur, arrow = self._pointee(ty), "->"
        out = name
        for i in idx[1:]:
            groups = self._grouped(cur)
            if not groups or i >= len(groups):
                return None
            group = groups[i]
            if len(group) != 1:
                return None              # several bitfields share this unit
            member = group[0]
            mname = (member.get("name") or "").strip('"')
            if not mname:
                return None
            out += arrow + mname
            arrow = "."
            cur = self._strip(member.get("baseType", ""))
        return out


    def access(self, fn: str, param: int, path):
        """(offset, width, root is a pointer) in bytes of an integer member reached by a
        structural path, or None for a bitfield, an aggregate, a non-byte width or an
        unsettled member."""
        ps = self.params(fn)
        if param not in ps:
            return None
        ty = ps[param][1]
        idx = [int(i) for i in path]
        inner = self._pointee(ty)
        is_ptr = inner != self._strip(ty)
        if not idx:
            return (0, self._width(ty), False) if self._int_scalar(ty) else None
        if idx[0] != 0 or not is_ptr:
            return None                  # only a walk through a pointer parameter
        cur, off = inner, 0
        for i in idx[1:]:
            groups = self._grouped(cur)
            if not groups or i >= len(groups) or len(groups[i]) != 1:
                return None
            member = groups[i][0]
            if "DIFlagBitField" in (member.get("flags") or ""):
                return None              # not on a byte boundary
            bits = member.get("offset", "0")
            if not bits.isdigit() or int(bits) % 8:
                return None
            off += int(bits) // 8
            cur = self._strip(member.get("baseType", ""))
        if not self._int_scalar(cur):
            return None
        w = self._width(cur)
        return (off, w, True) if w else None

    def _width(self, ref):
        """Bytes of a scalar type, or None when it is not a usable width."""
        n = self._n(self._strip(ref) or "")
        if not n:
            return None
        bits = n[1].get("size")
        if not bits or not bits.isdigit():
            return None
        b = int(bits)
        return b // 8 if b in (8, 16, 32, 64) else None

    def _int_scalar(self, ref):
        """Whether this is one integer; a pointer is excluded, since patchdeps maps a load
        through it to the field's own path."""
        n = self._n(self._strip(ref) or "")
        return bool(n) and self._scalar(ref) and not (
            n[0] == "DIDerivedType" and n[1].get("tag") == "DW_TAG_pointer_type")

    def _scalar(self, ref):
        """Whether this type is one integer, enum or pointer; floats are excluded."""
        n = self._n(self._strip(ref) or "")
        if not n:
            return False
        if n[0] == "DIDerivedType":
            return n[1].get("tag") == "DW_TAG_pointer_type"
        if n[0] == "DIBasicType":
            enc = n[1].get("encoding", "")
            return enc in ("DW_ATE_signed", "DW_ATE_unsigned", "DW_ATE_signed_char",
                           "DW_ATE_unsigned_char", "DW_ATE_boolean")
        return n[0] == "DIEnumerationType" or (
            n[0] == "DICompositeType" and n[1].get("tag") == "DW_TAG_enumeration_type")


def _split_top(s: str):
    """Comma separated at depth zero."""
    out, depth, buf = [], 0, []
    for c in s:
        if c in "({[<":
            depth += 1
        elif c in ")}]>":
            depth -= 1
        if c == "," and depth == 0:
            out.append("".join(buf).strip())
            buf = []
            continue
        buf.append(c)
    if "".join(buf).strip():
        out.append("".join(buf).strip())
    return out


def render(ll: str, fn: str, names):
    """{structural name: source name} for those that resolve, the rest left out."""
    try:
        dbg = Debug(ll)
    except Exception:
        return {}
    out = {}
    for n in names:
        m = re.match(r"^param (\d+)((?:\.\d+)*)$", n)
        if not m:
            continue
        path = [p for p in m.group(2).split(".") if p]
        try:
            got = dbg.resolve(fn, int(m.group(1)), path)
        except Exception:
            got = None
        if got:
            out[n] = got
    return out
