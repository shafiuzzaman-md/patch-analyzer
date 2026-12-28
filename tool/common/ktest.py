"""Read a KLEE .ktest: the path's witness input and its predicate record."""
from __future__ import annotations
import struct

VP_MAGIC     = 0x56505231      # must match wrapper.py
VP_WIN_MAGIC = 0x56505731      # the candidate's window record, wrapper.py

# The engine's own symbolic objects. Everything else in a ktest is the harness's
# input, which is what a witness is read from and what a count is projected onto.
RECORD_OBJECTS = ("vp_rec", "vp_win", "vp_cov", "vp_dep", "vp_cut", "vp_reached", "vp_mfail", "vp_past", "vp_hvr", "vp_retp",
                  "vp_ret")
# the havoc stubs' values (runtime/vp_havoc.c): not inputs, a count is not projected onto them
HAVOC_PREFIX = "vp_hv_"
# A variable a candidate's change reads, made symbolic in the judging harness and NOT an input of the contract's
# domain: a count projects it out, as it does a havoc stub's value, so the domain stays the vulnerability
# contract's and an input is divergent where some value of these makes the candidate differ.
# The name is also replaygen's captured-state rule: an object called vp_impact or
# vp_intro_* is filled with zero on a concrete replay, which is what lets one harness text serve the native run
# and the symbolic one. Changing it away from a vp_intro_ name would make a native run fill it with 0xAA and
# report the run unvalued.
PATCH_VAR_PREFIX = "vp_intro_pv"
RECORD_BYTES = 12              # sizeof(struct vp_record) in wrapper.py


def read(path):
    """Return [(name, bytes)] for one .ktest, in creation order."""
    with open(path, "rb") as f:
        blob = f.read()
    if blob[:5] not in (b"KTEST", b"BOUT\n"):
        raise ValueError(f"{path}: not a ktest file")
    off = 5

    def u32():
        nonlocal off
        if off + 4 > len(blob):
            raise ValueError(f"{path}: truncated")
        v = struct.unpack_from(">I", blob, off)[0]
        off += 4
        return v

    def take(n):
        nonlocal off
        if n > len(blob) - off:
            raise ValueError(f"{path}: declares {n} bytes, {len(blob) - off} remain")
        b = blob[off:off + n]; off += n
        return b

    version = u32()
    if not 1 <= version <= 3:
        raise ValueError(f"{path}: version {version} is not one this reader knows")
    for _ in range(u32()):                  # argv, skipped
        take(u32())
    if version >= 2:                        # symArgvs and symArgvLen, added in v2
        u32(); u32()
    out = []
    for _ in range(u32()):
        # A name is a label, not data: bytes outside UTF-8 or a NUL pad must not
        # stop the objects behind it from being read.
        name = take(u32()).decode(errors="replace").rstrip("\x00")
        out.append((name, take(u32())))
    return out


def record(objs, name="vp_rec", magic=VP_MAGIC):
    """Decode the last record, or None if the path ended before it was written.

    The last one only: the magic is set last, so a path cut short mid-write carries
    an unset magic.
    """
    for nm, b in reversed(objs):
        if nm != name:
            continue
        if len(b) < RECORD_BYTES:
            return None
        got, hit, viol_v, viol_p, eq, unsound, nobs, ret_eq, mem_eq = \
            struct.unpack_from("<I8B", b, 0)
        if got != magic:
            return None
        # ret_eq is kept as written: 0 differ, 1 equal, 2 not comparable (wrapper.py).
        return {"hit": bool(hit), "viol_v": bool(viol_v), "viol_p": bool(viol_p),
                "eq": bool(eq), "unsound": bool(unsound), "nobs": nobs,
                "ret_eq": ret_eq, "mem_eq": bool(mem_eq)}
    return None


RET_BYTES = 20                 # sizeof(struct vp_ret) in wrapper.py


def ret_record(objs):
    """Both versions' return values and hit flags on this path, {have, width, hit_v, hit_p, ret_v, ret_p}
    with the returns as integers of the recorded width (None for a void function), or None where the run did not
    write them."""
    for nm, b in reversed(objs):
        if nm != "vp_ret" or len(b) < RET_BYTES:
            continue
        have, width = bool(b[0]), min(b[1], 8)
        return {"have": have, "width": width, "hit_v": bool(b[2]), "hit_p": bool(b[3]),
                "ret_v": int.from_bytes(b[4:4 + width], "little") if have else None,
                "ret_p": int.from_bytes(b[12:12 + width], "little") if have else None}
    return None


def window(objs):
    """The candidate's window record, or None if its window never closed.

    viol_p and hit are the candidate's own; the comparison fields are not measured
    here and come back False.
    """
    return record(objs, "vp_win", VP_WIN_MAGIC)


def m_failed(objs):
    """The variants (0 vulnerable, 1 candidate) whose access failed M inside the redzone on
    this path before it ended (vp_probes.c writes "vp_mfail" as variant + 1)."""
    return {b[0] - 1 for nm, b in objs if nm == "vp_mfail" and b and b[0]}


def witness(objs, name="nptr"):
    """The concrete input bytes this path stands for."""
    for nm, b in objs:
        if nm == name:
            return b
    return b""
