#!/usr/bin/env python3
"""bounds.py -- a bounded contract's checks, plan and family.

A harness that declares bounded sizes (bounded.py) is derived and judged at the plan's values of t:
K fit points below a check value, every one an ordinary contract built at its t. This module
checks the declarations and the constant rule (B0, B1), plans the t values, derives the family
and writes <synth dir>/bounds.json.

    bounds.py derive-family N [harness]     derive the contract at every planned t, then the master
    bounds.py check [harness]               the static checks, printed
"""
from __future__ import annotations
import difflib
import json
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
import bounded                                              # noqa: E402

PREFIX = "BOUND: "
_ICMP = re.compile(r"=\s*icmp\s+(\w+)\s+(i\d+)\s+([^,]+),\s*([^,!]+?)\s*(?:,\s*!dbg\s+(![0-9]+))?\s*$")
_SWITCH = re.compile(r"^\s*switch\s+(i\d+)\s+[^,]+,\s*label[^\[]*\[(.*?)\](?:,\s*!dbg\s+(![0-9]+))?", re.S)
_CASE = re.compile(r"i\d+\s+(-?\d+),\s*label")
_DILOC = re.compile(r"^(![0-9]+) = !DILocation\(line: (\d+)", re.M)
_DEFINE = re.compile(r"^define [^@]*@([\w.$-]+)\(")
_LIT = re.compile(r"^-?\d+$")


def _signed(v, bits):
    """An IR integer literal read as its unsigned value at `bits` (clang prints them signed)."""
    return v % (1 << bits) if v < 0 else v


def literal_sites(ll, functions=None, lines=None):
    """Integer literals compared on the given lines (all lines where None) of the given functions
    (all where None) of one module's IR: [{"function", "line", "value", "pred", "bits"}]. Both the
    literal as written and, for a negative one, its unsigned reading at the compared width count."""
    locs = {k: int(v) for k, v in _DILOC.findall(ll)}
    out, fn, pending = [], None, ""
    for raw in ll.split("\n"):
        d = _DEFINE.match(raw)
        if d:
            fn = d.group(1)
            continue
        if raw.startswith("}"):
            fn = None
            continue
        if fn is None or (functions is not None and fn not in functions):
            continue
        m = _ICMP.search(raw)
        if m:
            pred, ty, a, b, dbg = m.groups()
            line = locs.get(dbg) if dbg else None
            if lines is not None and line not in lines:
                continue
            bits = int(ty[1:])
            for op in (a.strip(), b.strip()):
                if _LIT.match(op):
                    v = int(op)
                    out.append({"function": fn, "line": line, "value": _signed(v, bits),
                                "pred": pred, "bits": bits})
            continue
        if raw.lstrip().startswith("switch") or pending:
            pending += raw + "\n"
            if "]" not in raw:
                continue
            m = _SWITCH.search(pending)
            pending = ""
            if not m:
                continue
            line = locs.get(m.group(3)) if m.group(3) else None
            if lines is not None and line not in lines:
                continue
            bits = int(m.group(1)[1:])
            for v in _CASE.findall(m.group(2)):
                out.append({"function": fn, "line": line, "value": _signed(int(v), bits),
                            "pred": "eq", "bits": bits})
    return out


def module_ll(target, src, work, name):
    """Plain IR of one module with debug lines (as facts.py and materialize read it)."""
    os.makedirs(work, exist_ok=True)
    out = os.path.join(work, f"{name}.plain.ll")
    r = subprocess.run(["clang-14", "-O0", "-g", "-S", "-emit-llvm", "-Wno-everything",
                        *target.cflags, f"-I{L.klee_include()}", src, "-o", out],
                       capture_output=True, text=True)
    if r.returncode != 0:
        return None
    with open(out, errors="replace") as fh:
        return fh.read()


def changed_lines(vul_text, cnd_text, vul_lines):
    """The candidate's own lines for a patch: those its diff adds or changes, plus the vulnerable
    lines in `vul_lines` carried over unchanged (difflib's equal blocks). Physical lines; the
    caller maps them through #line where the module has one."""
    a, b = vul_text.split("\n"), cnd_text.split("\n")
    sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
    out = set()
    for op, i1, i2, j1, j2 in sm.get_opcodes():
        if op == "equal":
            if vul_lines:
                for k in range(i2 - i1):
                    if i1 + k + 1 in vul_lines:
                        out.add(j1 + k + 1)
        elif op in ("replace", "insert"):
            out.update(range(j1 + 1, j2 + 1))
    return out


_LINE_DIRECTIVE = re.compile(r'^\s*#\s*line\s+(\d+)')


def logical(text):
    """{physical line: logical line} through a file's #line directives (vul.c starts with one)."""
    out, cur = {}, None
    for i, ln in enumerate(text.split("\n"), 1):
        m = _LINE_DIRECTIVE.match(ln)
        if m:
            cur = int(m.group(1))
            continue
        out[i] = cur if cur is not None else i
        if cur is not None:
            cur += 1
    return out


def literal_table(target, work, candidates=(), slice_lines=None, impacted=None):
    """The literals compared on the slice (vulnerable module) and on each candidate's changed and
    impacted lines: [{"module", "function", "line", "value", "where"}]. slice_lines None: every line
    of F (no facts at hand). impacted: {candidate: set of vulnerable logical lines}."""
    out = []
    vsrc = target.path(target.vulnerable)
    vll = module_ll(target, vsrc, work, "vul")
    if vll is not None:
        for s in literal_sites(vll, {target.function}, set(slice_lines) if slice_lines else None):
            out.append(dict(s, module="vul", where="slice"))
    with open(vsrc, errors="replace") as fh:
        vtext = fh.read()
    vlog = logical(vtext)
    ext = os.path.splitext(target.vulnerable)[1] or ".c"
    for cand in candidates:
        name = cand[:-len(ext)] if cand.endswith(ext) else cand      # facts.py's patch names have no extension
        csrc = target.path(name + ext)
        if not os.path.exists(csrc):
            continue
        with open(csrc, errors="replace") as fh:
            ctext = fh.read()
        imp = set((impacted or {}).get(name) or (impacted or {}).get(cand) or ())
        want_v = {p for p, lg in vlog.items() if lg in imp}
        phys = changed_lines(vtext, ctext, want_v)
        clog = logical(ctext)
        lines = {clog.get(p, p) for p in phys}
        cll = module_ll(target, csrc, work, name)
        if cll is None or not lines:
            continue
        for s in literal_sites(cll, None, lines):
            out.append(dict(s, module=name, where="impacted"))
    return out


def swept(parsed, plan):
    """{name: (low, high)}: the range each bounded size sweeps between the lowest fit point and the
    real size, widened by one either side."""
    lo_t = min(plan["fit"])
    return {n: (bounded.value(parsed, n, lo_t) - 1, s["real"] + 1) for n, s in parsed["sizes"].items()}


def rule_b1s(parsed, plan, literals):
    """Check B1, literals: a literal compared on a slice or impacted line inside a bounded size's swept
    range is a possible breakpoint. Returns (raise_t_lo, items, flagged, unfittable): the lowest t
    above every literal the plan can stay above; the items for slice literals it cannot; and, per
    candidate, the impacted-line literals it cannot (that candidate's counts are not fitted)."""
    items, flagged, unfit, t_need = [], [], {}, plan["t_lo"]
    for lit in literals:
        for name, (lo, hi) in swept(parsed, plan).items():
            if not lo <= lit["value"] <= hi:
                continue
            s = parsed["sizes"][name]
            # the lowest t whose value stays above the literal
            need = parsed["t_real"] - (s["real"] - lit["value"] - 1) // s["per_t"]
            rec = dict(lit, size=name, lowest_t=need)
            flagged.append(rec)
            if lit["value"] < s["real"] - 1 and need <= plan["check"] - len(plan["fit"]):
                t_need = max(t_need, need)
                continue
            why = (f"B1: {lit['module']}:{lit['line']} compares with {lit['value']}, inside the range "
                   f"{lo}..{hi} that \"{name}\" sweeps, and no plan stays above it (needs t >= {need}, "
                   f"the check value is {plan['check']})")
            if lit.get("where") == "impacted":
                unfit.setdefault(lit["module"], []).append(why)
            else:
                items.append(why)
    return t_need, items, flagged, unfit


def static_check(harness_text, target=None, N=None, literals=(), input_prefix=False):
    """B0 and B1 (literals) without a build: {"ok", "items", "plan", "parsed", "literals"}. items are
    the HARNESS_CHECK_FAILED lines, each prefixed `BOUND: `. No bounded size: ok, plan None."""
    try:
        parsed = bounded.parse(harness_text)
    except bounded.Declaration as e:
        return {"ok": False, "items": [PREFIX + f"B0: {e}"], "plan": None, "parsed": None, "literals": []}
    if not parsed:
        return {"ok": True, "items": [], "plan": None, "parsed": None, "literals": []}
    items = [PREFIX + "B0: " + x for x in bounded.declarations(parsed, target, N)]
    n_min = N if input_prefix else 0
    unfit = {}
    try:
        plan = bounded.plan(parsed, n_min=n_min)
        t_need, b1, flagged, unfit = rule_b1s(parsed, plan, literals)
        if t_need > plan["t_lo"]:
            plan = bounded.plan(parsed, t_lo=t_need, n_min=n_min)
            _, b1, flagged, unfit = rule_b1s(parsed, plan, literals)
        items += [PREFIX + x for x in b1]
    except bounded.Infeasible as e:
        items.append(PREFIX + f"PLAN: {e}")
        plan, flagged = None, []
    return {"ok": not items, "items": items, "plan": plan, "parsed": parsed, "literals": flagged,
            "unfittable": unfit}


def record_path(work):
    return os.path.join(work, "bounds.json")


def write_record(work, check, per_t=None, extra=None):
    """<work>/bounds.json: each bounded size with its map and values, t_real, the plan, the checks and
    the per-t results."""
    p = check.get("parsed") or {}
    rec = {"t_real": p.get("t_real"), "explore_t": p.get("explore_t"),
           "sizes": [dict(name=n, **s, values=(check.get("plan") or {}).get("values", {}).get(n, {}))
                     for n, s in sorted((p.get("sizes") or {}).items())],
           "plan": {k: v for k, v in (check.get("plan") or {}).items() if k != "values"} or None,
           "checks": {"ok": check.get("ok"), "items": check.get("items"),
                      "literals": check.get("literals")},
           "unfittable": check.get("unfittable") or {}, "notes": check.get("notes") or [],
           "warnings": check.get("warnings") or [],
           "per_t": per_t or {}}
    rec.update(extra or {})
    os.makedirs(work, exist_ok=True)
    with open(record_path(work), "w") as fh:
        json.dump(rec, fh, indent=1, default=str)
    return rec


def _candidates(target):
    """The candidate sources beside the vulnerable module, by the runner's list where it gives one."""
    ext = os.path.splitext(target.vulnerable)[1] or ".c"
    names = [c for c in (os.environ.get("VP_CANDIDATES") or os.environ.get("VP_G_CANDIDATES") or "").split(",")
             if c]
    if not names:
        names = sorted(os.path.splitext(f)[0] for f in os.listdir(target.directory)
                       if f.endswith(ext) and f != target.vulnerable and not f.startswith("harness"))
    return [n + ext for n in names if os.path.exists(target.path(n + ext))]


def derive_family(target, harness_c, N, max_time=None, contract_script=None):
    """Derive the contract at every planned t, each with contract.py under VP_BOUND_T, then write the
    master at the unsuffixed path: the check value's contract plus "bounds" and "per_t". Returns
    (master contract, record)."""
    import contract as contract_mod
    t0 = time.time()
    with open(harness_c, errors="replace") as fh:
        text = fh.read()
    work = os.path.join(L.WORK, f"bounds_{target.name}_N{N}")
    lits = literal_table(target, work, _candidates(target))
    prefix = False
    try:
        import engine
        prefix = engine.input_layout(target, N, harness_c)[0] == engine.PREFIX
    except Exception:                       # the layout is the engine's to refuse, at build time
        prefix = False
    chk = static_check(text, target, N, lits, input_prefix=prefix)
    print(f"[bounds] {len(chk['parsed']['sizes']) if chk['parsed'] else 0} bounded size(s); "
          + ("plan: fit at t=" + ",".join(map(str, chk['plan']['fit'])) + f", check at "
             f"t={chk['plan']['check']}, t_real={chk['plan']['t_real']}, spacing {chk['plan']['delta']}"
             if chk["plan"] else "no plan"))
    for it in chk["items"]:
        print(f"[bounds] {it}")
    if not chk["ok"]:
        write_record(work, chk)
        return None, chk
    script = contract_script or os.path.join(HERE, "contract.py")
    per_t = {}
    ts = chk["plan"]["fit"] + [chk["plan"]["check"]]
    for t in ts:
        env = dict(os.environ, VP_BOUND_T=str(t))
        if max_time:
            env["VP_MAX_TIME"] = str(max_time)
        print(f"[bounds] t={t}: deriving the contract at bound t={t} "
              f"(target {chk['plan']['values'].get(bounded.TARGET, {}).get(t, '-')} bytes)")
        p = subprocess.run([sys.executable, script, str(N), harness_c], env=env,
                           capture_output=True, text=True)
        for ln in p.stdout.splitlines():
            print(f"  t={t} | {ln}")
        with bounded.at(t):
            cpath = contract_mod.contract_path(target, N)
        c = json.load(open(cpath)) if os.path.exists(cpath) else {}
        poc = c.get("poc") or {}
        d = c.get("domain") or {}
        per_t[t] = {"contract": os.path.basename(cpath), "admitted": bool(c.get("admitted")),
                    "exhaustive": bool(d.get("exploration_completed")),
                    "violation_paths": (c.get("violation") or {}).get("paths"),
                    "inputs": d.get("inputs"), "space": d.get("space"),
                    "poc_at_t": poc.get("at_t"),
                    "refusal": (c.get("refusal") or {}).get("signal")}
    # B3: at every t the bounded model keeps the violation: the contract there is admitted and its
    # symbolic run violates M. Whether the PoC input itself still violates at t is recorded only: an
    # input that carries a size (an index equal to the real length) violates at the real size alone.
    b3, notes = [], []
    for t, r in per_t.items():
        at_t = r.get("poc_at_t") or {}
        if at_t and not (at_t.get("faulted") and at_t.get("declared")):
            notes.append(f"t={t}: the PoC input does not violate M in the bounded model")
        if not r["admitted"]:
            b3.append(f"B3: the contract at t={t} is not admitted ({r.get('refusal') or 'refused'})")
        elif not r["violation_paths"]:
            b3.append(f"B3: at t={t} the symbolic run finds no violation of M")
    chk["items"] += [PREFIX + x for x in b3]
    chk["notes"] = notes
    # B1 traced and B2: the vulnerable module and every candidate, at the real size and at each t, on the
    # PoC, the domain's extremes and the symbolic run's own inputs at the check value
    if not b3 and os.environ.get("VP_BOUND_TRACES", "1") != "0":
        with bounded.at(chk["plan"]["check"]):
            kout = os.path.join(L.spec_tree(target.name, N, sink=True), "spec", "kleeout")
        extra = []
        try:
            import engine
            for k in sorted(os.listdir(kout))[:64]:
                if k.endswith(".ktest"):
                    extra.append(engine.witness(kout, k[:-len(".ktest")], N))
        except OSError:
            pass
        mods = [("vul", None)] + [(os.path.splitext(c)[0], target.path(c)) for c in _candidates(target)]
        try:
            nat = native_check(target, harness_c, N, chk["plan"], trace_inputs(target, N, extra),
                               os.path.join(work, "traces"), mods, functions={target.function})
            # the vulnerable module's items refuse the plan; a candidate's leave that candidate unfitted
            chk["items"] += nat["by_module"].get("vul", [])[:20]
            for m, its in nat["by_module"].items():
                if m != "vul":
                    chk.setdefault("unfittable", {}).setdefault(m, []).extend(its[:8])
            chk["traced"] = {"inputs": len(trace_inputs(target, N, extra)), "modules": [m for m, _ in mods]}
        except Exception as e:                 # a module that does not build natively is not traced
            chk.setdefault("notes", []).append(f"traces not taken: {type(e).__name__}: {str(e)[:200]}")
    chk["warnings"] = entry_warnings(target, harness_c, N, chk["plan"], chk["parsed"], os.path.join(work, "b4"))
    for w in chk["warnings"]:
        print(f"[bounds] warning {w}")
    chk["ok"] = not chk["items"]
    rec = write_record(work, chk, per_t)
    with bounded.at(chk["plan"]["check"]):
        top = contract_mod.contract_path(target, N)
    master = dict(json.load(open(top))) if os.path.exists(top) else {}
    master["admitted"] = bool(master.get("admitted")) and chk["ok"]
    master["bounds"] = rec
    master["per_t"] = {str(t): r["contract"] for t, r in per_t.items()}
    if not chk["ok"] and not master.get("refusal"):
        master["refusal"] = {"signal": "HARNESS_CHECK_FAILED", "detail": "; ".join(chk["items"])[:2000]}
    with bounded.at(None):
        mpath = contract_mod.contract_path(target, N)
    contract_mod.write_contract(master, mpath)
    print(f"[bounds] master contract {'ADMITTED' if master['admitted'] else 'REJECTED'}, written to "
          f"{os.path.basename(mpath)}  ({time.time() - t0:.1f}s)")
    return master, chk


# ---- native traces: which compared and computed values follow t (B1 traced, B2) -------------------

L_KEEP = 256          # operand pairs kept per site, in order; past them only counts and extremes
_PRED = {"eq": 1, "ne": 2, "ugt": 3, "uge": 4, "ult": 5, "ule": 6, "sgt": 7, "sge": 8, "slt": 9, "sle": 10}
_ARITH = {"add": 16, "sub": 17, "mul": 18, "shl": 19, "udiv": 20, "sdiv": 21, "urem": 22, "srem": 23,
          "lshr": 24, "ashr": 25}
_SIGNED = {"sgt", "sge", "slt", "sle", "sdiv", "srem", "ashr"}
_TR_ICMP = re.compile(r"^(\s*)(%[\w.$-]+) = icmp (\w+) (i\d+) ([^,]+), ([^,]+?)(?:, !dbg (![0-9]+))?\s*$")
_TR_ARITH = re.compile(r"^(\s*)(%[\w.$-]+) = (add|sub|mul|shl|udiv|sdiv|urem|srem|lshr|ashr)((?: (?:nuw|nsw|exact))*) "
                       r"(i\d+) ([^,]+), ([^,]+?)(?:, !dbg (![0-9]+))?\s*$")
_OPERAND = re.compile(r"^(%[\w.$-]+|-?\d+|true|false)$")


def splice_trace(ll, sites):
    """The module with `call void @vp_bt(i32 site, i32 code, i64 a, i64 b)` before every scalar integer
    icmp, add, sub, mul, shl, div, rem and right shift of its defined functions; `sites` receives one
    record per site: function, line, op, width, nsw, nuw. code = op | width << 8 | nsw << 16 | nuw << 17."""
    locs = {k: int(v) for k, v in _DILOC.findall(ll)}
    out, fn = [], None
    for raw in ll.split("\n"):
        d = _DEFINE.match(raw)
        if d:
            fn = d.group(1)
        elif raw.startswith("}"):
            fn = None
        m = _TR_ICMP.match(raw) if fn else None
        a2 = None if m or not fn else _TR_ARITH.match(raw)
        if m:
            ind, _, op, ty, a, b, dbg = m.groups()
            flags = ""
        elif a2:
            ind, _, op, flags, ty, a, b, dbg = a2.groups()
        else:
            out.append(raw)
            continue
        a, b, w = a.strip(), b.strip(), int(ty[1:])
        if w > 64 or not (_OPERAND.match(a) and _OPERAND.match(b)):
            out.append(raw)
            continue
        k = len(sites)
        nsw, nuw = " nsw" in flags, " nuw" in flags
        code = (_PRED.get(op) or _ARITH[op]) | (w << 8) | (int(nsw) << 16) | (int(nuw) << 17)
        ext = "sext" if (op in _SIGNED or nsw) else "zext"
        ops = []
        for j, v in enumerate((a, b)):
            if w == 64:
                ops.append(v)
            else:
                out.append(f"{ind}%vpbt{k}_{j} = {ext} {ty} {v} to i64")
                ops.append(f"%vpbt{k}_{j}")
        out.append(f"{ind}call void @vp_bt(i32 {k}, i32 {code}, i64 {ops[0]}, i64 {ops[1]})")
        out.append(raw)
        sites.append({"site": k, "function": fn, "line": locs.get(dbg) if dbg else None, "op": op, "width": w,
                      "nsw": nsw, "nuw": nuw})
    text = "\n".join(out)
    if sites and "declare void @vp_bt(" not in text:
        text += "\ndeclare void @vp_bt(i32, i32, i64, i64)\n"
    return text


TRACE_C = r"""/* bounds.py: per-site operands of the module's comparisons and integer arithmetic, kept in a
   file-backed shared mapping, so a run that faults or ends in _exit still leaves them (trace builds) */
#define VP_BT_NS {ns}
#define VP_BT_L {keep}
struct vp_bt_site {{ unsigned long long cnt, wraps, umin_a, umax_a, umin_b, umax_b;
                    long long smin_a, smax_a, smin_b, smax_b;
                    unsigned long long a[VP_BT_L], b[VP_BT_L]; }};
static struct vp_bt_site *vp_bt_s;
static long vp_bt_sys(long n, long a, long b, long c, long d, long e, long f)
{{ long r; register long r10 __asm__("r10") = d; register long r8 __asm__("r8") = e; register long r9 __asm__("r9") = f;
  __asm__ volatile ("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
                    : "rcx", "r11", "memory"); return r; }}
static void vp_bt_map(void)
{{ unsigned long size = sizeof(struct vp_bt_site) * VP_BT_NS;
  long fd = vp_bt_sys(2, (long)"{path}", 02 | 0100 | 01000, 0644, 0, 0, 0);
  if (fd < 0) return;
  vp_bt_sys(77, fd, (long)size, 0, 0, 0, 0);
  long p = vp_bt_sys(9, 0, (long)size, 3, 1, fd, 0);
  if (p < 0 && p > -4096) return;
  vp_bt_s = (struct vp_bt_site *)p; }}
static int vp_bt_wraps(unsigned code, unsigned long long a, unsigned long long b)
{{ unsigned op = code & 255, w = (code >> 8) & 255, nsw = (code >> 16) & 1;
  if (op < 16 || op > 19 || !w) return 0;
  __int128 x, y, r, lo, hi;
  if (nsw) {{ x = (long long)a; y = (long long)b; lo = -((__int128)1 << (w - 1)); hi = ((__int128)1 << (w - 1)); }}
  else {{ unsigned long long m = w == 64 ? ~0ULL : ((1ULL << w) - 1); x = a & m; y = b & m; lo = 0; hi = (__int128)1 << w; }}
  if (op == 16) r = x + y; else if (op == 17) r = x - y; else if (op == 18) r = x * y;
  else {{ if ((unsigned long long)y >= w) return x != 0; r = x << (int)y; }}
  return r < lo || r >= hi; }}
void vp_bt(unsigned site, unsigned code, unsigned long long a, unsigned long long b)
{{ if (!vp_bt_s) vp_bt_map();
  if (!vp_bt_s || site >= VP_BT_NS) return;
  struct vp_bt_site *s = &vp_bt_s[site];
  if (!s->cnt) {{ s->umin_a = s->umax_a = a; s->umin_b = s->umax_b = b;
                 s->smin_a = s->smax_a = (long long)a; s->smin_b = s->smax_b = (long long)b; }}
  if (s->cnt < VP_BT_L) {{ s->a[s->cnt] = a; s->b[s->cnt] = b; }}
  if (a < s->umin_a) s->umin_a = a; if (a > s->umax_a) s->umax_a = a;
  if (b < s->umin_b) s->umin_b = b; if (b > s->umax_b) s->umax_b = b;
  if ((long long)a < s->smin_a) s->smin_a = (long long)a; if ((long long)a > s->smax_a) s->smax_a = (long long)a;
  if ((long long)b < s->smin_b) s->smin_b = (long long)b; if ((long long)b > s->smax_b) s->smax_b = (long long)b;
  if (vp_bt_wraps(code, a, b)) s->wraps++;
  s->cnt++; }}
"""
_SITE_FMT = "<6Q4q%dQ%dQ" % (L_KEEP, L_KEEP)


def read_trace(path, sites):
    """{site: record} from one run's mapping; sites never reached are left out."""
    import struct
    size = struct.calcsize(_SITE_FMT)
    out = {}
    try:
        data = open(path, "rb").read()
    except OSError:
        return out
    for s in sites:
        off = s["site"] * size
        if off + size > len(data):
            break
        v = struct.unpack_from(_SITE_FMT, data, off)
        cnt = v[0]
        if not cnt:
            continue
        keep = min(cnt, L_KEEP)
        out[s["site"]] = {"cnt": cnt, "wraps": v[1], "umin": (v[2], v[4]), "umax": (v[3], v[5]),
                          "smin": (v[6], v[8]), "smax": (v[7], v[9]),
                          "a": list(v[10:10 + keep]), "b": list(v[10 + L_KEEP:10 + L_KEEP + keep])}
    return out


def trace_build(target, harness_c, N, work, module=None):
    """The native replay build with the trace splice and its runtime: (binary, sites, dump path)."""
    import contract as contract_mod
    os.makedirs(work, exist_ok=True)
    dump = os.path.abspath(os.path.join(work, "bt_dump.bin"))
    rt = os.path.abspath(os.path.join(work, "vp_bt_rt.c"))
    sites = []

    def hook(ll):
        text = splice_trace(ll, sites)
        with open(rt, "w") as fh:
            fh.write(TRACE_C.format(ns=max(1, len(sites)), keep=L_KEEP, path=dump))
        return text
    with open(rt, "w") as fh:               # the hook rewrites it with the site count
        fh.write(TRACE_C.format(ns=1, keep=L_KEEP, path=dump))
    binary, _ = contract_mod._build_replay_sink(target, harness_c, N, os.path.join(work, "replay"),
                                                extra_sources=(rt,), module=module, ll_hook=hook)
    return binary, sites, dump


def trace_runs(binary, sites, dump, inputs, work):
    """One process per input; [{site: record}] in the order of `inputs`."""
    import contract as contract_mod
    out = []
    for k, inp in enumerate(inputs):
        if os.path.exists(dump):
            os.replace(dump, dump + ".prev")
        try:
            list(contract_mod._replay_lines(binary, [bytes(inp).hex()], os.path.join(work, f"run{k}"), full=True))
        except Exception:                     # a run that died still left its mapping
            pass
        out.append(read_trace(dump, sites))
    return out


def _s64(v):
    """A 64-bit trace value read as signed."""
    return v - (1 << 64) if v >= 1 << 63 else v


def _outcome(op, a, b):
    if op in ("slt", "sle", "sgt", "sge"):
        a, b = _s64(a), _s64(b)
    return {"eq": a == b, "ne": a != b, "ugt": a > b, "uge": a >= b, "ult": a < b, "ule": a <= b,
            "sgt": a > b, "sge": a >= b, "slt": a < b, "sle": a <= b}[op]


def compare_traces(sites, reals, at_ts, noises=None, lines=None, functions=None, extremes=None):
    """Checks B1 (traced) and B2 for one module at one t: the runs at the real size against the runs at t,
    one pair per input. A site that differs between two runs at the real size (`noises`) is skipped.
    `lines` / `functions` limit B1 to the slice and impacted lines (None: no limit). At a comparison
    where one operand follows t, the other one is
      a site constant (one value at every occurrence on every input): the outcome must stay the same;
      an input value (one value per run, different across inputs): the bounded one must stay above the
        value it takes on the domain's extreme inputs (all 0x00, all 0xff) wherever the real one does,
        the ends of the input's range (a byte compared with a width: 255); an interior value is no
        breakpoint;
      a value that changes within a run (a loop's progression): the bounded one must stay above its
        smallest value wherever the real one does (by + i from by = 130), on every input where that
        start is the same, else on the extreme inputs.
    `extremes`: the indices of the extreme inputs (None: every input). Returns failure sentences."""
    meta = {s["site"]: s for s in sites}
    noises = noises or [None] * len(reals)
    ext = set(range(len(reals))) if extremes is None else set(extremes)
    out = []
    for sid, s in meta.items():
        pairs, idx = [], []
        for k, (r, x, nz) in enumerate(zip(reals, at_ts, noises)):
            rr, xx = r.get(sid), x.get(sid)
            if rr is None or xx is None:
                continue
            if nz is not None and (nz.get(sid, {}).get("a") != rr["a"] or nz.get(sid, {}).get("b") != rr["b"]):
                pairs = None
                break
            pairs.append((rr, xx))
            idx.append(k)
        if not pairs:
            continue
        where, op = f"{s['function']}:{s['line']}", s["op"]
        moved = []
        for rr, xx in pairs:
            k = min(len(rr["a"]), len(xx["a"]))
            moved.append((any(rr["a"][i] != xx["a"][i] for i in range(k)),
                          any(rr["b"][i] != xx["b"][i] for i in range(k)), k))
        if not any(da or db for da, db, _ in moved):
            continue
        if op in _PRED:
            if (lines is not None and s["line"] not in lines) or (functions is not None and s["function"] not in functions):
                continue
            signed = op in ("slt", "sle", "sgt", "sge")
            val = _s64 if signed else (lambda v: v)
            both = any(da and db for da, db, _ in moved)
            if both:
                bad = [(rr, xx) for (rr, xx), (da, db, k) in zip(pairs, moved) if da and db and any(
                    _outcome(op, rr["a"][i], rr["b"][i]) != _outcome(op, xx["a"][i], xx["b"][i]) for i in range(k))]
                if bad:
                    out.append(f"B1: {where} compares two bounded values and an outcome differs from the real size's")
                continue
            jb = 0 if any(da for da, _, _ in moved) else 1          # the bounded operand
            jc = 1 - jb
            key = "ab"[jc]
            within = [len(set(rr[key])) > 1 or rr["umin"][jc] != rr["umax"][jc] for rr, _ in pairs]
            firsts = {rr[key][0] for rr, _ in pairs}
            if not any(within) and len(firsts) == 1:                # a site constant
                bad = [i for (rr, xx), (_, _, k) in zip(pairs, moved) for i in range(k)
                       if _outcome(op, rr["a"][i], rr["b"][i]) != _outcome(op, xx["a"][i], xx["b"][i])]
                if bad:
                    out.append(f"B1: {where} compares a bounded value with the constant {val(next(iter(firsts)))}; "
                               f"at this t the outcome differs from the real size's")
            elif not any(within):                                    # an input value: its range's ends
                for (rr, xx), k in zip(pairs, idx):
                    if k not in ext:
                        continue
                    e, vr, vt = val(rr[key][0]), val(rr["ab"[jb]][0]), val(xx["ab"[jb]][0])
                    if vr > e >= vt:
                        out.append(f"B1: {where} compares a bounded value with an input value that reaches {e} on "
                                   f"an extreme input; at this t the bounded value is {vt}, the real one {vr} stays "
                                   f"above it")
                        break
            else:                                                    # a progression within a run
                mn = (lambda rec, j: rec["smin"][j]) if signed else (lambda rec, j: rec["umin"][j])
                same_start = len({mn(rr, jc) for rr, _ in pairs}) == 1
                for (rr, xx), k in zip(pairs, idx):
                    if not same_start and k not in ext:
                        continue
                    c_min, v_r, v_t = mn(rr, jc), mn(rr, jb), mn(xx, jb)
                    if v_r > c_min and v_t <= c_min:
                        out.append(f"B1: {where} compares a bounded value with values from {c_min} up; at this t the "
                                   f"bounded value falls to {v_t}, the real one stays above at {v_r}")
                        break
        elif op in ("add", "sub", "mul", "shl"):
            if any(xx["wraps"] and not rr["wraps"] for rr, xx in pairs):
                out.append(f"B2: {where} {op} on a bounded value wraps at this t and never at the real size")
            if op == "shl" and any(db for _, db, _ in moved):
                out.append(f"B2: {where} shifts by a bounded amount: the count is not a polynomial in t")
        elif any(db for _, db, _ in moved):                         # a divisor or shift amount follows t
            out.append(f"B2: {where} {op} by a bounded value: the count is not a polynomial in t")
    return out


def native_check(target, harness_c, N, plan, inputs, work, modules=None, lines=None, functions=None):
    """B1 (traced) and B2 over the planned t values: every module traced at the real size (twice, for
    noise) and at each t, on each input. modules: [(name, source or None for the vulnerable one)].
    Returns {"ok", "items", "per_t", "by_module"}."""
    extremes = [k for k, x in enumerate(inputs) if x == bytes(N) or x == bytes([255]) * N]
    modules = modules or [("vul", None)]
    items, per_t, by_module = [], {}, {}
    for name, src in modules:
        wbase = os.path.join(work, "trace_" + re.sub(r"\W", "_", name))
        with bounded.at(None):
            b, sites, dump = trace_build(target, harness_c, N, os.path.join(wbase, "real"), src)
            real = trace_runs(b, sites, dump, inputs, os.path.join(wbase, "real"))
            noise = trace_runs(b, sites, dump, inputs, os.path.join(wbase, "real2"))
        for t in plan["fit"] + [plan["check"]]:
            with bounded.at(t):
                bt, sites_t, dump_t = trace_build(target, harness_c, N, os.path.join(wbase, f"t{t}"), src)
                runs = trace_runs(bt, sites_t, dump_t, inputs, os.path.join(wbase, f"t{t}"))
            if [ (s["function"], s["line"], s["op"]) for s in sites_t] != [(s["function"], s["line"], s["op"]) for s in sites]:
                items.append(PREFIX + f"B1: {name}: the module's traced sites differ between t={t} and the real size")
                continue
            for msg in compare_traces(sites, real, runs, noise, lines, functions, extremes):
                it = PREFIX + msg.replace(": ", f": {name} t={t}: ", 1)
                if it not in items:
                    items.append(it)
                    by_module.setdefault(name, []).append(it)
            per_t[t] = len(items)
    return {"ok": not items, "items": items[:40], "per_t": per_t, "by_module": by_module}


def trace_inputs(target, N, extra=()):
    """The inputs the traces run: the PoC, the domain's all-0x00 and all-0xff inputs, then `extra`."""
    poc = target.poc_for(N)
    out = [bytes(poc)] if poc is not None and len(poc) == N else []
    out += [bytes(N), bytes([255]) * N]
    out += [bytes(e) for e in extra if len(e) == N]
    seen, uniq = set(), []
    for x in out:
        if x not in seen:
            seen.add(x)
            uniq.append(x)
    return uniq


# ---- B4: warnings for the agent (a stale copy of a bounded size, a pointer past the bounded target) ----

def pointer_warnings(carve_d, parsed, plan):
    """Carved pointer words into the target region at an offset at or past its bounded size at the
    smallest planned t: the bounded model keeps a pointer the smaller object does not hold."""
    if not carve_d or bounded.TARGET not in (parsed or {}).get("sizes", {}):
        return []
    tr = carve_d.get("target_region")
    low = bounded.value(parsed, bounded.TARGET, min(plan["fit"]))
    out = []
    for r in carve_d.get("regions") or []:
        for p in r.get("pointers") or []:
            if p.get("to_region") == tr and int(p.get("to_off") or 0) >= low:
                out.append(f"B4: region {r.get('id')} offset {p.get('off')} points to offset {p.get('to_off')} of "
                           f"the target, past its {low} bytes at t={min(plan['fit'])}")
    return out


def stale_warnings(real_block, t_block, parsed, widths=(4, 8)):
    """Carved integers equal to a bounded size's real value (256 or more) that keep that value at t, at
    F's entry: a copy of the size the harness does not bound (a length field beside the buffer)."""
    reals = {s["real"]: n for n, s in (parsed or {}).get("sizes", {}).items() if s["real"] >= 256}
    out = []
    if not real_block or not t_block or not reals:
        return out
    for rid, (_, raw) in sorted(real_block.get("regs", {}).items()):
        tb = (t_block.get("regs", {}).get(rid) or (0, b""))[1]
        for w in widths:
            for off in range(0, len(raw) - w + 1, w):
                v = int.from_bytes(raw[off:off + w], "little")
                if v in reals and tb[off:off + w] == raw[off:off + w]:
                    out.append(f"B4: region {rid} offset {off} holds {v}, the real value of \"{reals[v]}\", and "
                               f"keeps it at t: bound it too if it is a copy of that size")
    return out


def entry_warnings(target, harness_c, N, plan, parsed, work):
    """B4 from the entry state at the real size and at the check value, on the PoC
    input, and from the carve's pointer words. Needs the target's carve; warnings only."""
    cpath = os.path.join(target.directory, "carve.json")
    if not os.path.exists(cpath):
        return []
    with open(cpath) as fh:
        carve_d = json.load(fh)
    out = pointer_warnings(carve_d, parsed, plan)
    poc = target.poc_for(N)
    if poc is None:
        return out
    try:
        import materialize
        import harness_check as hc
        carve = materialize.Carve.load(target.directory)
        with open(harness_c, errors="replace") as fh:
            text = fh.read()
        with bounded.at(None):
            real = hc.run_native(target, text, N, [bytes(poc)], os.path.join(work, "b4_real"), carve)
        with bounded.at(plan["check"]):
            at_t = hc.run_native(target, text, N, [bytes(poc)], os.path.join(work, "b4_t"), carve)
        out += stale_warnings(real[0] if real else None, at_t[0] if at_t else None, parsed)
    except Exception as e:                     # the walker needs the carve's shape; a warning is optional
        out.append(f"B4: not checked ({type(e).__name__}: {str(e)[:160]})")
    return out


# ---- witnesses at the real size (a nonzero violation cell) ----

def min_witnesses(handoff_path, cell, N, rz, timeout_s=60):
    """{ktest: input hex} for every path of `cell` in one judged run: the least input on the path,
    read as one little-endian integer over the N input bytes. Run under the counting interpreter
    (z3)."""
    import z3
    sys.path.insert(0, L.PATCH_IMPACT_ANALYSIS)
    import bvcount, count
    with open(handoff_path) as fh:
        handoff = json.load(fh)
    outdir = os.path.join(os.path.dirname(handoff_path), "kleeout")
    out = {}
    for rec in handoff.get("paths") or []:
        if count.cell_of(rec["class"], rec.get("regression", False), rec.get("v_ran", True)) != cell:
            continue
        smt2 = os.path.join(outdir, rec["ktest"] + ".smt2")
        if not os.path.exists(smt2):
            continue
        text = open(smt2, errors="replace").read()
        name = "vp_input" if re.search(r"\(declare-fun vp_input ", text) else "vp_sink"
        f = bvcount.load_formula(smt2)
        arr = z3.Array(name, z3.BitVecSort(32), z3.BitVecSort(8))
        bytes_ = [z3.Select(arr, z3.BitVecVal(rz + k, 32)) for k in range(N)]
        x = z3.Concat(*reversed(bytes_)) if N > 1 else bytes_[0]
        o = z3.Optimize()
        o.set("timeout", int(timeout_s * 1000))
        o.add(f)
        o.minimize(x)
        if o.check() == z3.sat:
            v = o.model().eval(x, model_completion=True).as_long()
            out[rec["ktest"]] = v.to_bytes(N, "little").hex()
    return out


def witness_at_real(target, harness_c, N, cand_c, cell, plan, work_of, py, work):
    """For a nonzero violation cell: the least witness of the cell at every planned t, fitted across
    t as one integer, evaluated at the real size and replayed natively under ASan through the
    real-size build of the candidate. Returns {"confirmed", "input", "why", "per_t", "san"}."""
    sys.path.insert(0, L.PATCH_IMPACT_ANALYSIS)
    import fit
    import contract as contract_mod
    rz = int(os.environ.get("VP_RZ") or 8)
    per_t = {}
    for t in plan["fit"] + [plan["check"]]:
        hp = os.path.join(work_of(t), "handoff.json")
        if not os.path.exists(hp):
            return {"confirmed": False, "input": None, "per_t": per_t,
                    "why": f"no judged run at t={t}"}
        p = subprocess.run([py, os.path.abspath(__file__), "min-witness", hp, cell, str(N), str(rz)],
                           capture_output=True, text=True)
        try:
            got = json.loads(p.stdout.strip().splitlines()[-1]) if p.stdout.strip() else {}
        except ValueError:
            got = {}
        vals = [int.from_bytes(bytes.fromhex(h), "little") for h in got.values()]
        if not vals:
            return {"confirmed": False, "input": None, "per_t": per_t,
                    "why": f"no {cell} witness at t={t}" + (f" ({p.stderr.strip()[-160:]})" if p.stderr.strip() else "")}
        per_t[t] = min(vals)
    pts = [(t, per_t[t]) for t in plan["fit"]]
    poly = fit.newton(pts)
    pred = fit.evaluate(poly, plan["check"])
    if pred != per_t[plan["check"]]:
        return {"confirmed": False, "input": None, "per_t": per_t,
                "why": f"the least {cell} witness is not a polynomial in t (predicts {pred} at "
                       f"t={plan['check']}, found {per_t[plan['check']]})"}
    real = fit.evaluate(poly, plan["t_real"])
    if real.denominator != 1 or not 0 <= real < 256 ** N:
        return {"confirmed": False, "input": None, "per_t": per_t,
                "why": f"the fitted witness {real} is not an input of {N} byte(s)"}
    inp = int(real).to_bytes(N, "little")
    san = contract_mod.sanitizer_check(target, harness_c, N, os.path.join(work, "witness_" + cell),
                                       poc=inp, module=cand_c)
    hit = bool(san.get("checked")) and bool((san.get("got") or {}).get("kind")) and san.get("assertion_failed")
    return {"confirmed": hit, "input": inp.hex(), "per_t": per_t, "san": {k: san.get(k) for k in
            ("got", "want", "reproduced", "assertion_failed", "line_matches", "exit")},
            "why": "" if hit else "the fitted witness does not violate at the real size under ASan"}


def main(argv):
    if len(argv) >= 6 and argv[1] == "min-witness":
        print(json.dumps(min_witnesses(argv[2], argv[3], int(argv[4]), int(argv[5]))))
        return 0
    import targetspec
    target = targetspec.TARGETS[targetspec.default_target()]
    if len(argv) >= 2 and argv[1] == "check":
        import contract as contract_mod
        h = argv[2] if len(argv) > 2 else contract_mod.reference_harness(target)
        with open(h, errors="replace") as fh:
            chk = static_check(fh.read(), target, None)
        print(json.dumps({k: v for k, v in chk.items() if k != "parsed"}, indent=1, default=str))
        return 0 if chk["ok"] else 1
    if len(argv) >= 3 and argv[1] == "derive-family":
        import contract as contract_mod
        h = argv[3] if len(argv) > 3 else contract_mod.reference_harness(target)
        N = contract_mod.input_bytes(h, int(argv[2]) if argv[2] != "-" else L.DEFAULT_N)
        master, _ = derive_family(target, h, N)
        return 0 if master and master.get("admitted") else 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
