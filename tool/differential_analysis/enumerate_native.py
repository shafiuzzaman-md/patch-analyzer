#!/usr/bin/env python3
"""enumerate_native.py -- every input of a small live domain, natively, through the program KLEE runs.

The twin is the linked module engine.build_spec or build_diff hands KLEE, compiled natively with
runtime/vp_native_klee.c: the same versions, wrapper, gate, undo log and stubs. Only three points of its IR
change (twin()): the record emitter hands the record to the shim, main becomes vp_klee_main, and the gate's
entries and the running-variant hook pass through the shim. Every input runs in a child of its own; its
record, its .err or its fault is read into a classify.Path the way engine.run_klee reads KLEE's paths.

    enumerate_spec(target, harness, n, work, facts) -> the I2 dict of klee_feedback, for a synthesis round
    judge(target, candidate, n, work, harness=...) -> cells, verdict, report lines, witnesses
    judge_hook(...) -> a native run for run.py's explore(native=...), with the cells for the handoff
    eligible(linked_bc) -> (ok, why)

It applies when the domain bytes are the only symbolic values (anything else symbolic refuses the run by name),
the live domain has at most 2^16 inputs, and a PoC of the domain's length is on hand (base_input). A domain byte no
access reads is dead: held at the PoC value and multiplied back, checked by a rerun with every dead byte flipped.
An enumeration that does not fail M where another measurement did (the contract's replay of the PoC, a path of
the symbolic run it would replace) is set aside (contradiction).

    python3 enumerate_native.py spec  --target T --n N --harness H [--linked L]
    python3 enumerate_native.py judge --target T --candidate C --n N --harness H [--linked L]
"""
from __future__ import annotations
import json, os, random, re, shutil, struct, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import scratch                                                           # noqa: E402
sys.path.insert(0, L.PATCH_IMPACT_ANALYSIS)

LIVE_MAX = int(os.environ.get("VP_ENUM_MAX") or 1 << 16)   # live inputs at most (raised only for evidence)
FLIP_SAMPLE = 4096              # inputs rerun with the dead bytes flipped (all of them up to this many)
PROBES = 64                     # inputs that find the bytes the program reads, beside the PoC
TIMEOUT = int(os.environ.get("VP_ENUM_TIMEOUT") or 20)   # seconds per input
import native_limit                                       # noqa: E402 the memory and wall-clock bounds
TAINT = os.environ.get("VP_ENUM_TAINT", "1") == "1"      # the twin built with DFSan (klee_is_symbolic as KLEE's)
K_NONE, K_REC, K_ERR, K_EXCL, K_FAULT, K_NOREC, K_REFUSE, K_TIMEOUT = range(8)
SLOT = struct.Struct("<8B I8B I8B 48s Q 2Q Q")
# the externals a module may call without reading a domain byte behind the gate's back
SAFE_EXTERNALS = {"malloc", "calloc", "realloc", "free", "exit", "_exit", "abort", "__errno_location",
                  "llvm.dbg.declare", "llvm.dbg.value"}


class Refused(Exception):
    """Enumeration does not apply; the text says why."""


def sh(*a):
    r = subprocess.run(list(a), capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError(" ".join(a[:2]) + ": " + (r.stderr or r.stdout)[-1200:])
    return r


def read_text(p):
    with open(p, errors="replace") as fh:
        return fh.read()


def write_text(p, t):
    with open(p, "w") as fh:
        fh.write(t)


# ------------------------------------------------------------------ the twin
_EMIT = re.compile(r"^define internal void @vp__emit_as\(%struct\.vp_record\*[^,]*%0, i8\*[^)]*%1\)[^{]*\{\n.*?^\}\n",
                   re.M | re.S)
_HOOKED = (("vp_bound_check_w", "void @vp_bound_check_w(i32, i8*, i64)"),
           ("vp_bound_check_range", "void @vp_bound_check_range(i32, i8*, i64)"),
           ("vp_probe_running", "void @vp_probe_running(i32)"),
           ("vp_harness_setup", "void @vp_harness_setup()"))


def rewrite(ll):
    """The linked module as the twin runs it: the record to the shim, main renamed, the gate's entries and the
    running-variant hook through the shim, and no module asm (KLEE ignores it; region_data_bc holds its data)."""
    m = _EMIT.search(ll)
    if not m:
        raise Refused("the linked module has no vp__emit_as to hand the record over")
    ll = (ll[:m.start()] + "define internal void @vp__emit_as(%struct.vp_record* %0, i8* %1) {\n"
          "  call void @vp_native_emit(%struct.vp_record* %0, i8* %1)\n  ret void\n}\n" + ll[m.end():])
    ll, k = re.subn(r"^(define [^@\n]*)@main\(", r"\1@vp_klee_main(", ll, count=1, flags=re.M)
    if not k:
        raise Refused("the linked module defines no main")
    decls = ["declare void @vp_native_emit(%struct.vp_record*, i8*)"]
    for fn, decl in _HOOKED:
        ll, k = re.subn(r"^(define [^@\n]*)@" + fn + r"\(", r"\1@__real_" + fn + "(", ll, count=1, flags=re.M)
        if k:
            decls.append("declare " + decl)
    ll = re.sub(r"^module asm .*\n", "", ll, flags=re.M)
    # the pin check's question is about the domain bytes, symbolic under KLEE (the shim says so for it alone)
    m = re.search(r"^define internal void @vp__check_input\(\)[^{]*\{\n.*?^\}\n", ll, re.M | re.S)
    if m:
        ll = ll[:m.start()] + m.group(0).replace("@klee_is_symbolic(", "@vp_native_input_symbolic(") + ll[m.end():]
        decls.append("declare i32 @vp_native_input_symbolic(i64)")
    return ll + "\n" + "\n".join(decls) + "\n"


def externals(ll):
    """The functions the module declares and calls that take a pointer, beside the allocator and the engine's."""
    out = []
    for m in re.finditer(r"^declare [^@\n]*@\"?([\w.$]+)\"?\(([^)]*)\)", ll, re.M):
        name, params = m.group(1), m.group(2)
        if name in SAFE_EXTERNALS or name.startswith(("klee_", "vp_", "__real_", "llvm.", "__sanitizer")):
            continue
        if "*" in params and re.search(r"call [^@\n]*@\"?" + re.escape(name) + r"\"?\(", ll):
            out.append(name)
    return sorted(out)


def twin(linked, work, n, rz):
    """The native binary for one linked module; (binary, the module's IR text)."""
    os.makedirs(work, exist_ok=True)
    sh("llvm-dis-14", linked, "-o", os.path.join(work, "linked.ll"))
    ll = rewrite(read_text(os.path.join(work, "linked.ll")))
    write_text(os.path.join(work, "twin.ll"), ll)
    sh("llvm-as-14", os.path.join(work, "twin.ll"), "-o", os.path.join(work, "twin.bc"))
    binary = os.path.join(work, "twin")
    build(os.path.join(work, "twin.bc"), binary, n, rz)
    return binary, ll


def build(program, binary, n, rz, taint=None):
    """Compile a program (the rewritten module, or a test's C file) with the shim. -no-pie: the call sites the
    shim records are the binary's own addresses, as the symbolizer reads them. DFSan (taint): klee_is_symbolic
    answers as KLEE would, from where the symbolic objects' bytes flowed; its ABI list is named, as clang applies
    the default one to C sources only."""
    flags = []
    if TAINT if taint is None else taint:
        res = sh("clang-14", "-print-resource-dir").stdout.strip()
        flags = ["-fsanitize=dataflow", "-mllvm", f"-dfsan-abilist={res}/share/dfsan_abilist.txt"]
    sh("clang-14", "-O0", "-g", "-no-pie", "-Wno-everything", *flags, f"-DVP_RZ={rz}", f"-DVP_NE_N={n}",
       program, os.path.join(L.RUNTIME, "vp_native_klee.c"), "-o", binary)


def eligible(linked, work=None):
    """(ok, why) before anything runs: a module the twin can be built from. The domain's other symbolic values
    are found at run time (the shim refuses them by name)."""
    import tempfile
    d = work or tempfile.mkdtemp(prefix="vp_enum_")
    try:
        sh("llvm-dis-14", linked, "-o", os.path.join(d, "chk.ll"))
        rewrite(read_text(os.path.join(d, "chk.ll")))
    except (Refused, RuntimeError) as e:
        return False, str(e)[:300]
    return True, ""


# ------------------------------------------------------------------ running it
class Slot:
    __slots__ = ("kind", "variant", "have_rec", "have_win", "reached", "past", "mfail", "viol_at_kill", "rec", "win",
                 "suffix", "read_mask", "viol_pc", "ext_mask", "input")

    def __init__(self, raw, inp):
        f = SLOT.unpack(raw)
        (self.kind, self.variant, self.have_rec, self.have_win, self.reached, self.past, self.mfail,
         self.viol_at_kill) = f[:8]
        self.rec = f[8:17]          # magic, hit, viol_v, viol_p, eq, unsound, nobs, ret_eq, mem_eq
        self.win = f[17:26]
        self.suffix = f[26].split(b"\0", 1)[0].decode(errors="replace")
        self.read_mask, self.viol_pc, self.ext_mask = f[27], (f[28], f[29]), f[30]
        self.input = inp

    def key(self):
        """What the dead-byte check compares: the outcome, the record, the window, where M first failed."""
        return (self.kind, self.variant, self.have_rec, self.rec, self.have_win, self.win, self.suffix, self.viol_pc,
                self.reached, self.past, self.mfail, self.viol_at_kill)


def run(binary, work, n, base, live, numbers=None, count=None, flip=None, jobs=0, timeout=TIMEOUT, env=None):
    """Run inputs through the twin: live byte j of input number v is byte j of v, every other byte base's
    (XOR flip). `numbers` names the input numbers, else 0..count-1. Returns ([Slot], set of the gate's PCs)."""
    os.makedirs(work, exist_ok=True)
    res, pcs = os.path.join(work, "slots.bin"), os.path.join(work, "pcs.bin")
    flip = flip or bytes(n)
    jobs = jobs or min(32, max(1, len(os.sched_getaffinity(0)) - 2))
    if numbers is not None:
        write_text(os.path.join(work, "numbers.txt"), "".join(f"{v}\n" for v in numbers))
        arg_count = "@" + os.path.join(work, "numbers.txt")
        order = list(numbers)
    else:
        arg_count, order = str(count), list(range(count))
    # The memory bound, and a wall clock that covers the twin's own per-input budgets
    wall = max(native_limit.time_bound_s(), (len(order) // max(1, jobs) + 1) * int(timeout) + 60)
    with open(os.path.join(work, "twin.out"), "w") as out:
        r = native_limit.run([binary, res, pcs, bytes(base).hex(), bytes(flip).hex(),
                              ",".join(map(str, live)) or "-", arg_count, str(jobs), str(timeout)],
                             stdout=out, stderr=subprocess.STDOUT, timeout=wall, raise_on_timeout=False,
                             **({"env": env} if env else {}))      # a replayed test's other objects
    if r.vp_limit:
        raise RuntimeError("the twin stopped: " + r.vp_limit_text)
    if r.returncode:
        raise RuntimeError(f"the twin stopped with status {r.returncode} ({read_text(os.path.join(work, 'twin.out'))[-300:]})")
    data = open(res, "rb").read()
    slots = []
    for i, v in enumerate(order):
        inp = bytearray(base)
        for k in range(n):
            inp[k] ^= flip[k]
        for j, b in enumerate(live):
            inp[b] = (v >> (8 * j)) & 0xFF
        slots.append(Slot(data[i * SLOT.size:(i + 1) * SLOT.size], bytes(inp)))
    words = struct.unpack(f"<{os.path.getsize(pcs) // 8}Q", open(pcs, "rb").read())
    # both files are read back in full above and by nothing else
    scratch.unlink(pcs, res)
    return slots, {w for w in words if w}


def domain(binary, work, n, poc, ll, jobs=0):
    """The live bytes, the dead ones, and the slots of every live input (dead bytes at the PoC's values).
    Raises Refused where the live domain exceeds LIVE_MAX or the dead-byte check fails past it."""
    live = list(range(n))
    notes = []
    ext = externals(ll)
    if n > 2:
        if ext:
            raise Refused(f"the module passes pointers to {', '.join(ext[:4])}, which the gate does not see, so every "
                          f"one of the {n} domain bytes counts as live: {256 ** n} inputs")
        rng = random.Random(0)
        probes = [bytes(poc), bytes(n), bytes([0xFF] * n)] + [bytes(rng.randrange(256) for _ in range(n))
                                                              for _ in range(PROBES)]
        read = 0
        for k, p in enumerate(probes):
            s, _ = run(binary, os.path.join(work, f"probe{k}"), n, p, [], count=1, jobs=1)
            read |= s[0].read_mask
        live = [i for i in range(n) if read >> i & 1]
        notes.append(f"{len(probes)} probe input(s) read byte(s) {live}")
    while True:
        if 256 ** len(live) > LIVE_MAX:
            raise Refused(f"{len(live)} live domain byte(s), {256 ** len(live)} inputs, more than {LIVE_MAX}")
        dead = [i for i in range(n) if i not in live]
        slots, pcs = run(binary, os.path.join(work, "live"), n, poc, live, count=256 ** len(live), jobs=jobs)
        late = sorted({i for s in slots for i in dead if ((s.read_mask | s.ext_mask) >> i) & 1})
        if late:
            notes.append(f"dead byte(s) {late} were read: live now")
            live = sorted(set(live) | set(late))
            continue
        if not dead:
            return live, dead, slots, pcs, notes
        bad = flip_check(binary, work, n, poc, live, dead, slots, jobs)
        if not bad:
            notes.append(f"dead byte(s) {dead} held at the PoC's values; flipping them changed no record")
            return live, dead, slots, pcs, notes
        notes.append(f"flipping dead byte(s) {bad} changed records: live now")
        live = sorted(set(live) | set(bad))


def flip_check(binary, work, n, poc, live, dead, slots, jobs=0):
    """The dead bytes a rerun with them flipped shows to matter: [] when every sampled record is the same."""
    admitted = [i for i, s in enumerate(slots) if s.kind != K_EXCL]
    sample = admitted if len(admitted) <= FLIP_SAMPLE else admitted[::-(-len(admitted) // FLIP_SAMPLE)]
    flip = bytes(0xFF if i in dead else 0 for i in range(n))
    again, _ = run(binary, os.path.join(work, "flip"), n, poc, live, numbers=sample, flip=flip, jobs=jobs)
    wrong = [v for v, s in zip(sample, again) if s.key() != slots[v].key()]
    if not wrong:
        return []
    bad = set()
    for b in dead:                      # which byte: each flipped alone on the inputs that changed
        one = bytes(0xFF if i == b else 0 for i in range(n))
        s1, _ = run(binary, os.path.join(work, f"flip{b}"), n, poc, live, numbers=wrong[:16], flip=one, jobs=jobs)
        if any(s.key() != slots[v].key() for v, s in zip(wrong[:16], s1)):
            bad.add(b)
    return sorted(bad) or list(dead)


# ------------------------------------------------------------------ reading the slots
BOUND_KINDS = ("ptr", "vpm")


def _classify():
    import classify
    return classify


def path_of(s):
    """(classify.Path or None, how): the input's path as engine.run_klee reads a KLEE path, or why there is
    none (excluded, unattributed, a loss)."""
    C = _classify()
    if s.kind == K_EXCL:
        return None, "excluded"
    if s.kind == K_REC:
        _m, hit, viol_v, viol_p, eq, unsound, _nobs, _req, _meq = s.rec
        return C.Path(hit=bool(hit), viol_v=bool(viol_v), viol_p=bool(viol_p), eq=bool(eq), v_ran=True), \
            ("unsound" if unsound else "record")
    if s.kind in (K_ERR, K_FAULT):
        bound = (s.kind == K_ERR and s.suffix in BOUND_KINDS) or (s.kind == K_FAULT and s.viol_at_kill)
        if s.suffix == "reenter":
            return None, "reentered"
        if not bound:
            return None, "unattributed:" + (s.suffix if s.kind == K_ERR else "fault")
        if s.variant == 1:              # died in the candidate: it violated, the vulnerable version never ran
            return C.Path(hit=True, viol_v=False, viol_p=True, eq=False, v_ran=False), "candidate"
        if s.variant == 0:
            viol_p = bool(s.win[3]) if s.have_win else False
            return C.Path(hit=True, viol_v=True, viol_p=viol_p, eq=False, v_ran=True), \
                ("window" if s.have_win else "vulnerable")
        return None, "unattributed:" + s.suffix
    if s.kind == K_TIMEOUT:
        return None, "lost:timeout"
    if s.kind == K_REFUSE:
        return None, "refused:" + s.suffix
    return None, "not_called"


def symbolize(binary, pcs):
    """{pc: (file, line, function)} of call sites (each return address stepped back into its call)."""
    pcs = sorted(pcs)
    if not pcs:
        return {}
    tool = shutil.which("llvm-symbolizer-14") or shutil.which("llvm-symbolizer")
    r = subprocess.run([tool, f"--obj={binary}", "--output-style=LLVM", "--functions=linkage"]
                       + [hex(p - 1) for p in pcs], capture_output=True, text=True)
    out = {}
    for pc, block in zip(pcs, r.stdout.strip("\n").split("\n\n")):
        ls = block.split("\n")
        m = re.match(r"(.+?):(\d+)(?::\d+)?$", ls[1]) if len(ls) >= 2 else None
        if m:                       # DFSan names an instrumented function <name>.dfsan
            out[pc] = (m.group(1), int(m.group(2)), re.sub(r"\.dfsan$", "", ls[0]))
    return out


def site_lines(ll):
    """{(file, line)} where the module calls the gate or a block hook: the lines coverage can see."""
    import facts as F
    dbg = F.Dbg(ll)
    out = set()
    for line in ll.split("\n"):
        if re.search(r"call void @(vp_bound_check_w|vp_bound_check_range|vp_cov_hit)\(", line):
            loc = dbg.of(line)
            if loc and loc[1]:
                out.add(loc)
    return out


def coverage(binary, ll, pcs, facts):
    """I2's coverage, from the gate's call sites the inputs reached."""
    import klee_feedback as kf
    present = site_lines(ll)
    covered = {(f, ln) for f, ln, _fn in symbolize(binary, pcs).values()}
    # klee_feedback.coverage reads (file, line, costs) by asm line; this is the same table, keyed anew
    instr = {}
    for k, (f, ln) in enumerate(sorted(present | covered)):
        instr[k] = (f, "", ln, {"I": 1 if (f, ln) in covered else 0})
    return kf.coverage(instr, facts)


def to_vul_lines(target, candidate_c):
    """{candidate line: vul.c line} over the lines the two files share (difflib's matching blocks), each
    counted from the file's last #line directive as the debug information counts them."""
    import difflib
    def logical(path):
        out, cur = [], 1
        for ln in read_text(path).split("\n"):
            m = re.match(r'\s*#\s*line\s+(\d+)', ln)
            if m:
                out.append(None); cur = int(m.group(1)); continue
            out.append(cur); cur += 1
        return out
    v, c = read_text(target.path(target.vulnerable)).split("\n"), read_text(candidate_c).split("\n")
    lv, lc = logical(target.path(target.vulnerable)), logical(candidate_c)
    out = {}
    for a, b, size in difflib.SequenceMatcher(None, v, c, autojunk=False).get_matching_blocks():
        for k in range(size):
            if lc[b + k] is not None and lv[a + k] is not None:
                out[lc[b + k]] = lv[a + k]
    return out


def m_site(sites, s, variant, line_map=None):
    """(function, vul.c line) where M's gate first failed on this input in `variant`, or (None, None)."""
    site = sites.get(s.viol_pc[variant]) if s.viol_pc[variant] else None
    if not site:
        return None, None
    fn = re.sub(r"_(?:vul|patched)$", "", site[2])
    return fn, (line_map.get(site[1]) if line_map is not None else site[1])


def asan(target, harness, n, work, inputs, module=None, cap=64):
    """{input: the sanitizer's class and function:line, or "clean"}: extra evidence only."""
    import contract
    if not inputs:
        return {}
    binary, _ = contract._build_replay_sink(target, harness, n, os.path.join(work, "asan"), module=module, asan=True)
    out = {}
    for i in inputs[:cap]:
        r = native_limit.run([binary], input=i.hex() + "\n", capture_output=True, text=True, timeout=120)
        if r.vp_limit:
            out[i] = "stopped: " + r.vp_limit_text          # a run the bound stopped is not "clean"
            continue
        m = re.search(r"ERROR: AddressSanitizer: ([\w-]+)", r.stderr)
        # the first frame outside the shims and stand-ins, as an interceptor's caller is the report's frame
        fr = [(fn, fl, ln) for fn, fl, ln in re.findall(r"#\d+ 0x[0-9a-f]+ in (\S+) (\S+?):(\d+)", r.stderr)]
        f = next((x for x in fr if os.path.basename(x[1]) not in SHIM_FILES), fr[0] if fr else None)
        if m and f:
            ASAN_SITE[i] = (re.sub(r"_(?:vul|patched)$", "", f[0]), int(f[2]))
        out[i] = (f"{m.group(1)} at {f[0]}:{f[2]}" if m and f else m.group(1) if m else "clean")
    return out


# shim.h's libc and closure.h's stand-ins: an access in one is its caller's (klee_feedback.SHIM_FILES)
SHIM_FILES = ("shim.h", "closure.h")
# {input: (function, line)} of the sanitizer's frame for each input asan() ran
ASAN_SITE = {}


def reported(target):
    rep = target.report or {}
    fr = rep.get("frame") or []
    return target.function, (fr[3] if len(fr) > 3 else None)


# ------------------------------------------------------------------ the synthesis side
BASE_I2 = {"build": {"ok": True, "errors": [], "stubbed": []}, "hot": {"functions": [], "lines": []},
           "halted_at": [], "killed_for_memory_at": [], "large_arrays": [], "warnings": [], "kleeout": None}


def refused_i2(why, t0):
    return dict(BASE_I2, refused=why[:400], run={"stopped_by": "not-enumerated", "exhaustive": False, "completed": None,
                                                 "partial": None, "time_s": round(time.time() - t0, 1)},
                violations=[], violations_total=0, errors=[], coverage={"slice": {}, "impacted": {}})


def spec_i2(target, harness, n, work, facts, binary, ll, slots, pcs, live, dead, notes, t0):
    """I2's dict of the vulnerable version's whole live domain: violations of M with where M's gate first failed
    and whether that is the reported access, coverage, run.exhaustive; ASan beside, never deciding."""
    poc = base_input(target, n)
    factor = 256 ** len(dead)
    fn, line = reported(target)
    sites = symbolize(binary, {s.viol_pc[0] for s in slots if s.viol_pc[0]})
    viol, errors, lost = [], {}, 0
    for s in slots:
        p, how = path_of(s)
        if p is not None and p.viol_v:
            sfn, sline = m_site(sites, s, 0)
            site = sites.get(s.viol_pc[0])
            viol.append({"ktest": "input:" + s.input.hex(), "input": s.input.hex(),
                         "kind": "vpm" if s.kind == K_ERR else ("redzone" if s.kind == K_REC else "fault"),
                         "site": f"{os.path.basename(site[0])}:{site[1]}" if site else None,
                         "function": sfn, "line": sline,
                         "at_reported_access": (sfn == fn and sline == line) if sfn else None})
        elif how.startswith(("unattributed", "not_called")):
            e = errors.setdefault(how, {"kind": how, "count": 0, "first_site": None, "message": ""})
            e["count"] += factor
        elif how.startswith("lost"):
            lost += 1
    ins = [bytes.fromhex(v["input"]) for v in viol]
    san = asan(target, harness, n, os.path.join(work, "asan"), ([poc] + [i for i in ins if i != poc])[:64])
    for v in viol:
        i = bytes.fromhex(v["input"])
        if v["site"] and v["site"].split(":")[0] in SHIM_FILES and i in ASAN_SITE:
            # the gate failed inside a shim (shim_memcpy): the access is the call's, which the sanitizer's frame names
            v["function"], v["line"] = ASAN_SITE[i]
            v["at_reported_access"] = v["function"] == fn and v["line"] == line
        # confirmation is M's own native check (the gate) failing on the reported object, at the reported access or
        # at another statement (at_reported_access says which); ASan is beside it
        v["confirmed"] = True
        v["asan"] = san.get(i)
        v["asan_agreed"] = None if i not in san else (san[i] != "clean")
    admitted = sum(1 for s in slots if s.kind != K_EXCL)
    viol.sort(key=lambda v: (not v["at_reported_access"], v["input"]))
    return dict(BASE_I2, run={"stopped_by": "enumerated", "exhaustive": not lost, "completed": admitted * factor,
                              "partial": 0, "time_s": round(time.time() - t0, 1), "memory_mb": None,
                              "queries": 0, "solver_s": 0, "reasons": notes, "memory_kills": 0},
                violations=viol[:20], violations_total=len(viol) * factor,
                violations_at_access=sum(1 for v in viol if v["at_reported_access"]) * factor,
                errors=list(errors.values()), coverage=coverage(binary, ll, pcs, facts),
                enumeration={"domain": len(slots) * factor, "admitted": admitted * factor,
                             "excluded": (len(slots) - admitted) * factor, "live_bytes": live, "dead_bytes": dead,
                             "factor": factor, "lost": lost, "seconds": round(time.time() - t0, 1),
                             "poc_confirmed": any(v["input"] == poc.hex() and v["confirmed"] for v in viol),
                             "poc_asan": san.get(poc)})


def base_input(target, n, poc=None):
    """The input the dead bytes are held at: the domain bytes of `poc` (the contract's PoC line), else the target's
    PoC of the domain's length, else None. Zeros are not used: dead bytes that hold a length would be zero, and the
    function could return before any read on every enumerated input."""
    if poc is not None and len(poc) >= n:
        return bytes(poc[:n])
    got = target.poc_for(n)
    return bytes(got) if got is not None else None


def spec_slots(target, n, work, linked, jobs=0):
    """The twin of a spec build's linked.bc and its live domain: (binary, ll, slots, pcs, live, dead, notes)."""
    import engine
    poc = base_input(target, n)
    if poc is None:
        raise Refused(f"no PoC of the domain's length ({n} byte(s)) to hold the dead bytes at")
    binary, ll = twin(linked, os.path.join(work, "twin"), n, engine.RZ)
    live, dead, slots, pcs, notes = domain(binary, os.path.join(work, "runs"), n, poc, ll, jobs)
    refused = next((s.suffix for s in slots if s.kind == K_REFUSE), None)
    if refused is not None:
        raise Refused(f"{refused or 'an unnamed object'} is symbolic beside the domain bytes")
    return binary, ll, slots, pcs, live, dead, notes


def enumerate_spec(target, harness, n, work, facts=None, *, linked=None, jobs=0):
    """The vulnerable version alone over its whole live domain, as I2's dict (spec_i2); with "refused" where
    enumeration does not apply."""
    import engine
    t0 = time.time()
    os.makedirs(work, exist_ok=True)
    try:
        if linked is None:
            linked, _ = engine.build_spec(target, harness, n, os.path.join(work, "spec"), info={})
        binary, ll, slots, pcs, live, dead, notes = spec_slots(target, n, work, linked, jobs)
    except (Refused, RuntimeError) as e:
        return refused_i2(str(e), t0)
    return spec_i2(target, harness, n, work, facts, binary, ll, slots, pcs, live, dead, notes, t0)


MARKER = "enumerated.json"


def spec_hook(target, harness, n, work, linked, out, kfacts=None, jobs=0, seen=()):
    """For contract._derive_sink (VP_ENUM_NATIVE=1): (facts, paths, notes) of the vulnerable version's whole live
    domain in place of a KLEE run that stopped at a limit, or None where enumeration does not apply or does not
    fail M on a path of that run that did (`seen`, seen()). Leaves I2's dict beside KLEE's output
    (out/enumerated.json), which klee_feedback.feedback reports as the round's."""
    t0 = time.time()
    try:
        ok, why = eligible(linked)
        if not ok:
            raise Refused(why)
        binary, ll, slots, pcs, live, dead, notes = spec_slots(target, n, os.path.join(work, "enumerate"), linked, jobs)
    except (Refused, RuntimeError) as e:
        print(f"  native enumeration does not apply: {str(e)[:300]}")
        return None
    why = contradiction(slots, live, seen)
    if why:
        print(f"  native enumeration set aside: {why}; KLEE's partial run stands")
        return None
    import facts as F
    fx = F.load(os.path.dirname(os.path.abspath(work))) if work else None      # work is the round, under synth
    d = spec_i2(target, harness, n, os.path.join(work, "enumerate"), fx, binary, ll, slots, pcs, live, dead, notes, t0)
    d["kleeout"] = out
    if os.path.isdir(out):
        with open(os.path.join(out, MARKER), "w") as fh:
            json.dump(d, fh, indent=1, default=str)
    factor = 256 ** len(dead)
    print(f"  native enumeration: {len(slots)} input(s) of live byte(s) {live} in {d['run']['time_s']}s"
          + (f", dead byte(s) {dead} x{factor}" if dead else "") + f"; {d['violations_total']} violate M")
    return native_run(slots, factor, kfacts)


# ------------------------------------------------------------------ the judge side
CELL_ORDER = ("removed", "remaining", "introduced", "divergent", "equivalent")
TRIVIAL = "trivially_equivalent"


def _count_cell_of():
    """count.cell_of where count.py imports (it needs z3, which run.py's interpreter may lack), else None."""
    try:
        import count
        return count.cell_of
    except (ImportError, SystemExit):
        return None


_CELL_OF = []


def cell_of(class_name, regression, v_ran=True):
    """count.cell_of, resolved once; where count.py does not import, its rule word for word."""
    if not _CELL_OF:
        _CELL_OF.append(_count_cell_of())
    if _CELL_OF[0] is not None:
        return _CELL_OF[0](class_name, regression, v_ran)
    if class_name == "candidate_violates_bound":
        if not v_ran:
            return "remaining"
        return "introduced" if regression else "remaining"
    return {"crash_removed": "removed", "effects_differ": "divergent", "effects_agree": "equivalent",
            "patch_not_reached": TRIVIAL}.get(class_name)


def _unsound_why(notes, why, inp):
    """Count an unsound input under its reason, keeping the first three inputs."""
    n, ex = notes["unsound_why"].get(why, (0, []))
    notes["unsound_why"][why] = (n + 1, ex + [inp.hex()] if len(ex) < 3 else ex)


def native_run(slots, factor, kfacts=None):
    """(facts, paths, notes) as engine.run_klee returns them, from the slots: one Path per admitted input."""
    paths, kinds = [], {}
    notes = {"faulted_p": 0, "faulted_v": 0, "unattributed": 0, "shared_boundary": 0, "unrecorded": 0,
             "unattributed_kinds": {}, "unreadable": 0, "ret_unobserved": 0, "from_window": 0, "window_viol": 0,
             "reentered": 0, "not_called": 0, "kinds": kinds, "unsound": False, "obs": set(), "log": "",
             "pinned": None, "excluded": 0, "past_recording": sum(1 for s in slots if s.past), "unsound_why": {}}
    lost = 0
    for s in slots:
        p, how = path_of(s)
        if how == "excluded":
            continue
        if s.kind in (K_ERR, K_FAULT):
            k = s.suffix if s.kind == K_ERR else "fault"
            kinds[k] = kinds.get(k, 0) + 1
        if p is not None:
            paths.append(p)              # ktest "": an input, not a KLEE path, so nothing for the counter to read
            notes["obs"].add(s.rec[6] if s.kind == K_REC else 0)
            notes["unsound"] |= how == "unsound"
            if how == "unsound":
                _unsound_why(notes, s.suffix or "unnamed", s.input)
            if how == "candidate":
                notes["faulted_p"] += 1
            elif how in ("window", "vulnerable"):
                notes["faulted_v"] += 1
                if how == "window":
                    notes["from_window"] += 1
                    notes["window_viol"] += int(p.viol_p)
        elif how == "reentered":
            notes["reentered"] += 1
            notes["unsound"] = True
            _unsound_why(notes, "a callee reentered the window", s.input)
        elif how == "not_called":
            notes["not_called"] += 1
        elif how.startswith("unattributed"):
            notes["unattributed"] += 1
            uk = notes["unattributed_kinds"]
            uk[how.split(":", 1)[1]] = uk.get(how.split(":", 1)[1], 0) + 1
        elif how.startswith("lost"):
            lost += 1
    facts = dict(kfacts or {})
    facts.update(exploration_completed=not lost, halted=False, path_loss=bool(lost), queries=len(paths) or 1, cap_lost={},
                 reasons=[f"{lost} input(s) did not finish in {TIMEOUT}s"] if lost else [],
                 mem_capped=False, n_early=0, inhibited_forks=0)
    facts.setdefault("harness_errors", [])
    facts.setdefault("undefined", [])
    return facts, paths, notes


def cells(slots, factor):
    """count.py's cells, each input counted once and multiplied by the dead-byte factor; and witnesses."""
    import classify as C
    per = {c: 0 for c in CELL_ORDER}
    per[TRIVIAL] = 0
    wit = {}
    for s in slots:
        p, _how = path_of(s)
        if p is None:
            continue
        c = cell_of(C.CLASS_NAME[C.classify(p)], p.regression, p.v_ran)
        if c is None:
            continue
        per[c] += factor
        if len(wit.setdefault(c, [])) < 8:
            wit[c].append(s.input.hex())
    return per, wit


def judge_slots(target, candidate_c, harness, n, work, linked, jobs=0, poc=None):
    """Build the twin of the judge's linked.bc and run its live domain, the dead bytes at base_input's;
    (live, dead, slots, notes, seconds)."""
    import engine
    t0 = time.time()
    poc = base_input(target, n, poc)
    if poc is None:
        raise Refused(f"no PoC of the domain's length ({n} byte(s)) to hold the dead bytes at")
    binary, ll = twin(linked, os.path.join(work, "twin"), n, engine.RZ)
    live, dead, slots, _pcs, notes = domain(binary, os.path.join(work, "runs"), n, poc, ll, jobs)
    refused = next((s.suffix for s in slots if s.kind == K_REFUSE), None)
    if refused is not None:
        raise Refused(f"{refused or 'an unnamed object'} is symbolic beside the domain bytes")
    return live, dead, slots, notes, round(time.time() - t0, 1)


def witnesses(target, harness_alone, candidate_c, n, work, wit, slots, binary):
    """remaining and introduced inputs, each its own witness, confirmed where M's gate in the candidate first
    failed at the reported access (the candidate's line mapped onto vul.c's); ASan recorded beside, never deciding."""
    fn, line = reported(target)
    by = {s.input.hex(): s for s in slots}
    sites = symbolize(binary, {by[h].viol_pc[1] for c in ("remaining", "introduced") for h in wit.get(c, [])
                               if h in by and by[h].viol_pc[1]})
    lmap = to_vul_lines(target, candidate_c)
    out = {}
    for cell in ("remaining", "introduced"):
        hs = [h for h in wit.get(cell, []) if h in by]
        if not hs:
            continue
        san = asan(target, harness_alone, n, os.path.join(work, f"asan_{cell}"), [bytes.fromhex(h) for h in hs],
                   module=candidate_c)
        out[cell] = []
        for h in hs:
            sfn, sline = m_site(sites, by[h], 1, lmap)
            i = bytes.fromhex(h)
            out[cell].append({"input": h, "m_site": f"{sfn}:{sline}" if sfn else None,
                              "confirmed": True, "at_reported_access": sfn == fn and sline == line,
                              "asan": san.get(i), "asan_agreed": None if i not in san else san[i] != "clean"})
    return out


def cells_line(per, domain_n):
    """count.report's machine-readable line, its fields computed as it computes them, counting=enumerated."""
    total = sum(per.values())
    eq = per["equivalent"] + per.get(TRIVIAL, 0)
    denom = total - per["removed"] - per["remaining"]
    out = ("cells " + " ".join(f"{c}={per[c] + (per.get(TRIVIAL, 0) if c == 'equivalent' else 0)}" for c in CELL_ORDER)
           + f" {TRIVIAL}={per.get(TRIVIAL, 0)} total={total} domain={domain_n} uncounted=0")
    if denom > 0:
        out += f" equivalent_pct={round(eq * 10000 // denom / 100, 2)}"
    if domain_n:
        out += (f" v_pct={round((per['remaining'] + per['introduced']) * 1000000 // domain_n / 10000, 4)}"
                f" vul_share_pct={round((per['removed'] + per['remaining']) * 1000000 // domain_n / 10000, 4)}"
                f" removed_pct={round(per['removed'] * 1000000 // domain_n / 10000, 4)}"
                f" remaining_pct={round(per['remaining'] * 1000000 // domain_n / 10000, 4)}")
    return out + " counting=enumerated"


def seen(out, paths, n, cap=256):
    """contradiction's cases from a symbolic run: each path on which M failed, with its witness."""
    import engine
    cases = []
    for p in paths:
        if len(cases) >= cap:
            break
        if not (p.viol_v or p.viol_p) or not p.ktest:
            continue
        try:
            w = bytes(engine.witness(out, p.ktest, n))
        except (OSError, ValueError, KeyError):
            continue
        if len(w) < n:
            continue
        cases.append((f"the symbolic run's path {p.ktest}", w, bool(p.viol_v and p.v_ran), bool(p.viol_p)))
    return cases


def reproduces(p, want_v, want_p):
    """Whether a path fails M where another measurement saw it fail, in the vulnerable version (want_v) or the
    candidate (want_p). Where the candidate's violation ended the path before the vulnerable version ran, M
    failing there does not contradict the vulnerable version's."""
    if p is None:
        return False
    if want_p and not p.viol_p:
        return False
    return not want_v or (p.viol_v if p.v_ran else p.viol_p)


def contradiction(slots, live, cases):
    """The first case the enumeration contradicts, as text, else None. A case is (what, input, M failed in the
    vulnerable version, M failed in the candidate); the enumeration's record for it is the input with its live
    bytes and the dead bytes at the PoC's."""
    def sides(v, p):
        return " and ".join(s for s, f in (("the vulnerable version", v), ("the candidate", p)) if f)
    for what, inp, want_v, want_p in cases:
        s = slots[sum(inp[b] << (8 * j) for j, b in enumerate(live))]
        q, how = path_of(s)
        if not reproduces(q, want_v, want_p):
            got = (f"ends {how}" if q is None else
                   f"fails M in {sides(q.viol_v, q.viol_p)}" if q.viol_v or q.viol_p else "fails M in neither version")
            return (f"{what} fails M in {sides(want_v, want_p)} on {inp.hex()}, and the enumerated input that stands "
                    f"for it, {s.input.hex()} (live byte(s) {live}), {got}")
    return None


def judge_hook(target, candidate, n, work, linked, harness_alone, candidate_c, kfacts=None, jobs=0, poc=None,
               poc_fails=False, seen=(), aside=None):
    """For run.py: None where enumeration does not apply or contradicts another measurement (the reason printed,
    and appended to `aside` where set aside), else {"run": (facts, paths, notes) for explore(native=...),
    "enumerated": the handoff's cells, witnesses and domain}. `poc` is the contract's PoC line, on which its replay
    saw M fail where `poc_fails`; `seen`, the symbolic run's paths that failed M (seen())."""
    if os.environ.get("VP_ENUM_NATIVE", "1") == "0":
        return None
    try:
        live, dead, slots, notes, secs = judge_slots(target, candidate_c, harness_alone, n,
                                                     os.path.join(work, "enumerate"), linked, jobs, poc=poc)
    except (Refused, RuntimeError) as e:
        print(f"[2] native enumeration does not apply: {str(e)[:300]}")
        return None
    factor = 256 ** len(dead)
    per, wit = cells(slots, factor)
    admitted = sum(1 for s in slots if s.kind != K_EXCL) * factor
    print(f"[2] native enumeration: {len(slots)} input(s) of live byte(s) {live} run natively in {secs}s"
          + (f", dead byte(s) {dead} held at the PoC's values (x{factor})" if dead else "")
          + f"; {admitted} admitted" + "".join("; " + x for x in notes))
    cases = ([("the PoC, by the contract's replay,", bytes(poc[:n]), True, False)]
             if poc_fails and poc is not None and len(poc) >= n else [])
    why = contradiction(slots, live, cases + list(seen))
    if why:
        print(f"[2] native enumeration set aside: {why}; "
              + ("the symbolic run's partial result stands" if kfacts is not None else "the symbolic run decides"))
        if aside is not None:
            aside.append(why)
        return None
    wv = witnesses(target, harness_alone, candidate_c, n, os.path.join(work, "enumerate"), wit, slots,
                   os.path.join(work, "enumerate", "twin", "twin"))
    for cell, ws in wv.items():
        for w in ws:
            print(f"[2]   {cell} witness {w['input']}: M failed first at {w['m_site'] or 'no located access'} in "
                  f"the candidate ({'the reported access' if w.get('at_reported_access') else 'another access to the reported object'}); "
                  f"ASan: {w['asan']}")
    return {"run": native_run(slots, factor, kfacts),
            "enumerated": {"per": per, "domain": admitted, "witnesses": wv, "first": wit, "live_bytes": live,
                           "dead_bytes": dead, "factor": factor, "seconds": secs, "line": cells_line(per, admitted)}}


def upfront(target, n, contract=None):
    """Whether the judge enumerates before any KLEE run: the admitted contract's own derivation was enumerated (its
    spec run stopped at its limit), or bounded.recommend marks the target object expensive (facts.json)."""
    if os.environ.get("VP_ENUM_NATIVE", "1") == "0":
        return False
    rounds = ((contract or {}).get("synthesis") or {}).get("rounds")
    if rounds and os.path.exists(os.path.join(L.WORK, f"synth_{target.name}_N{n}", f"round{rounds}", "spec",
                                              "kleeout", MARKER)):
        return True
    try:
        import facts as F
        f = F.load(os.path.join(L.WORK, f"synth_{target.name}_N{n}"))
        rec = F.recommender() if f else None
        obj = next((o for o in (f or {}).get("objects") or [] if o.get("target")), None)
        return bool(rec and obj and rec(obj, f)[0])
    except Exception:
        return False


def judge(target, candidate, n, work, *, harness, linked=None, harness_alone=None, jobs=0):
    """A candidate's cells and verdict from its whole live domain, standalone (the CLI and evidence)."""
    import engine, classify as C
    candidate_c = target.path(candidate + ".c")
    harness_alone = harness_alone or harness
    t0 = time.time()
    if linked is None:
        linked, _info = engine.build_diff(target, harness, candidate_c, n, os.path.join(work, "diff"))
    try:
        live, dead, slots, notes, secs = judge_slots(target, candidate_c, harness_alone, n, work, linked, jobs)
    except (Refused, RuntimeError) as e:
        return {"refused": str(e)[:400]}
    factor = 256 ** len(dead)
    per, wit = cells(slots, factor)
    facts, paths, rn = native_run(slots, factor)
    run_violation = any(p.viol_v for p in paths)
    blocked = []
    if (rn.get("unattributed_kinds") or {}).get("vprrdrop"):
        blocked.append(("REPLAY_WRITE_PAST_RECORD", f"on {rn['unattributed_kinds']['vprrdrop']} input(s) a replayed "
                        f"call's recorded write extends past the recorded object it lands in"))
    if rn["unattributed"]:
        blocked.append(("PATHS_UNATTRIBUTED", f"{rn['unattributed']} input(s) ended in a way neither version "
                                              f"accounts for ({rn['unattributed_kinds']})"))
    if rn["unsound"]:
        import engine
        blocked.append(("HARNESS_UNSOUND", engine.unsound_detail(rn)))
    v = C.decide(paths, violation_present=run_violation, exploration_completed=facts["exploration_completed"],
                 path_loss=facts["path_loss"] or bool(rn["unattributed"]), blocked=blocked)
    admitted = sum(1 for s in slots if s.kind != K_EXCL) * factor
    lines = [(f"VERDICT: {v.label}   [{v.completeness}]" if isinstance(v, C.Verdict)
              else f"NO VERDICT: {v.signal}   [{v.completeness or C.INCOMPLETE}]"), cells_line(per, admitted)]
    return {"verdict": v.label if isinstance(v, C.Verdict) else v.signal,
            "completeness": getattr(v, "completeness", None), "cells": dict(per, total=sum(per.values()),
                                                                            domain=admitted),
            "witnesses": witnesses(target, harness_alone, candidate_c, n, work, wit, slots,
                                   os.path.join(work, "twin", "twin")), "lines": lines,
            "live_bytes": live, "dead_bytes": dead, "notes": notes, "seconds": round(time.time() - t0, 1),
            "refused": None}


def main():
    import argparse
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("mode", choices=("spec", "judge"))
    ap.add_argument("--target", required=True)
    ap.add_argument("--candidate")
    ap.add_argument("--n", type=int, required=True)
    ap.add_argument("--harness", required=True)
    ap.add_argument("--harness-alone")
    ap.add_argument("--linked")
    ap.add_argument("--work")
    ap.add_argument("--jobs", type=int, default=0)
    a = ap.parse_args()
    import targetspec
    t = targetspec.TARGETS[a.target]
    work = a.work or os.path.join(L.WORK, f"enum_{a.target}_{a.mode}_{a.candidate or 'vul'}_N{a.n}")
    if a.mode == "spec":
        import klee_feedback as kf
        d = enumerate_spec(t, a.harness, a.n, work, None, linked=a.linked, jobs=a.jobs)
        print(json.dumps({k: d.get(k) for k in ("refused", "run", "enumeration", "violations_total")}, default=str))
        if not d.get("refused"):
            print(kf.render(d))
    else:
        d = judge(t, a.candidate, a.n, work, harness=a.harness, linked=a.linked, harness_alone=a.harness_alone,
                  jobs=a.jobs)
        if d.get("refused"):
            print(f"REFUSED: {d['refused']}")
        else:
            print("\n".join(d["lines"]))
            print(json.dumps({k: d[k] for k in ("cells", "witnesses", "live_bytes", "dead_bytes", "notes", "seconds")}))


if __name__ == "__main__":
    main()
