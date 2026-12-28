#!/usr/bin/env python3
"""contract.py -- derive the contract from the vulnerable program alone.

The contract is admitted when the reported input faults under a guard page at the reported
line with the declared bound firing, the bound and the hardware agree on every replayed
input (the whole domain below FULL_REPLAY_LIMIT), the bound is the engine's, and no input
byte is concrete at the call. The symbolic run is recorded and refuses only where it
contradicts that evidence (an unsound path, a per-path disagreement with the replay).

Usage: contract.py [N] [harness.c]
"""
from __future__ import annotations
import glob, hashlib, json, os, re, shutil, subprocess, sys, time
from typing import NamedTuple

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
import targetspec, engine, probes, replaygen, ktest, stubs, scratch   # noqa: E402
from engine import read_text, write_text                     # noqa: E402


def read_bytes(path):
    with open(path, "rb") as fh:
        return fh.read()
import signals as SIG                                       # noqa: E402
import bounded                                              # noqa: E402
from engine import sh, RT, KINC, sink_mode               # noqa: E402
import native_limit                                      # noqa: E402

# Replay every input when the domain is no larger than this, otherwise replay the
# witnesses the run produced.
FULL_REPLAY_LIMIT = 1 << 24
# How many leading from_task.candidates() are crossed with tails, and the pair cap,
# where the harness declared symbolic objects beside the engine's.
SHAPE_CANDIDATES = 6
CROSS_CAP = 4096
# How many excluded inputs the contract lists by value; the count itself is exact.
EXCLUDED_LIST_CAP = 1 << 20
# Inputs sampled for an assume when the domain is too large to replay in full.
ASSUME_SAMPLE = 4096


def digest(path):
    return hashlib.sha256(read_bytes(path)).hexdigest()[:16]


def bound_expression(harness_c):
    """The bound the harness declared, read back out of its own source."""
    m = re.search(r'vp_bound_set\s*\(([^;]*)\)\s*;', read_text(harness_c))
    return re.sub(r'\s+', ' ', m.group(1)).strip() if m else "(not found)"


def stand_ins_on_slice(target):
    """Callees that decide the faulting access, by the backward slice, but that the module
    does not define: the analysis runs them as stand-ins, so a verdict that rests on them
    rests on the stand-in, not on the program's code."""
    env = getattr(target, "environment", None) or {}
    on_slice = set(((env.get("slice") or {}).get("calls")) or [])
    outside = set(getattr(target, "stubs", None) or [])
    return sorted(on_slice & outside)


def specification(target):
    """The claim in the program's terms (object, parameter, size, domain), the same whichever
    harness established it, unlike bound_expression's harness text."""
    env = getattr(target, "environment", None) or {}
    ck, dom = env.get("checker") or {}, env.get("domain") or {}
    stand_ins = stand_ins_on_slice(target)
    if ck.get("status") != "READY":
        return {"status": ck.get("status") or "UNKNOWN",
                "reason": ck.get("reason") or "the checker was not derived, so the claim "
                                              "exists only in the harness's own terms",
                "stand_ins_on_slice": stand_ins}
    base = ck.get("base") or {}
    ext = (getattr(target, "object_extent", None) or {}).get("object_size")
    bound = {"object": base, "size": ext or ck.get("size"),
             "predicate": ck.get("predicate"), "reads": ck.get("reads")}
    if ext and ext != ck.get("size"):
        bound["size_reported"] = ck.get("size")
    return {
        "stand_ins_on_slice": stand_ins,
        "status": "READY",
        "function": target.function,
        "bound": bound,
        "access": {"class": ck.get("class"), "line": ck.get("line")},
        "domain": {"input_bytes": dom.get("n"), "rule": dom.get("rule"),
                   "reason": dom.get("reason")},
    }


INCOMPLETE_TAG = re.compile(r"incomplete type '(struct|union) ([A-Za-z_]\w*)'")


def stub_source(target, complete=(), untyped=False):
    """An empty definition of the function under test, for linking the harness's setup.
    Tags in `complete` are defined as one byte, since a by-value parameter needs a complete type.
    `untyped`: the signature names a type the headers do not declare (the agent's harness includes
    the project's own); the probe never calls F, so a definition of the symbol alone links."""
    stand_in = "".join(f"{k} {t} {{ char vp__pad; }};\n" for k, t in complete)
    if untyped:
        return ("int %s() { return 0; }\n__attribute__((weak)) void *vp_program_function(unsigned vp_k, "
                "const char *vp_n) { (void)vp_k; (void)vp_n; return 0; }\n" % target.function)
    return ("#include <stdint.h>\n#include <stddef.h>\n"
            + "\n".join(f'#include "{h}"' for h in target.headers) + "\n"
            + stand_in
            + replaygen.stub_definition(target) + "\n")


def stub_at_fault(stderr, stub):
    """Whether a failed probe build failed in the stub: an error in its own signature
    (a type the headers do not declare), or a definition it repeats from the headers it includes.
    The linker names the unit by its
    source for code (`stub.c:(.text+0x0)`) and by its object for data
    (`stub-9736af.o:(.data+0x160)`); an undefined reference from it is the headers' code too."""
    name = os.path.basename(stub)
    obj = re.compile(r"/" + re.escape(os.path.splitext(name)[0]) + r"-\w+\.o:\(")
    return any((stub in ln and "error:" in ln)
               or ((ln.startswith(name + ":") or obj.search(ln))
                   and ("multiple definition of" in ln or "undefined reference to" in ln))
               for ln in stderr.splitlines())


def declared_span(target, harness_c, N, work, extra_sources=()):
    """The bound the harness declared, read back by running its own setup."""
    os.makedirs(work, exist_ok=True)
    stub = os.path.join(work, "stub.c")
    sink = [f"-D{x}" for x in engine.sink_defines(target, N, harness_c)] if sink_mode() else []
    cmd = ["clang-14", "-O0", f"-DVP_N={N}", *sink, f"-I{L.CONTRACT_SYNTHESIS}", f"-I{KINC}",
           *target.cflags, f"-I{RT}", harness_c, stub, *extra_sources, f"{RT}/vp_probes.c",
           f"{RT}/vp_undolog.c", f"{HERE}/harness_probe.c", "-o", f"{work}/probe"]
    complete, untyped = [], False
    for _ in range(5):
        write_text(stub, stub_source(target, complete, untyped))
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode == 0:
            break
        more = [t for t in dict.fromkeys(INCOMPLETE_TAG.findall(r.stderr)) if t not in complete]
        if not more:
            # an error the stub itself causes: the untyped stub
            if untyped or not stub_at_fault(r.stderr, stub):
                break
            untyped = True
            continue
        complete += more
    sh(*cmd)
    r = engine.run_agent([f"{work}/probe"], capture_output=True, text=True, errors="replace")
    if r.returncode != 0 or not r.stdout.strip():
        # The harness's own setup died before it could say what it declared. That is a
        # fact about the harness, which the agent can act on, not a defect of the tool.
        raise engine.BuildError(
            f"the harness's setup did not complete: the declaration probe exited "
            f"{r.returncode}" + (f"; {r.stderr.strip().splitlines()[-1][:160]}" if r.stderr.strip() else ""))
    lines = r.stdout.strip().split("\n")
    # the bound, then what the harness declared symbolic: its own account of the domain
    head = lines[0].split()
    span = int(head[0] or 0)
    declared = {"bytes": int(head[1]) if len(head) > 1 else 0,
                "objects": int(head[2]) if len(head) > 2 else 0}
    if not sink_mode():
        return span
    size, base_off, e_off, err, other = (int(x) for x in lines[1].split())
    # Every code the runtime can set, named, so the agent reads a reason rather than a number.
    reason = {0: "", 1: "vp_sink_object was called more than once",
              2: "the harness declared a bound other than the engine's, which is the "
                 "reported object over the size the report gives it",
              3: "vp_bound_set was called without obtaining the object",
              4: "vp_sink_object was called with the engine not in sink mode",
              5: "the object could not be allocated",
              6: "the undo log was not linked, so the pre-state cannot be restored",
              7: "vp_input was called before vp_sink_object; the object is obtained "
                 "first whether or not the input is its own bytes, because the "
                 "object takes the guarded placement of whichever call comes first",
              8: "vp_input was called more than once",
              10: "a bounded size (vp_bounded) is 0 or wrapped past its real value at the t "
                  "the harness was built at"}.get(err, f"declaration error {err}")
    S = engine._sink_bytes(target, N, harness_c)
    layout, why = engine.input_layout(target, N, harness_c)
    return {"span": span, "declared": declared, "enabled": True, "rz": engine.RZ, "input_bytes": N,
            "sink_bytes": S, "input_layout": layout, "input_layout_why": why,
            "allocation_bytes": size, "base_off": base_off, "E_off": e_off,
            "E_is_object_end": (err == 0 and base_off == engine.RZ and e_off == engine.RZ + S),
            "decl_err": err, "decl_reason": reason, "other_symbolic": other}


def _build_replay_sink(target, harness_c, N, work, extra_sources=(), module=None, asan=False, ll_hook=None):
    """Build the harness-shaped native replay (VP_SINK_OBJECT=1), the same extra
    sources linked as the symbolic run's. Returns the binary and how many checks
    landed inside the function under test. Raises engine.BuildError when the
    program has an access the check cannot cover.

    `module` is the source to build, the vulnerable program by default. A candidate
    builds the same way, so the crashing input can be replayed against it under the
    same guard page and the same declared bound. `ll_hook` rewrites the module's IR
    before the access checks are placed (census.py's logging calls, bounds.py's traces)."""
    os.makedirs(work, exist_ok=True)
    src = module or target.path(target.vulnerable)
    ll = engine.emit_instrumented(target, src, f"{work}/vul.ll", (f"VP_N={N}",))
    engine.require_definition(ll, target, f"{os.path.basename(src)}")
    ll, _ = engine.replay_redirect(target, ll, harness_c)
    if ll_hook is not None:
        ll = ll_hook(ll)
    engine.harden(ll, os.path.basename(src))
    site = None
    vul_src = target.path(target.vulnerable)
    if module and os.path.abspath(module) != os.path.abspath(vul_src):
        import allocmodel
        if (getattr(target, "object_extent", None) or {}).get("alloc_site") or allocmodel.carve_site(target):
            # A candidate's module is bound at its own allocation site, as the differential build binds it
            vul_ll = engine.emit_instrumented(target, vul_src, f"{work}/vul_site.ll", (f"VP_N={N}",))
            prev, engine._CANDIDATE_C = engine._CANDIDATE_C, module
            try:
                site = engine.candidate_site(target, vul_ll)
            finally:
                engine._CANDIDATE_C = prev
    ll, stats = engine.instrument_sink(target, ll, [], 0, "vul", probes.defined_symbols(ll), site=site)
    checks_in_fn = stats["per_fn"].get(target.function, 0)
    write_text(f"{work}/v.ll", ll)
    rsrc = os.path.join(work, "replay.c")
    write_text(rsrc, replaygen.generate_sink(target))
    # The harness as the symbolic run sees it: instrumented, its callbacks gated.
    hll, _ = engine.instrument_harness(target, work, harness_c,
                                       (f"VP_N={N}", *engine.sink_defines(target, N, harness_c)))
    # a stand-in under a C library name the driver itself calls would run the driver too: the driver
    # reads and answers through raw system calls, and the names it still needs are refused here
    clash = replaygen.driver_clash(set(stubs.DEFINE.findall(ll)) | set(stubs.DEFINE.findall(read_text(hll))))
    if clash:
        raise engine.BuildError(replaygen.clash_message(clash))
    # what the symbolic link stubs, the C library included, is stubbed here too (a closure's
    # fclose on a replayed FILE would run libc's natively, a zero in KLEE)
    defined = _defined_in(extra_sources, target, work)
    if defined is not None:
        (ll, htext), _n = stubs.native_parity([ll, read_text(hll)], engine._host_symbol, defined)
        write_text(f"{work}/v.ll", ll)
        write_text(hll, htext)
    # what nothing linked defines is stood in at link, as in the symbolic run
    # The sanitizer build: every function of the module and the harness instrumented, and the
    # object's padding poisoned before the call (replaygen.py).
    san = (["-fsanitize=address", "-DVP_ASAN=1"] if asan else [])
    vll = f"{work}/v.ll"
    if asan:
        vll, hll = _sanitized(vll), _sanitized(hll)
    cmd = ["clang-14", "-O0", "-g", "-no-pie", f"-DVP_N={N}",
           *[f"-D{x}" for x in engine.sink_defines(target, N, harness_c)], *san,
           f"-I{L.CONTRACT_SYNTHESIS}", f"-I{KINC}", *target.cflags, f"-I{RT}",
           vll, hll, *extra_sources, f"{RT}/vp_probes.c", f"{RT}/vp_undolog.c", rsrc,
           *engine.g2_native_parts(harness_c), "-o", f"{work}/replay"]
    try:
        engine.sh_native(cmd, [ll, read_text(hll)], f"{work}/stubs_native")
    except engine.BuildError as e:
        # an error replay.c itself causes, as the probe's stub can (stub_at_fault): the untyped form
        if not stub_at_fault(str(e), rsrc):
            raise
        write_text(rsrc, replaygen.generate_sink(target, untyped=True))
        engine.sh_native(cmd, [ll, read_text(hll)], f"{work}/stubs_native")
    return f"{work}/replay", checks_in_fn


def _defined_in(sources, target, work):
    """The functions the extra C sources define (they are linked in both runs), or None where
    one does not compile to IR here."""
    out = set()
    for i, src in enumerate(sources or ()):
        r = subprocess.run(["clang-14", "-O0", "-S", "-emit-llvm", *target.cflags, f"-I{RT}",
                            f"-I{KINC}", src, "-o", f"{work}/extra_{i}.ll"], capture_output=True, text=True)
        if r.returncode:
            return None
        out |= set(stubs.DEFINE.findall(read_text(f"{work}/extra_{i}.ll")))
    return out


def _sanitized(ll_path):
    """The module with every function marked sanitize_address, which the sanitizer's pass
    needs and only the C front end sets."""
    out = ll_path[:-3] + "_asan.ll"
    t = re.sub(r'^(attributes #\d+ = \{)(.*)\}',
               lambda m: m.group(0) if "sanitize_address" in m.group(2)
               else m.group(1) + m.group(2) + " sanitize_address }", read_text(ll_path), flags=re.M)
    write_text(out, t)
    return out


def _overflow_class(kind):
    """The sanitizer's error class, where the object lives aside: the harness makes the
    target a heap object whatever the report's run had."""
    if kind == "use-after-poison":          # the object's poisoned padding: past the object
        return "buffer-overflow"
    k = re.sub(r'^(heap|stack|global|dynamic-stack|container)-', '', kind or "") or None
    # the padding is poisoned on both sides of the engine's object, so a stack underflow (the
    # report's local) is the same class off its other end, as heap-buffer-overflow is
    return "buffer-overflow" if k == "buffer-underflow" else k


_SAN_KIND = re.compile(r"ERROR: AddressSanitizer: ([\w-]+)")
_SAN_SEGV = re.compile(r"ERROR: AddressSanitizer: SEGV on unknown address (0x[0-9a-f]+)")
_SAN_FRAME = re.compile(r"^\s*#\d+ 0x[0-9a-f]+ in (\S+) (\S+?):(\d+)(?::\d+)?\s*$", re.M)
_SAN_RUNTIME = ("__asan", "__interceptor", "__sanitizer", "__libc", "_start")


def _wild_overflow(want_kind, stderr, stdout):
    """True where the sanitizer's SEGV is on the access M first failed on (the replay's M_AT): an overflow that
    leaves the object far enough to land on unmapped memory, which the report's run had mapped."""
    s, a = _SAN_SEGV.search(stderr or ""), re.search(r"^M_AT (0x[0-9a-f]+)$", stdout or "", re.M)
    return bool(s and a and _overflow_class(want_kind) == "buffer-overflow"
                and 0 <= int(s.group(1), 16) - int(a.group(1), 16) < 8)


def _san_run(binary, poc, env, want):
    """(result, error match, got) of one native run of the sanitizer build on `poc`: the error class and the
    report's frame, wherever it is on the stack, else the top frame."""
    cmd = [binary]
    r = engine.run_agent(cmd, input=bytes(poc).hex() + "\n", capture_output=True, text=True,
                         errors="replace", env=env, timeout=int(os.environ.get("VP_REPLAY_TIME") or 1800))
    if ("AddressSanitizer" not in r.stderr and r.returncode < 0 and shutil.which("setarch")
            and not getattr(r, "vp_limit", None)):            # a run the bound stopped is not rerun
        # a kernel whose address-space randomisation the sanitizer's shadow cannot take
        r = engine.run_agent(["setarch", "-R"] + cmd, input=bytes(poc).hex() + "\n",
                             capture_output=True, text=True, errors="replace", env=env,
                             timeout=int(os.environ.get("VP_REPLAY_TIME") or 1800))
    m = _SAN_KIND.search(r.stderr)
    frames = [(f, os.path.basename(fl), int(ln)) for f, fl, ln in _SAN_FRAME.findall(r.stderr)
              if not f.startswith(_SAN_RUNTIME) and "compiler-rt" not in fl]
    frames = [(f[:-len("_vul")] if f.endswith("_vul") else f, fl, ln) for f, fl, ln in frames]
    # a callee the harness stands in for (a shim of strncpy, say) may be the frame that faults
    at = next((fr_ for fr_ in frames if fr_[0] == want["function"]), None)
    top = at or (frames[0] if frames else None)
    got = {"kind": m.group(1) if m else None, "function": top[0] if top else None,
           "file": top[1] if top else None, "line": top[2] if top else None}
    return r, m, got


def sanitizer_check(target, harness_c, N, work, extra_sources=(), poc=None, module=None):
    """The harness validation: the reported input, run once natively through the harness under
    the sanitizer the report came from, must give the report's error class at the report's
    function and line, and M must fail on it. Nothing else of the domain is replayed.
    `poc` and `module` replay another input on another version (a bounded judge's witness at the
    real size, bounds.py); the build is at the real size either way."""
    poc = target.poc_for(N) if poc is None else poc
    rep = target.report or {}
    fr = rep.get("frame") or []
    want = {"kind": rep.get("kind"), "function": fr[1] if len(fr) > 1 else None,
            "file": os.path.basename(fr[2]) if len(fr) > 2 and fr[2] else None,
            "line": fr[3] if len(fr) > 3 else None}
    out = {"checked": False, "reproduced": False, "assertion_failed": False, "want": want}
    if poc is None:
        out["why"] = "no input on record at this length"
        return out
    with bounded.at(None):      # the PoC is the real run's input: C4 at the real size
        binary, _ = _build_replay_sink(target, harness_c, N, os.path.join(work, "asan"), extra_sources,
                                       module=module, asan=True)
    env = dict(os.environ, ASAN_OPTIONS="detect_leaks=0:halt_on_error=1:symbolize=1:handle_segv=1")
    sym = shutil.which("llvm-symbolizer-14") or shutil.which("llvm-symbolizer")
    if sym:
        env["ASAN_SYMBOLIZER_PATH"] = sym
    r, m, got = _san_run(binary, poc, env, want)
    out.update(checked=True, got=got, exit=r.returncode,
               assertion_failed=bool(re.search(r"^M 1$", r.stdout, re.M)),
               report=r.stderr[-4000:])
    # The class and the function decide; the line only where the module is the report's file
    # (a target may carry the function in a file of its own).
    same_file = want["file"] is None or got["file"] == want["file"]
    out["line_matches"] = same_file and (want["line"] is None or got["line"] == want["line"])
    out["wild"] = _wild_overflow(want["kind"], r.stderr, r.stdout)
    out["reproduced"] = (bool(m) and (want["kind"] is None or out["wild"]
                                      or _overflow_class(got["kind"]) == _overflow_class(want["kind"]))
                         and (want["function"] is None or got["function"] == want["function"])
                         and (not same_file or out["line_matches"]))
    return out


def crash_witness(target, candidate_c, N, work, harness_c, extra_sources=(), at_line=None,
                  poc=None):
    """Replay the reported crashing input on a candidate under phase 1's harness, guard page and
    bound. None where there is no input of length N, else what the two oracles saw."""
    # The contract's input, since only the contract records an input the search found.
    if poc is None:
        poc = target.poc_for(N)
    # a loop's PoC may go on past the N input bytes, into the objects the harness makes symbolic, as a bare
    # replay line lays them out (loop.py)
    if poc is None or len(poc) < N:
        return None
    try:
        binary, _ = _build_replay_sink(target, harness_c, N, work, extra_sources,
                                       module=candidate_c)
        rec = [r for r in _replay_lines_full(binary, [bytes(poc).hex()], work) if r]
    except engine.BuildError as e:
        return {"built": False, "why": str(e)[:200]}
    if not rec:
        return {"built": True, "ran": False}
    declared, faulted, excluded, _na, off, _at_obj, frames, in_obj, off_obj = rec[0]
    line = _fault_lines(binary, [frames], target.function,
                        os.path.basename(target.source_file or ""))[0] if frames else None
    # The report's line, only where its frame names the function under test: elsewhere the
    # number belongs to another function and comparing it to this one's is meaningless.
    # search_poc_sink already gates it this way.
    fr = (target.report or {}).get("frame") or []
    at = at_line if at_line is not None else (fr[3] if len(fr) > 3 and fr[1] == target.function
                                              else None)
    # Recorded, not decisive. The guard is two-sided, `declared` is module-wide, and
    # inserted lines shift `line`.
    same_end = off is None or off >= 0          # at or past E, not before the base
    return {"built": True, "ran": True, "input": list(poc),
            "declared": bool(declared), "faulted": bool(faulted),
            "excluded": excluded > 0, "in_object": in_obj, "off_object": off_obj,
            "first_off": off, "past_the_end": same_end,
            "at_line": line, "report_line": at, "line_matches": (at is not None and line == at),
            "corroborates_still_crashes": (bool(declared) and bool(faulted)
                                           and not (excluded > 0) and same_end
                                           and at is not None and line == at)}


def vulnerable_replay(target, N, work, harness_c, inputs, extra_sources=()):
    """The vulnerable program, built as crash_witness builds it, run once on each input of N bytes:
    {input: {"ran", "violates", "declared", "faulted", "excluded"}}. M fails where the declared bound
    fires or the run faults at the target object (fault_class)."""
    inputs = sorted({bytes(w) for w in inputs if w is not None and len(w) >= N})
    if not inputs:
        return {}
    binary, _ = _build_replay_sink(target, harness_c, N, work, extra_sources)
    out = {}
    for w, rec in zip(inputs, _replay_lines_full(binary, [w.hex() for w in inputs], work)):
        if not rec:
            out[w] = {"ran": False}
            continue
        declared, faulted, excluded, _na, _off, at_obj = rec[:6]
        out[w] = {"ran": True, "declared": bool(declared), "faulted": bool(faulted), "excluded": excluded > 0,
                  "violates": bool(declared) or (bool(faulted) and bool(at_obj))}
    return out


def fault_class(declared, faulted, at_obj):
    """How a replayed input is tallied under the sink gate. A hardware fault the declared
    bound did not fire on is a missed violation only when it is at the target object (on one
    of its guard pages); a fault elsewhere is an environment boundary (off-criteria code
    reached through a null-frontier word), which the checker M does not score. `spurious` is
    the bound firing with no fault, inherently at the object (the gate only fires there)."""
    if faulted and not declared:
        # a fault in the object's guard span is M failing, as KLEE's out-of-bound pointer on it is
        return "ok" if at_obj else "env"
    if declared and not faulted:
        return "spurious"
    return "ok"


class Rec(NamedTuple):
    """One replayed input, as the driver reports it."""
    declared: int          # the declared bound fired
    faulted: int           # the hardware faulted on the guard page
    excluded: int          # a klee_assume was false, so it is outside the domain
    assumes: int           # how many assumes were evaluated
    first_off: int         # where the first violation landed, from the object's base
    at_obj: int            # the fault was at the target object (on one of its guard pages)


class FullRec(NamedTuple):
    """Rec, plus what only the full replay records."""
    declared: int
    faulted: int
    excluded: int
    assumes: int
    first_off: int
    at_obj: int
    frames: list           # the fault's return addresses, stepped back into their calls
    in_obj: int            # checked accesses that landed on the engine's object
    off_obj: int           # checked accesses that landed elsewhere


class FaultRec(FullRec):
    """FullRec with what the driver says about the fault itself: the faulting instruction `pc` and the fault
    address `addr`, -1 where it did not say. Attributes, not fields, so the nine-way unpack and the records on disk
    keep their shape."""
    pc = -1
    addr = -1

    def __new__(cls, *fields, pc=-1, addr=-1):
        self = super().__new__(cls, *fields)
        self.pc, self.addr = pc, addr
        return self


def _replay_lines_full(binary, lines, work, apart=False):
    """As _replay_lines, with the frames at the fault and the object counts: one
    FullRec per input, None where the driver skips it."""
    for _ in _replay_lines(binary, lines, work, full=True, apart=apart):
        yield _


def _symbolize(binary, addrs):
    """{address: (function, file basename, line)} by the replay's own debug information, for the
    addresses it names."""
    addrs = sorted(set(addrs))
    where = {}
    if addrs:
        tool = shutil.which("llvm-symbolizer-14") or shutil.which("llvm-symbolizer")
        q = [hex(a) for a in addrs]          # already stepped back into the call site
        r = subprocess.run([tool, f"--obj={binary}", "--output-style=LLVM", "--functions=linkage"] + q,
                           capture_output=True, text=True) if tool else None
        blocks = (r.stdout.strip("\n").split("\n\n") if r else [])
        for a, block in zip(addrs, blocks):
            ls = block.split("\n")
            m = re.match(r"(.+?):(\d+)(?::\d+)?$", ls[1]) if len(ls) >= 2 else None
            if m:
                where[a] = (ls[0], os.path.basename(m.group(1)), int(m.group(2)))
    return where


def _fault_lines(binary, frames_per_input, fn, filename):
    """Per input, the line of the first frame inside the function under test at the
    fault, by the replay's own debug information; None where nothing faulted, -1
    where the fault's frames name no line in the function."""
    where = _symbolize(binary, [a for fr in frames_per_input for a in fr])
    out = []
    for fr in frames_per_input:
        if not fr:
            out.append(None)
            continue
        inside = [where[a][2] for a in fr if a in where and where[a][0].replace("_vul", "") == fn
                  and where[a][1] == os.path.basename(filename)]
        out.append(inside[0] if inside else -1)
    return out


def _why_stopped(r, feed=None):
    """Why the replay driver exited non-zero: the bound that stopped it, else its stderr, else the signal
    that killed it."""
    limit = native_limit.limit_text(r)
    if limit:
        return limit
    err = (r.stderr or "").strip()
    if err:
        return err[:300]
    if r.returncode < 0:
        import signal as _sig
        try:
            name = _sig.Signals(-r.returncode).name
        except ValueError:
            name = "signal %d" % -r.returncode
        hint = {"SIGSEGV": "it read or wrote out of bounds before the harness could report",
                "SIGABRT": "the C library aborted it, usually a heap check",
                "SIGFPE": "a division or modulo by zero",
                "SIGBUS": "a misaligned or unmapped access"}.get(name, "")
        return f"killed by {name}{', ' + hint if hint else ''}, with nothing on stderr"
    return (f"exit {r.returncode} with nothing on stderr"
            + (f"; the inputs it was given are in {os.path.basename(os.path.dirname(feed))}/"
               f"{os.path.basename(feed)}" if feed else ""))


def _hung_on(work, feed):
    """Which input the replay was on when it ran out of time or ended. Every input it
    finished wrote a line, so the next one in the feed is the one that did not return."""
    try:
        done = sum(1 for _ in open(os.path.join(work, "out.txt"), errors="replace"))
        fed = [ln.strip() for ln in open(feed)]
    except OSError:
        return "the search left nothing to read"
    if done >= len(fed):
        return f"all {done} input(s) were consumed, so the driver itself did not exit"
    return (f"input {done + 1} of {len(fed)}, {fed[done]!r}, did not return; "
            f"the {done} before it did")


# A sink replay record: two to seven integers, then at most the frames at the fault. The
# default runtime's: declared, faulted. Matched on the whole line, since a full domain is
# millions of them.
RECORD = re.compile(r"[ \t]*-?[0-9]+(?:[ \t]+-?[0-9]+){1,7}"
                    r"(?:[ \t]+bt=(?:(?:0x)?[0-9a-fA-F]+(?:,(?:0x)?[0-9a-fA-F]+)*)?)?"
                    r"(?:[ \t]+pc=[0-9a-fA-F]+)?(?:[ \t]+fa=[0-9a-fA-F]+)?\s*")
PAIR = re.compile(r"[ \t]*-?[0-9]+[ \t]+-?[0-9]+\s*")


def _answers(work, feed, fed, record):
    """The driver's answers in out.txt, in order: a record's fields, or None for `skip`.
    It answers every input on a stream of its own, so a line of any other shape is not an
    answer. Raises, as soon as it shows, where it answered other than once per input."""
    def answer(line):
        return record.fullmatch(line) or line.strip() == "skip"
    seen = 0
    with open(os.path.join(work, "out.txt"), errors="replace") as fh:
        for line in fh:
            if not answer(line):
                continue
            seen += 1
            if seen > fed:
                seen += sum(1 for ln in fh if answer(ln))
                raise engine.BuildError(
                    f"the native replay printed {seen} record(s) for {fed} input(s): a line longer "
                    f"than it reads was taken as more than one input")
            yield None if line.strip() == "skip" else line.split()
    if seen < fed:
        raise engine.BuildError(f"the native replay printed {seen} record(s) for {fed} input(s): "
                                + _part_way(work, feed, fed, seen, record))


def _answer_count(work, record):
    """How many answers (records or `skip`) out.txt holds; -1 when it cannot be read."""
    n = 0
    try:
        with open(os.path.join(work, "out.txt"), errors="replace") as fh:
            for line in fh:
                if record.fullmatch(line) or line.strip() == "skip":
                    n += 1
    except OSError:
        return -1
    return n


def _answered_all(work, fed, record):
    """Whether out.txt holds exactly one answer per input fed."""
    return _answer_count(work, record) == fed


def _part_way(work, feed, fed, seen, record=None):
    """Why a driver answered fewer inputs than it was fed: the harness or the function under test ended the
    process, or, with every run made in the driver's own process, the program's writes past its objects
    overwrote the driver's input buffer (a few answers for 65536 inputs, then EOF and exit 0). The
    answers' own off-object counts tell the two apart."""
    worst, faults = 0, 0
    try:
        with open(os.path.join(work, "out.txt"), errors="replace") as fh:
            for line in fh:
                if (record or RECORD).fullmatch(line):
                    p = [x for x in line.split() if not x.startswith(("bt=", "pc=", "fa="))]
                    if len(p) > 4:
                        worst = max(worst, int(p[4]))
                    if len(p) > 1 and int(p[1]):
                        faults += 1
    except (OSError, ValueError):
        pass
    seen_txt = (f"the answers report up to {worst} access(es) off the object"
                + (f", {faults} of them with a fault" if faults else "")
                + ", so the program may have overwritten the driver's own state" if worst or faults else
                "no answer reports an access off the object")
    return (f"it exited part way, by an exit or klee_silent_exit in the harness or the function under test "
            f"(a harness narrows the domain with klee_assume, never by exiting), or with its input buffer "
            f"overwritten by the program's writes past its objects; {seen_txt}; " + _hung_on(work, feed))


SHARD_MIN = 1 << 16      # a feed no longer than this runs in one process
RATE_PROBE = 8192        # inputs timed before a full replay above SHARD_MIN is chosen
HANG_QUIET = 1.0         # seconds without an answer, at least, before a cut process counts as hung on one input


def replay_shards():
    """How many driver processes a long feed is dealt to (VP_REPLAY_SHARDS, default 8)."""
    try:
        return max(1, int(os.environ.get("VP_REPLAY_SHARDS") or 8))
    except ValueError:
        return 8


class ReplayBudget(engine.BuildError):
    """The replay answered inputs steadily and its time limit cut it: a budget, not a fault of one input."""


def _shard_sizes(fed, k):
    """Contiguous slice sizes of a feed of `fed` lines over at most k processes, in feed order."""
    k = max(1, min(k, fed))
    q, r = divmod(fed, k)
    return [q + (1 if i < r else 0) for i in range(k)]


def _cut_text(work, feed, fed, limit, parts, now):
    """What a replay the time limit cut had done. parts: (out file, first feed index, lines) per process.
    A process that wrote nothing for a tenth of the limit while it had answered before, or that answered
    nothing at all, hung on one input and is named; otherwise the limit is the reason and the rate is given."""
    done = 0
    hung = None
    before = 0
    for out, first, n in parts:
        try:
            d = sum(1 for _ in open(out, errors="replace"))
            quiet = now - os.path.getmtime(out)
        except OSError:
            d, quiet = 0, limit
        done += min(d, n)
        if d < n and hung is None and (d == 0 or quiet > max(HANG_QUIET, 0.1 * limit)):
            hung, before = first + d, d
    if hung is not None or done == 0:
        i = hung or 0
        try:
            with open(feed) as fh:
                line = next(l for j, l in enumerate(fh) if j == i).strip()
        except (OSError, StopIteration):
            line = "?"
        return False, (f"input {i + 1} of {fed}, {line!r}, did not return; the {before} before it "
                       + ("did" if len(parts) == 1 else "in its slice did"))
    if done >= fed:
        return False, f"all {done} input(s) were consumed, so the driver itself did not exit"
    return True, (f"the replay answered {done} of {fed} inputs in the limit"
                  f" (about {done / max(limit, 1):.0f} per second"
                  + (f" over {len(parts)} processes" if len(parts) > 1 else "")
                  + "); the limit stopped it, not one input")


def _run_feed(binary, feed, fed, work, limit, env):
    """Run the driver over the feed and leave its answers, in feed order, in out.txt. A feed longer than
    SHARD_MIN is dealt in contiguous slices to replay_shards() processes, each under the same bounds, and
    their answers are joined in slice order, so out.txt is what one process would have written."""
    import time, threading
    out = os.path.join(work, "out.txt")
    sizes = _shard_sizes(fed, replay_shards()) if fed > SHARD_MIN else [fed]
    if len(sizes) == 1:
        with open(feed) as f, open(out, "w") as o:
            try:
                return engine.run_agent([binary], stdin=f, stdout=o, stderr=subprocess.PIPE,
                                        text=True, errors="replace", timeout=limit, env=env)
            except subprocess.TimeoutExpired:
                budget, text = _cut_text(work, feed, fed, limit, [(out, 0, fed)], time.time())
                raise (ReplayBudget if budget else engine.BuildError)(
                    f"the native replay did not finish in {limit}s: " + text)
    parts, first = [], 0
    with open(feed) as fh:
        for i, n in enumerate(sizes):
            fi = os.path.join(work, f"inputs.{i}.txt")
            with open(fi, "w") as o:
                for _ in range(n):
                    o.write(fh.readline())
            parts.append((fi, os.path.join(work, f"out.{i}.txt"), first, n))
            first += n
    res = [None] * len(parts)

    def one(i):
        fi, oi, _, _ = parts[i]
        with open(fi) as f, open(oi, "w") as o:
            try:
                res[i] = engine.run_agent([binary], stdin=f, stdout=o, stderr=subprocess.PIPE,
                                          text=True, errors="replace", timeout=limit, env=env)
            except subprocess.TimeoutExpired:
                res[i] = "time"
            except Exception as e:                      # the launch itself failed
                res[i] = e
    ts = [threading.Thread(target=one, args=(i,)) for i in range(len(parts))]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    now = time.time()
    with open(out, "w") as o:                           # joined in slice order
        for _, oi, _, _ in parts:
            with open(oi, errors="replace") as fh:
                for chunk in iter(lambda: fh.read(1 << 20), ""):
                    o.write(chunk)
    for r in res:
        if isinstance(r, Exception):
            raise r
    if any(r == "time" for r in res):
        budget, text = _cut_text(work, feed, fed, limit, [(oi, f0, n) for _, oi, f0, n in parts], now)
        raise (ReplayBudget if budget else engine.BuildError)(
            f"the native replay did not finish in {limit}s: " + text)
    # a slice short of its answers beside one with too many would join into a shifted stream
    for (_, oi, f0, n), r in zip(parts, res):
        with open(oi, errors="replace") as fh:
            got = sum(1 for line in fh if RECORD.fullmatch(line) or line.strip() == "skip")
        if got > n:
            raise engine.BuildError(f"the native replay answered {got} time(s) for the {n} input(s) from "
                                    f"input {f0 + 1} on: other than once per input")
    bad = next((r for r in res if r.returncode), None)
    return bad if bad is not None else res[0]


def replay_rate(binary, N, work):
    """Answers per second of the driver on the first RATE_PROBE inputs of the domain, each run apart as the
    validation makes them; None where the probe did not answer."""
    import time, itertools
    t0 = time.time()
    try:
        n = sum(1 for _ in _replay_lines(binary, (w.hex() for w in itertools.islice(_domain_inputs(N), RATE_PROBE)),
                                         os.path.join(work, "rate"), apart=True))
    except (engine.BuildError, OSError):
        return None
    return n / max(time.time() - t0, 1e-3)


def _replay_lines(binary, lines, work, full=False, apart=False, env=None):
    """Run the sink replay on prepared input lines. Yields, in order, one Rec per
    input, or one FullRec when full, and None for an input the driver skips; raises
    if the driver stopped or answered other than once per input.
    apart: a driver that stopped is run again with each run in a child (replaygen vp_run_apart).
    env: the driver's environment (the caller's own when None).
    Streamed both ways, since a full domain at N=3 is sixteen million lines."""
    os.makedirs(work, exist_ok=True)
    feed = os.path.join(work, "inputs.txt")
    fed = 0
    with open(feed, "w") as f:
        for ln in lines:
            f.write(ln + "\n")
            fed += 1
    # The bound is wall clock per driver process; a long feed is dealt to several.
    limit = int(os.environ.get("VP_REPLAY_TIME") or 1800)

    def run(env=None):
        return _run_feed(binary, feed, fed, work, limit, env)
    r = run(env)
    # a driver that answered every input and died after the last one (the program had broken
    # the C library's own state, such as stdin) gave every answer it was asked for. One that
    # exited 0 with answers missing stopped as well: with every run made in its own process, the
    # program's writes past its objects can overwrite the driver's input buffer, so the answers it
    # gave are read only once a run apart has answered every input
    n = _answer_count(work, RECORD)
    stopped = n < fed or (r.returncode and n != fed)
    if stopped and apart:
        r = run(dict(env or os.environ, VP_RUN_APART="1"))
        n = _answer_count(work, RECORD)
        stopped = n < fed or (r.returncode and n != fed)
    if stopped:
        if r.returncode:
            raise engine.BuildError("the native replay stopped: " + _why_stopped(r, feed))
        raise engine.BuildError(f"the native replay printed {max(n, 0)} record(s) for {fed} input(s): "
                                + _part_way(work, feed, fed, max(n, 0)))
    for p in _answers(work, feed, fed, RECORD):
        if p is None:
            yield None
            continue
        # declared fired, hardware faulted, a klee_assume was false on this
        # input (it is outside the domain), how many assumes were evaluated, and whether the
        # fault was at the target object (at_obj, the trailing integer; absent -> 0)
        bt_tok = [x for x in p if x.startswith("bt=")]
        # the faulting instruction and the fault address, after the frames
        pc = next((int(x[3:], 16) for x in p if x.startswith("pc=")), -1)
        fa = next((int(x[3:], 16) for x in p if x.startswith("fa=")), -1)
        p = [x for x in p if not x.startswith(("bt=", "pc=", "fa="))] + bt_tok      # the frames after the integers
        n = len(p) - len(bt_tok)
        rec = Rec(int(p[0]), int(p[1]), int(p[5]) if n > 5 else 0, int(p[6]) if n > 6 else 0,
               # where the first violation landed, relative to the object's base
                  int(p[2]) if n > 2 else -1, int(p[7]) if n > 7 else 0)
        if full:
            bt = next((x[3:] for x in p if x.startswith("bt=")), "")
            # a return address points after its call; one byte back is inside it
            frames = [int(a, 16) - (1 if i else 0) for i, a in enumerate(bt.split(",")) if a]
            # how many checked accesses landed on the engine's object and how many
            # elsewhere: the measure of whether the harness wired the object in at all
            in_obj = int(p[3]) if n > 3 else 0
            off_obj = int(p[4]) if n > 4 else 0
            yield FaultRec(*rec, frames, in_obj, off_obj, pc=pc, addr=fa)
        else:
            yield rec


def _is_int(t):
    """ASCII digits after at most a minus sign, which int() always reads."""
    return t.isascii() and (t.isdigit() or (t[:1] == "-" and t[1:].isdigit()))


def _domain_inputs(N):
    """Every N-byte input, least significant byte first, one at a time."""
    for v in range(1 << (8 * N)):
        yield bytes(((v >> (8 * i)) & 0xFF) for i in range(N))


def _input_bytes(objs, N):
    """The N input bytes of one path's ktest: the engine's own input object, which is
    "vp_input" where it is not the sink object, after the leading redzone."""
    have = {nm for nm, _ in objs}
    return bytes(ktest.witness(objs, "vp_input" if "vp_input" in have else "vp_sink"))[engine.RZ:engine.RZ + N]


def _witness_line(objs):
    """A ktest's objects as one replay line, the engine's record objects left out."""
    return " ".join(f"{nm}={bytes(b).hex()}" for nm, b in objs
                    if nm not in ktest.RECORD_OBJECTS and b)


FAULT_LINE_SAMPLE = 256


def fault_line_census(target, binary, fired, work):
    """Where the vulnerable version faults, by line of the function under test, over a
    bounded sample of the inputs on which both oracles fired. A diagnostic, not a gate:
    faults away from the reported line can mean that the harness builds a state no
    caller produces, but a real defect can also fault on a neighbouring line."""
    frame = (target.report or {}).get("frame")
    at_line = frame[3] if frame and frame[1] == target.function else None
    out = {"fault_lines": {}, "fault_line_sample": len(fired), "report_line": at_line,
           "faults_elsewhere": 0}
    if not fired:
        return out
    try:
        recs = list(_replay_lines_full(binary, [w.hex() for w in fired], os.path.join(work, "lines")))
        lines = _fault_lines(binary, [r.frames if r else [] for r in recs], target.function,
                             (target.report or {}).get("file", ""))
    except Exception as e:                 # a diagnostic never refuses a harness
        out["fault_lines_error"] = str(e)[:200]
        return out
    for ln in lines:
        if ln is not None and ln > 0:
            out["fault_lines"][str(ln)] = out["fault_lines"].get(str(ln), 0) + 1
    if at_line is not None:
        out["faults_elsewhere"] = sum(v for k, v in out["fault_lines"].items() if int(k) != at_line)
    return out


def _skipped(what):
    """The refusal for a line the replay skipped: nothing was compared on it."""
    return engine.BuildError(f"the native replay could not take {what}: a witness line names "
                             f"one to 32 objects, each without whitespace in its name")


def validate_bound_sink(target, harness_c, N, ktests, work, span, sink, extra_sources=()):
    """The two oracles under VP_SINK_OBJECT=1, plus the per-path agreement.

    Replays the full domain when it is small enough and the engine's object is the
    harness's only symbolic object, otherwise the paths' witnesses. Either way each
    path's own witness is replayed and its native gate bit compared with the
    symbolic run's.
    """
    binary, _ = _build_replay_sink(target, harness_c, N, work, extra_sources)
    domain = 1 << (8 * N)
    full = domain <= FULL_REPLAY_LIMIT and sink["other_symbolic"] == 0
    slow = ""
    if full and domain > SHARD_MIN:
        limit = int(os.environ.get("VP_REPLAY_TIME") or 1800)
        rate = replay_rate(binary, N, work)
        if rate:
            need = domain / (rate * replay_shards())
            if need > 0.8 * limit:
                full = False
                slow = (f" (the domain's {domain} inputs would take about {need:.0f}s at {rate:.0f} per second"
                        f" on {replay_shards()} processes, past the {limit}s limit, so it is not enumerated)")
    if full:
        inputs = _domain_inputs(N)
        lines = (w.hex() for w in _domain_inputs(N))
        scope = f"every one of the {domain} inputs in the domain"
    else:
        inputs = [_input_bytes(objs, N) for objs, _ in ktests]
        lines = [_witness_line(objs) for objs, _ in ktests]
        # The reported input too, since an unbounded overread's violating states are
        # terminated and leave no witness.
        known = target.poc_for(N)
        if known is not None and len(known) == N and bytes(known) not in inputs:
            inputs = list(inputs) + [bytes(known)]
            lines = list(lines) + [bytes(known).hex()]
        scope = (f"the {len(lines)} witnesses the run produced" + slow
                 + ("" if sink["other_symbolic"] == 0 else
                    f" (the harness makes {sink['other_symbolic']} further object(s) "
                    f"symbolic, so the domain cannot be enumerated)"))
    replayed = _replay_lines(binary, lines, work, apart=True)
    missed = spurious = fires = n_replayed = 0
    first_missed = first_spurious = b""
    # An input that faults off the target object (not on either of its guard pages) reached
    # off-criteria code through a null-frontier word. The checker M scores only accesses to
    # the target object, so this is an environment boundary, not a missed violation: counted
    # apart as env_faults and reported as a bounded note, never as missed.
    env_faults, first_env = 0, b""
    # An input a klee_assume excludes is outside the domain: counted and listed,
    # left out of the tallies.
    excluded, assumes = 0, 0
    listing = os.path.join(work, "excluded.txt")
    listed = 0
    fired = []
    with open(listing, "w") as lf:
        for w, r in zip(inputs, replayed, strict=True):
            if r is None:
                raise _skipped(f"the line for input {w.hex()!r}")
            declared, faulted, ex, na, _off, at_obj = r
            n_replayed += 1
            assumes += na
            if ex:
                excluded += 1
                if listed < EXCLUDED_LIST_CAP:
                    lf.write(w.hex() + "\n")
                    listed += 1
                continue
            fires += declared
            if declared and faulted and len(fired) < FAULT_LINE_SAMPLE:
                fired.append(w)
            cls = fault_class(declared, faulted, at_obj)
            if cls == "missed":
                missed += 1
                first_missed = first_missed or w
            elif cls == "env":              # faulted off the target object: environment boundary
                env_faults += 1
                first_env = first_env or w
            elif cls == "spurious":
                spurious += 1
                first_spurious = first_spurious or w
    lines_seen = fault_line_census(target, binary, fired, work)
    # every path on its own bytes: the symbolic gate bit against the native one
    wl = [_witness_line(objs) for objs, _ in ktests]
    per = list(_replay_lines(binary, wl, os.path.join(work, "paths"), apart=True)) if wl else []
    mismatch, first_mismatch = 0, ""
    for (objs, rec), r in zip(ktests, per, strict=True):
        if r is None:
            raise _skipped(f"the witness of {rec['ktest']}")
        declared, faulted, ex, na, _off, _at_obj = r
        assumes += na
        if bool(declared) != bool(rec["viol_v"]):
            mismatch += 1
            first_mismatch = first_mismatch or rec["ktest"]
    # Not replayed in full: a fixed sample is also asked whether an assume is evaluated.
    sampled = 0
    if not full:
        import random
        rng = random.Random(0)
        sample = [bytes(rng.randrange(256) for _ in range(N)).hex()
                  for _ in range(ASSUME_SAMPLE)]
        for r in filter(None, _replay_lines(binary, sample, os.path.join(work, "sample"), apart=True)):
            assumes += r.assumes
        sampled = len(sample)
    return {"replayed": n_replayed, "scope": scope, "fires_on": fires,
            "declared_span": span, "object_bytes": N,
            "allocation_bytes": sink["allocation_bytes"],
            "missed": missed, "spurious": spurious,
            "first_missed": list(first_missed), "first_spurious": list(first_spurious),
            # faults off the target object, in off-criteria code: a bounded environment note,
            # not a missed violation (the checker M scores only the target object).
            "env_faults": env_faults, "first_env": list(first_env),
            "checked": True, "E_is_object_end": sink["E_is_object_end"],
            "witness_replayed": len(per), "per_path_mismatch": mismatch,
            "first_mismatch": first_mismatch,
            "full": full, "excluded": excluded, "excluded_listed": listed,
            "excluded_file": listing if excluded else "", "assumes": assumes,
            "sampled": sampled, **lines_seen}


def _build_admit(target, harness_c, N, work, extra_sources=()):
    """The harness's own setup and call natively, with the function under test and
    the symbolic intrinsics stubbed (replaygen.generate_admit)."""
    os.makedirs(work, exist_ok=True)
    src = os.path.join(work, "admit.c")
    write_text(src, replaygen.generate_admit(target))
    sh("clang-14", "-O0", "-g", "-no-pie", f"-DVP_N={N}", f"-I{L.CONTRACT_SYNTHESIS}", f"-I{KINC}", *target.cflags,
       f"-I{RT}", harness_c, src, *extra_sources, f"{RT}/vp_probes.c",
       f"{RT}/vp_undolog.c", "-o", f"{work}/admit")
    return f"{work}/admit"


THIN_DOMAIN = 8          # fewer admitted inputs than this: the domain is flagged THIN_DOMAIN
WHY_CAP = 4096           # excluded inputs attributed to an assume, at most
NO_RULE = "a klee_assume that names no domain rule"


def exclusion_reasons(target, harness_c, N, adm, work, extra_sources=()):
    """Which assume excluded each excluded input, with the domain rule it names
    (`/* vp_domain_rule: ... */` on or just above it). [{rule, line, text, excluded}],
    largest first; [] when nothing is excluded or no listing was kept."""
    listing = adm.get("excluded_file") or ""
    if not adm.get("excluded") or not listing or not os.path.exists(listing):
        return []
    vals = [ln.strip() for ln in open(listing) if ln.strip()][:WHY_CAP]
    try:
        binary = _build_admit(target, harness_c, N, os.path.join(work, "admit_why"), extra_sources)
        r = engine.run_agent([binary, "-"], input="".join(v + "\n" for v in vals),
                             capture_output=True, text=True, errors="replace",
                             env={**os.environ, "VP_ADMIT_WHY": "1"})
    except Exception as e:  # noqa: BLE001  the reasons are a record, never a refusal
        return [{"rule": "not attributed", "line": None, "text": str(e)[:200], "excluded": len(vals)}]
    addrs = {}
    for ln in r.stdout.split("\n"):
        if ln.startswith("at "):
            a = ln[3:].strip()
            addrs[a] = addrs.get(a, 0) + 1
    hlines = read_text(harness_c).split("\n")
    out = {}
    for a, hits in addrs.items():
        loc = subprocess.run([shutil.which("llvm-addr2line-14") or "addr2line", "-e", binary, hex(max(int(a, 16) - 1, 0))],
                             capture_output=True, text=True).stdout.strip()
        line = None
        m = re.match(r"(.*):(\d+)", loc)
        if m and os.path.basename(m.group(1)) == os.path.basename(harness_c):
            line = int(m.group(2))
        text = hlines[line - 1].strip() if line and line <= len(hlines) else loc
        rule = NO_RULE
        if line:
            # the rule is named on the assume's own line, or in the comment lines just above it
            k = line - 1
            while k >= 0:
                t = hlines[k]
                g = re.search(r"vp_domain_rule:\s*(.*?)\s*\*/", t)
                if g:
                    rule = g.group(1)
                    break
                k -= 1
                if k < 0 or not hlines[k].strip().startswith(("/*", "*", "//")):
                    break
        key = (rule, line)
        e = out.setdefault(key, {"rule": rule, "line": line, "text": text[:200], "excluded": 0})
        e["excluded"] += hits
    res = sorted(out.values(), key=lambda e: -e["excluded"])
    if len(vals) < int(adm.get("excluded") or 0):
        res.append({"rule": "not attributed", "line": None,
                    "text": f"only the first {len(vals)} excluded inputs were attributed",
                    "excluded": int(adm["excluded"]) - len(vals)})
    return res


HARNESS_EXITED = ("it exited part way, by an exit or klee_silent_exit in the harness (a harness "
                  "narrows the domain with klee_assume, never by exiting)")


def _admit_lines(binary, inputs):
    """[(excluded, assumes evaluated, other symbolic objects, base offset)], one per input.
    Raises, naming the input, where the run did not answer every input once."""
    inputs = list(inputs)
    r = engine.run_agent([binary, "-"], input="".join(w.hex() + "\n" for w in inputs),
                         capture_output=True, text=True, errors="replace")
    got = [p for p in map(str.split, r.stdout.split("\n"))
           if p == ["skip"] or (len(p) == 4 and all(map(_is_int, p)))]
    k = len(got)
    if r.returncode or k < len(inputs):
        at = f"input {k + 1} of {len(inputs)}, {inputs[k].hex()!r}" if k < len(inputs) else "its end"
        raise engine.BuildError(f"the harness's admission run stopped at {at}: "
                                + (_why_stopped(r) if r.returncode else HARNESS_EXITED))
    if k > len(inputs) or ["skip"] in got:
        raise engine.BuildError(
            f"the harness's admission run answered {k} time(s) for {len(inputs)} input(s): a line "
            f"longer than it reads was taken as more than one input")
    return [tuple(int(x) for x in p) for p in got]


def _no_admission(N, why=""):
    """An admission count that was not made, and says so."""
    return {"space": 1 << (8 * N), "inputs": None, "excluded": None, "excluded_listed": 0,
            "excluded_file": "", "assumes": False, "others": 0, "counted": False,
            "poc_excluded": False, "scope": f"not counted: {why}" if why else "not counted"}


def admission(binary, N, work, poc, count=True):
    """How much of the declared domain the harness admits (the default mode).

    A small domain is enumerated, every input run through the harness natively and
    the excluded ones counted and listed. Otherwise the count is exact only if the
    harness evaluates no assume at all, checked on the reported input and a sample,
    and is reported as not made (DOMAIN_NOT_COUNTED) when it does. A harness that ends
    the run part way, by an exit or a crash, is refused by name (engine.BuildError).

    `binary` is _build_admit's program. With count=False only the reported input is
    run, which says whether an assume excludes it (POC_OUTSIDE_DOMAIN).
    """
    space = 1 << (8 * N)
    probe = [poc]              if poc is not None else [bytes(N)]
    (ex, na, others, off), = _admit_lines(binary, probe)
    adm = {"space": space, "inputs": None, "excluded": None, "excluded_listed": 0,
           "excluded_file": "", "assumes": bool(na), "others": others, "counted": False,
           "poc_excluded": bool(ex and poc is not None),
           "scope": "not counted: the reported input alone was run"}
    if not count:
        return adm
    if space <= FULL_REPLAY_LIMIT and others == 0:
        listing = os.path.join(work, "excluded.txt")
        r = engine.run_agent([binary, str(N), listing, str(EXCLUDED_LIST_CAP)],
                             capture_output=True, text=True, errors="replace")
        got = dict(kv.split("=", 1) for kv in r.stdout.split() if "=" in kv)
        if r.returncode or not all(_is_int(got.get(k, "")) for k in ("excluded", "listed", "assumes")):
            raise engine.BuildError("the harness's admission run stopped before every input of the domain "
                                    "was run: " + (_why_stopped(r) if r.returncode else HARNESS_EXITED))
        adm.update({"inputs": space - int(got["excluded"]), "excluded": int(got["excluded"]),
                    "excluded_listed": int(got["listed"]),
                    "excluded_file": listing if int(got["excluded"]) else "",
                    "assumes": bool(int(got["assumes"])), "counted": True,
                    "scope": f"every one of the {space} inputs run through the harness"})
        return adm
    # Too large to enumerate, or the input is not the only symbolic object: the
    # count is exact only if no assume is ever evaluated.
    import random
    rng = random.Random(0)
    sample = [bytes(rng.randrange(256) for _ in range(N)) for _ in range(ASSUME_SAMPLE)]
    seen = na + sum(a for _, a, _, _ in _admit_lines(binary, sample))
    adm["assumes"] = bool(seen)
    if seen:
        adm["scope"] = ("not counted: the harness evaluates a klee_assume and "
                        + ("the domain is too large to replay in full"
                           if others == 0 else f"{others} further object(s) are symbolic"))
        return adm
    adm.update({"inputs": space, "excluded": 0, "counted": False,
                "scope": f"no assume evaluated on the reported input or {ASSUME_SAMPLE} "
                         f"sampled inputs, so nothing is excluded"})
    return adm


def _admission_sink(N, bv, sink, base=None):
    """Inputs the harness admits under VP_SINK_OBJECT=1, by enumeration where the domain was
    replayed in full, else left to the model counter. The space spans every symbolic byte.
    `base`, for the impact extension C only, is C_vul's enumerated admission with
    `extra_values`, how many values C's further bytes admit (their own assume reads only them),
    so C admits the product."""
    declared = int((sink.get("declared") or {}).get("bytes") or 0)
    space = 1 << (8 * (N + declared))
    if not bv.get("checked"):
        return _no_admission(N, "the bound was not validated")
    if sink.get("dynamic_bound") and not (base and base.get("inputs") is not None):
        # bounded at the access: an input is in the domain unless the vulnerable version's
        # access leaves the object past its redzone, decided per path, so the counter measures it
        return {"space": space, "inputs": None, "excluded": None, "excluded_listed": 0,
                "excluded_file": "", "assumes": False, "others": sink.get("other_symbolic", 0),
                "counted": True, "by": "counting", "dynamic": True, "poc_excluded": False,
                "input_bytes": N, "declared_bytes": declared,
                "excluded_native": bv.get("excluded") if bv.get("full") else None,
                "scope": "bounded at the access: an input whose access leaves the object past "
                         "its redzone is outside the domain; the counter measures the rest"
                         + (f" ({bv['excluded']} of {space} replayed inputs excluded natively)"
                            if bv.get("full") else "")}
    if base and base.get("inputs") is not None and base.get("space") == 1 << (8 * N):
        free = int(base.get("extra_values") or 1 << (8 * declared))
        return {"space": space, "inputs": base["inputs"] * free, "excluded": space - base["inputs"] * free,
                "excluded_listed": 0, "excluded_file": "", "assumes": bool(base.get("assumes")),
                "others": sink.get("other_symbolic", 0), "counted": True, "by": "extension",
                "poc_excluded": False, "input_bytes": N, "declared_bytes": declared,
                "scope": f"C_vul's {base['inputs']} admitted input(s) times the {free} value(s) "
                         f"the {declared} further byte(s) admit"}
    others = sink.get("other_symbolic", 0)
    adm = {"space": space, "inputs": None, "excluded": None, "excluded_listed": 0,
           "excluded_file": "", "assumes": bool(bv.get("assumes")), "others": others,
           "counted": True, "by": "counting", "poc_excluded": False, "scope": "",
           "input_bytes": N, "declared_bytes": declared}
    if bv.get("full"):
        adm.update({"inputs": space - bv["excluded"], "excluded": bv["excluded"],
                    "excluded_listed": bv["excluded_listed"],
                    "excluded_file": bv["excluded_file"], "by": "enumeration",
                    "scope": f"every one of the {space} inputs run through the harness"})
        return adm
    if not bv.get("assumes"):
        adm.update({"inputs": space, "excluded": 0, "by": "enumeration",
                    "scope": f"no assume evaluated on any of the {bv.get('witness_replayed', 0)} "
                             f"witnesses or {bv.get('sampled', 0)} sampled inputs, so nothing "
                             f"is excluded"})
        return adm
    adm["scope"] = ("the harness evaluates a klee_assume and the domain is "
                    + ("too large to run through it in full" if others == 0 else
                       f"not enumerable ({others} further object(s) are symbolic)")
                    + "; its size is what the counter measures over the paths")
    return adm


def _unchecked(span, N, why):
    """A bound validation that did not happen, and says so. Nothing downstream may
    read its zeros as agreement: checked=False refuses admission by itself."""
    return {"replayed": 0, "scope": f"not checked: {why}", "fires_on": 0,
            "declared_span": span, "object_bytes": N, "missed": 0, "spurious": 0,
            "first_missed": [], "first_spurious": [], "checked": False,
            "witness_replayed": 0, "per_path_mismatch": 0}


def _build_replay(target, work):
    """The vulnerable program with the declared bound spliced in, under the native
    replay driver. Returns the binary and how many bound checks landed inside the
    function under test; checks elsewhere in the module are not counted."""
    os.makedirs(work, exist_ok=True)
    sh("clang-14", "-O0", "-S", "-emit-llvm", *target.cflags, f"-I{KINC}",
       target.path(target.vulnerable), "-o", f"{work}/vul.ll")
    ll = probes.splice_bound_checks(read_text(f"{work}/vul.ll"), target.function,
                                    arg_index=target.sink_arg, variant=0)
    body = probes._fn_body(ll, target.function) or ""
    checks_in_fn = body.count("@vp_bound_check(")
    ll = re.sub(r'@' + target.function + r'\b', '@' + target.function + '_vul', ll)
    clash = replaygen.driver_clash(stubs.DEFINE.findall(ll))      # as in _build_replay_sink
    if clash:
        raise engine.BuildError(replaygen.clash_message(clash))
    write_text(f"{work}/v.ll", ll)
    rsrc = os.path.join(work, "replay.c")
    write_text(rsrc, replaygen.generate(target))
    engine.sh_native(["clang-14", "-O0", *target.cflags, f"{work}/v.ll", f"{RT}/vp_probes.c", rsrc,
                      "-o", f"{work}/replay"], [ll], f"{work}/stubs_native")
    return f"{work}/replay", checks_in_fn


def _replay(binary, inputs, work, span, keep=False):
    """Yields (declared fired, hardware faulted) for each input, in order, and None for an
    input the driver skips; raises if the driver stopped or answered other than once per input.
    The feed and the answers go once every answer is out, unless `keep` (the PoC's, filed by record_run)."""
    # Through a file, not a pipe: two-way piping deadlocks once a buffer fills.
    feed = os.path.join(work, "inputs.hex")
    fed = 0
    with open(feed, "w") as f:
        for w in inputs:
            f.write(w.hex() + "\n")
            fed += 1
    # The program's stderr is captured, so its bytes never reach the phase's own output.
    with open(feed) as f, open(os.path.join(work, "out.txt"), "w") as o:
        r = engine.run_agent([binary, str(span)], stdin=f, stdout=o, stderr=subprocess.PIPE,
                             text=True, errors="replace")
    if r.returncode:
        raise engine.BuildError("the native replay stopped: " + _why_stopped(r, feed))
    for p in _answers(work, feed, fed, PAIR):
        yield None if p is None else (int(p[0]), int(p[1]))
    # every answer is out, and nothing else reads the two files; a full-domain feed is 100 MB. A replay that
    # stopped or answered short raised above and keeps them, since _why_stopped names the feed.
    if not keep:
        scratch.unlink(feed, os.path.join(work, "out.txt"))


def witness_inputs(out, paths, N, width):
    """The violating paths' witnesses as search candidates: the input, then the harness's
    own objects in the order it made them, as a bare replay line lays the domain out."""
    got = []
    for p in paths:
        if not (p.viol_v and p.ktest):
            continue
        try:
            objs = ktest.read(os.path.join(out, p.ktest + ".ktest"))
        except (OSError, ValueError):
            continue
        own = b"".join(bytes(b) for nm, b in objs
                       if nm not in ktest.RECORD_OBJECTS and nm not in ("vp_sink", "vp_input"))
        w = (_input_bytes(objs, N) + own)[:width]
        if len(w) == width and w not in got:
            got.append(w)
    return got


# Bytes the harness may make symbolic besides the declared input, since the search for a
# crashing input draws some fifty thousand candidates that wide.
SEARCH_EXTRA_CAP = 1 << 10


def declared_extra(sink_info):
    """The bytes the harness makes symbolic besides the declared input, refused by name past
    SEARCH_EXTRA_CAP."""
    declared = (sink_info or {}).get("declared") or {}
    extra = int(declared.get("bytes") or 0) if sink_mode() else 0
    if extra > SEARCH_EXTRA_CAP:
        raise engine.BuildError(
            f"the harness makes {extra} byte(s) symbolic besides the declared input, more "
            f"than the search for a crashing input can span ({SEARCH_EXTRA_CAP}); make symbolic "
            f"only what has to vary")
    return extra


def search_poc_sink(target, harness_c, N, work, extra_sources=(), sink_info=None, witnesses=()):
    """Search the harness's own setup and call for an input that faults at the reported line.
    Returns (input or None, first fault elsewhere as (input, line) or None, the line sought,
    replay counts of accesses on and off the engine's object)."""
    import from_task
    binary, _ = _build_replay_sink(target, harness_c, N, work, extra_sources)
    frame = (target.report or {}).get("frame")
    at_line = frame[3] if frame and frame[1] == target.function else None
    filename = (target.report or {}).get("file", "")
    string = from_task.is_string(target.params, target.sink_arg, from_task.pick_length(target.params, target.sink_arg))
    # A candidate spans the engine's object, then the harness's own symbolic objects in declaration order.
    width = N + declared_extra(sink_info)
    # The module's own text, so the search can spell its inputs in the vocabulary the
    # parser matches against rather than only in random bytes.
    try:
        module_text = read_text(os.path.join(target.directory, target.vulnerable))
    except (OSError, AttributeError):
        module_text = ""
    # Seed with the input the program's PoC gave the function; the spec prefixes parameter
    # names with "a_", the witness uses the program's own.
    plain = [(t, n[2:] if n.startswith("a_") else n) for t, n in target.params]
    try:
        seed, _ = from_task.witness_seed(target.directory, plain, target.sink_arg, string)
    except (IndexError, AttributeError, OSError):
        seed = b""
    if width == N:
        cands = from_task.candidates(N, string, module_text, seed, witnesses)
    else:
        head = from_task.candidates(N, string, module_text, seed)
        # Cross the leading candidates with every tail the budget allows, since a crash may need both.
        k = width - N
        tails = ([bytes([v]) for v in range(256)] if k == 1
                 else from_task.candidates(k))
        shapes = head[:SHAPE_CANDIDATES]
        cands = [h + t for h in shapes for t in tails[:max(1, CROSS_CAP // max(len(shapes), 1))]]
        cands += [w for w in witnesses if len(w) == width]
        cands += [h + tails[i % len(tails)] for i, h in enumerate(head[SHAPE_CANDIDATES:])]
        cands += [bytes(N) + bytes([v]) * k for v in (0, 1, 0xFF, 0x80)]
    elsewhere = None
    seen = {"inputs": 0, "in_object": 0, "off_object": 0, "faulted": 0, "excluded": 0,
            "outside": 0, "lines": {}}
    for start in range(0, len(cands), 4096):
        chunk = cands[start:start + 4096]
        recs = list(_replay_lines_full(binary, [c.hex() for c in chunk], os.path.join(work, "search")))
        lines = _fault_lines(binary, [r.frames if r else [] for r in recs], target.function, filename)
        for c, r, ln in zip(chunk, recs, lines):
            if r is None:                   # a line the driver could not take was not run
                continue
            seen["inputs"] += 1
            seen["in_object"] += r.in_obj
            seen["off_object"] += r.off_obj
            seen["faulted"] += bool(r.faulted)
            seen["excluded"] += bool(r.excluded)
            if ln is not None and ln > 0:      # _fault_lines gives None where it found no frame
                seen["lines"][ln] = seen["lines"].get(ln, 0) + 1
            if not r.faulted or r.excluded:            # no fault, or outside the harness's domain
                continue
            # A fault with no frame in the function under test is the setup dying before the call.
            if ln == -1:
                seen["outside"] += 1
                continue
            if at_line is None or ln == at_line:
                return c, elsewhere, at_line, seen
            if elsewhere is None:
                elsewhere = (c, ln)
    return None, elsewhere, at_line, seen


NULL_PAGE = 4096       # an address below it is a null pointer plus a field offset


def _carve_dict(target):
    """carve.json beside the target, or {} (a target without a carve)."""
    try:
        with open(target.path("carve.json")) as fh:
            return json.load(fh)
    except (OSError, ValueError, AttributeError):
        return {}


def _rr_names(text):
    """The callees a harness replays (vp_rr_names), blanks dropped."""
    m = re.search(r'vp_rr_names\[\]\s*=\s*"([^"]*)"', text or "")
    return {s for s in (m.group(1).split(",") if m else []) if s}


def _defines(text, name):
    """Whether the harness text defines a function `name` (a stub or a summary of its own)."""
    return re.search(r"(?m)^[^\n#/]*\b%s\s*\([^;{}]*\)\s*\{" % re.escape(name), text or "") is not None


def _enclosing_function(text, pos):
    """The name of the function whose body holds `pos` in a C text, by the last definition opened before it."""
    heads = list(re.finditer(r"(?m)^[A-Za-z_][\w \t\*]*?\b([A-Za-z_]\w*)\s*\([^;{}]*\)\s*\{", text[:pos]))
    return heads[-1].group(1) if heads else None


def _source_line(target, fil, line):
    """The text of logical line `line` of file `fil` in the module's source, through its #line directives
    (the module names the program's own file there); "" where it is not found."""
    try:
        src = read_text(target.path(target.vulnerable)).split("\n")
    except (OSError, AttributeError):
        return ""
    cur_file, cur_line, found = os.path.basename(target.vulnerable or ""), 1, ""
    for text in src:
        m = re.match(r'\s*#\s*line\s+(\d+)(?:\s+"([^"]*)")?', text)
        if m:
            cur_line = int(m.group(1))
            if m.group(2):
                cur_file = os.path.basename(m.group(2))
            continue
        if cur_file == fil and cur_line == line:
            found = text.strip()
            break
        cur_line += 1
    return found


# A null pointer the module takes from a C library routine this replay links as a zero stub
_C_KEYWORDS = frozenset("if else for while do return sizeof switch case break continue goto int char long short "
                        "unsigned signed void const static struct union enum typedef NULL".split())


def _zero_stubbed(binary, text):
    """The C library routines the native replay stands in with a zero (stubs.NATIVE_STUB + name in the
    binary's symbols), the replayed ones left out: those return their recorded results."""
    tool = shutil.which("llvm-nm-14") or shutil.which("llvm-nm") or shutil.which("nm")
    if not (tool and binary and os.path.exists(binary)):
        return []
    r = subprocess.run([tool, binary], capture_output=True, text=True)
    names = {m.group(1) for m in re.finditer(r"\bvpz__([A-Za-z_]\w*)$", r.stdout, re.M)}
    return sorted(names - _rr_names(text))


def _zero_stub_source(target, site_text, names):
    """Where the module takes a pointer the site dereferences from one of `names`: the call in the site's own
    line, or an assignment `V = NAME (...)` to an identifier V of that line, anywhere in the module
    ({"callee", "var", "line", "text"}), or None. Read off the source: the stub's zero is the only value such a
    variable gets from that assignment."""
    if not (site_text and names):
        return None
    alt = "|".join(re.escape(n) for n in names)
    m = re.search(r"\b(%s)\s*\(" % alt, site_text)
    if m:
        return {"callee": m.group(1), "var": None, "line": None, "text": site_text[:160]}
    idents = [v for v in dict.fromkeys(re.findall(r"[A-Za-z_]\w*", site_text)) if v not in _C_KEYWORDS]
    try:
        src = read_text(target.path(target.vulnerable), errors="replace").split("\n")
    except (OSError, AttributeError, TypeError):
        return None
    for v in idents:
        pat = re.compile(r"\b%s\s*=\s*(?:\([^()]*\)\s*)?(%s)\s*\(" % (re.escape(v), alt))
        for k, line in enumerate(src):
            m = pat.search(line)
            if m:
                return {"callee": m.group(1), "var": v, "line": k + 1, "text": line.strip()[:160]}
    return None


def off_object_fault(target, binary, rec, harness_c, carve=None):
    """What stopped the PoC run before the reported access, off the target object: the kind of
    fault, the frames by function and line, the callee of the recording whose own code the harness
    ran into it, the null word of the carve it went through, and the harness's own write to that word
    that did not run. Everything the C4 refusal says about the fault comes from here."""
    carve = _carve_dict(target) if carve is None else carve
    text = read_text(harness_c) if harness_c and os.path.exists(harness_c) else ""
    pc, addr = getattr(rec, "pc", -1), getattr(rec, "addr", -1)
    kind = ("null_call" if 0 <= pc < NULL_PAGE else "null_deref" if 0 <= addr < NULL_PAGE
            else "unknown" if pc < 0 and addr < 0 else "elsewhere")
    out = {"kind": kind, "pc": pc, "addr": addr, "frames": [], "site": None, "f_line": None, "callee": None,
           "callee_replayed": None, "callee_defined": None, "callee_writes": [], "callee_ret": None,
           "word": None, "hook": None, "zero_stub": None}
    where = _symbolize(binary, rec.frames) if binary and rec.frames else {}
    # the module's file, under the name the debug information gives it (a #line directive names the program's own)
    module = {os.path.basename(x) for x in (getattr(target, "vulnerable", "") or "", getattr(target, "source_file", "") or "") if x}
    for a in rec.frames:
        if a in where:
            out["frames"].append(list(where[a]))
    fn = target.function
    # the first frame in the module's file names the site; the first frame in F, F's line
    for func, fil, line in out["frames"]:
        if out["site"] is None and fil in module and line > 0 and not func.startswith("vp_"):
            out["site"] = {"function": func.replace("_vul", ""), "file": fil, "line": line,
                           "text": _source_line(target, fil, line)}
        if out["f_line"] is None and func.replace("_vul", "") == fn and fil in module:
            out["f_line"] = line
    # the recorded callee F called, whose own code the frames pass through: the frame nearest F's
    records = ((carve.get("calls") or {}).get("records") or {}) if isinstance(carve, dict) else {}
    chain = [f.replace("_vul", "") for f, _, _ in out["frames"]]
    for name in reversed(chain):
        if name in records and name != fn:
            out["callee"] = name
            break
    if out["callee"]:
        nm = out["callee"]
        out["callee_replayed"] = nm in _rr_names(text)
        out["callee_defined"] = _defines(text, nm)
        first = (records.get(nm) or [{}])[0]
        out["callee_ret"] = first.get("ret")
        out["callee_writes"] = [{"arg": int(w.get("arg", 0)), "off": int(w.get("off", 0)),
                                 "bytes": int(w.get("bytes") or len(w.get("hex") or "") // 2)}
                                for w in first.get("writes") or []]
    # the null word: a function pointer word the carve recorded but could not name, or a pointer word it
    # left unresolved; the site's own `->field(` names the field
    field = None
    if out["site"]:
        m = re.search(r"->\s*([A-Za-z_]\w*)\s*\(" if kind == "null_call" else r"->\s*([A-Za-z_]\w*)", out["site"]["text"])
        field = m.group(1) if m else None
    # A pointer the module takes from a zero-stubbed C library routine comes first: no carve word feeds it
    if kind == "null_deref" and out["site"]:
        out["zero_stub"] = _zero_stub_source(target, out["site"].get("text") or "", _zero_stubbed(binary, text))
    cands = []
    for r in (carve.get("regions") or []) if isinstance(carve, dict) else []:
        rid = r.get("id")
        if kind == "null_call":
            for f in r.get("functions") or []:
                if not f.get("function"):
                    cands.append({"region": rid, "off": int(f.get("off", 0)), "recorded": f.get("addr"), "what": "function"})
        elif kind == "null_deref":
            for p in r.get("unresolved_pointers") or []:
                cands.append({"region": rid, "off": int(p.get("off", 0)), "recorded": p.get("addr"), "what": "pointer"})
    if out["zero_stub"]:
        cands, field = [], None          # the stub's return is the null: no word of the carve is named
    if cands:
        out["word"] = dict(cands[0], field=field, more=len(cands) - 1)
    elif field:
        out["word"] = {"region": None, "off": None, "recorded": None, "what": "field", "field": field, "more": 0}
    # the harness's own write to that word, in a function the run did not reach before the call
    w = out["word"]
    if w and w.get("region") is not None and text:
        m = re.search(r"vp_rr_reg\[%d\]\s*\+\s*%d\s*\)\s*=[^=]" % (w["region"], w["off"]), text)
        if m:
            out["hook"] = {"function": _enclosing_function(text, m.start()),
                           "line": text.count("\n", 0, m.start()) + 1}
    return out


def target_extent(target):
    """The target object's allocated size from the carve, or 0 where none is at hand."""
    try:
        import materialize
        carve = materialize.Carve.load(materialize.carve_dir(target))
        r = carve.regions[carve.target_region]
        return int(r.get("alloc_size") or r.get("size") or 0)
    except Exception:
        return 0


def declared_past_end(first_off, extent):
    """Whether M's first failure lies outside the object's own extent."""
    return bool(extent) and first_off is not None and not (0 <= int(first_off) < int(extent))


def poc_reproduced(poc):
    """The reported input reproduces natively: inside the domain, M fails, and the failure is corroborated by a
    guard-page fault or lies outside the object's extent, where the access reaches no guard page."""
    return bool(poc and poc.get("in_domain") and poc.get("declared")
                and (poc.get("faulted") or poc.get("reproduced_by_declared")))


def not_reproduced_text(p):
    """The C4 detail where the reported input does not reproduce natively, by what the record holds."""
    b = bytes(p.get("bytes") or [])
    fo, ext = p.get("first_off"), p.get("object_bytes") or 0
    if p.get("declared") and not p.get("faulted"):
        if ext and fo is not None:
            return (f"{b!r}: the declared bound fired at offset {fo} inside the {ext}-byte object and the hardware "
                    f"did not fault, so M as declared is narrower than the object and this is not the reported "
                    f"access past its end")
        return (f"{b!r}: the declared bound fired with no guard-page fault, and the object's extent is not on "
                f"record, so the firing cannot be placed against the object's end")
    return f"{b!r} does not access past the end of the object through this harness (no M failure and no fault)"


def native_note(p):
    """How the reported input reproduced natively where the guard page was not reached."""
    if not (p or {}).get("reproduced_by_declared"):
        return ""
    fo, ext = p.get("first_off"), p.get("object_bytes") or 0
    where = ""
    if ext and fo is not None:
        where = (f", {fo - ext} byte(s) past the end of the {ext}-byte object" if fo >= ext
                 else f", {-fo} byte(s) before the {ext}-byte object")
    return (f"; natively the declared bound fired at offset {fo}{where} with no guard-page fault, the access "
            f"reaching no guard page")


def off_object_text(info, poc_bytes, fn=None):
    """The C4 detail for a PoC fault off the target object, from off_object_fault's record."""
    k = info.get("kind")
    site = info.get("site") or {}
    at = ""
    if site:
        at = f" at {site['file']}:{site['line']} in {site['function']}"
        if site.get("text"):
            at += f", `{site['text'][:120]}`"
    if k == "null_call":
        what = "a call through a null function pointer" + at
    elif k == "null_deref":
        what = f"a read or write through a null pointer (address {info.get('addr', 0):#x})" + at
    elif k == "elsewhere":
        what = f"a fault at address {info.get('addr', 0):#x}, in no carved object" + at
    else:
        what = "a pointer the harness leaves null or an object it carves short" + at
    s = (f"{bytes(poc_bytes)!r} faults off the target object, before the reported access"
         + (f" (reached from {fn}'s line {info['f_line']})" if info.get("f_line") and fn else "") + f": {what}")
    nm = info.get("callee")
    if nm:
        if info.get("callee_defined"):
            how = f"inside the harness's own definition of {nm}"
        elif info.get("callee_replayed"):
            how = f"inside {nm}, which the harness replays"
        else:
            how = (f"inside {nm}'s own code, which this harness runs (it is not in vp_rr_names); a replay of it at "
                   f"its recorded result stands for every input and is refused where a summary was asked")
        s += f"; the fault is {how}"
    z = info.get("zero_stub")
    if z:
        src = (f"`{z['var']}` is assigned from {z['callee']} (module line {z['line']}, `{z['text']}`)" if z.get("var")
               else f"the line calls {z['callee']}")
        s += (f". The null comes from {z['callee']}: {src}, and {z['callee']} is a C library routine that shim.h does "
              f"not stand in for, so this replay links it as a stub that returns 0. No word of the pre-state is at "
              f"fault and no change of the entry state repairs it; {z['callee']} needs a definition that computes its "
              f"result as the C library does (closure.h may define it and redirect the name to it)")
    w = info.get("word")
    if w:
        where = f"region {w['region']} offset {w['off']}" if w.get("region") is not None else "a word of the pre-state"
        fld = f" ({w['field']})" if w.get("field") else ""
        if w.get("what") == "function":
            s += (f". The null word is {where}{fld}, a function pointer the carve recorded at "
                  f"{int(w['recorded']):#x} but could not name, so the harness leaves it null" if w.get("recorded")
                  else f". The null word is {where}{fld}, a function pointer the carve left null")
        elif w.get("what") == "pointer":
            s += f". The null word is {where}{fld}, a pointer the carve left unresolved (recorded {w.get('recorded')})"
        else:
            s += f". The null word is the field {w['field']} of the object the site dereferences"
        if w.get("more"):
            s += f" ({w['more']} other such word(s) in the carve)"
    h = info.get("hook")
    if h:
        s += (f". The harness writes that word in {h.get('function') or 'a function of its own'} (line {h['line']}), "
              f"which the run did not reach before the call: make the write in the setup, before {fn or 'F'} is called")
    if nm and info.get("callee_writes") is not None and (info.get("callee_writes") or info.get("callee_ret")):
        ws = ", ".join(f"{w['bytes']} byte(s) at argument {w['arg']} offset {w['off']}" for w in info["callee_writes"])
        s += (f". On the PoC run {nm} returned {info.get('callee_ret')}"
              + (f" and wrote {ws}" if ws else "")
              + "; a summary stub (preserves=summary; constraint=definition) that computes those from the domain's "
                "bytes reaches no such word")
    return s


def _poc_real(target, N, work, span, harness_c, extra_sources=()):
    """reproduce_poc at the real size (C4: the PoC is the real run's input). Under a bound t in force
    for a harness that bounds, the PoC is replayed at t too and recorded as poc["at_t"] (check B3:
    the bounded model keeps the PoC's violation)."""
    act = bounded.active(harness_c)
    with bounded.at(None):
        poc = reproduce_poc(target, N, os.path.join(work, "poc"), span, harness_c, extra_sources)
    if act:
        at_t = reproduce_poc(target, N, os.path.join(work, "poc" + bounded.suffix()), span, harness_c,
                             extra_sources)
        poc["at_t"] = {"t": act[1], "faulted": at_t["faulted"], "declared": at_t["declared"],
                       "in_domain": at_t["in_domain"]}
    return poc


def reproduce_poc(target, N, work, span, harness_c=None, extra_sources=()):
    """Run the reported crashing input through the harness's own replay.

    Three things must hold for a contract to be admitted. The input is an input of
    the declared domain (same length), it reads past the end under a guard page, and
    the declared bound fires on it.
    """
    poc = target.poc_for(N)
    if poc is None:
        return {"bytes": [], "in_domain": False, "faulted": False, "declared": False,
                "checks_in_function": 0, "supplied_lengths": sorted(target.poc)}
    if sink_mode():
        binary, n_checks = _build_replay_sink(target, harness_c, N, work, extra_sources)
        full = [r for r in _replay_lines_full(binary, [poc.hex()], work) if r]
        recs = [(r.declared, r.faulted, r.excluded) for r in full]
        # where the fault was: at the target object (its guard span) or elsewhere, and at which line of F, so a
        # fault before the reported access (a null pointer, another object) is not read as a missed check
        at_obj = bool(full[0].at_obj) if len(full) == 1 else None
        fline = None
        if len(full) == 1 and full[0].faulted and full[0].frames:
            try:
                fline = _fault_lines(binary, [full[0].frames], target.function,
                                     os.path.basename(target.source_file or ""))[0]
            except Exception:
                fline = None
    else:
        binary, n_checks = _build_replay(target, work)
        recs = [(d, f, 0) for d, f in filter(None, _replay(binary, [poc], work, span, keep=True))]
    if len(recs) != 1:      # an input the driver cannot take whole is no input of the domain
        return {"bytes": list(poc), "in_domain": False, "faulted": False, "declared": False,
                "checks_in_function": n_checks, "excluded_by_assume": False}
    (declared, faulted, excluded), = recs
    # An assume false on the reported input puts it outside the domain too.
    # excluded == 2: the false assume came after a symbolic object that the input line gives no value, such as a
    # stub's fresh output; the input may well be in the domain, the concrete run cannot say
    out = {"bytes": list(poc), "in_domain": not excluded, "faulted": bool(faulted),
           "declared": bool(declared), "checks_in_function": n_checks,
           "excluded_by_assume": bool(excluded), "excluded_unvalued": excluded == 2}
    if sink_mode():
        out.update(at_obj=at_obj, fault_line=fline)
        if faulted and at_obj is False and len(full) == 1:
            # what stopped the run off the object, for the C4 refusal
            try:
                out["off_object"] = off_object_fault(target, binary, full[0], harness_c)
            except Exception as e:                       # the attribution never blocks the check
                out["off_object"] = {"kind": "unknown", "error": str(e)[:200]}
        if faulted and at_obj and not declared:
            # a fault in the target object's guard span is M failing, as KLEE's out-of-bound pointer on the object is
            # (klee_feedback.violations): the probe misses an access whose pointer was stored and loaded again
            out.update(declared=True, declared_by_guard=True)
        if len(full) == 1:
            out["first_off"] = full[0].first_off
        if declared and not faulted and len(full) == 1:
            # M failed outside the object's extent and the access reached no guard page: the reproduction
            ext = target_extent(target)
            out["object_bytes"] = ext
            if declared_past_end(full[0].first_off, ext):
                out["reproduced_by_declared"] = True
    out["reproduced"] = poc_reproduced(out)
    return out


def validate_bound(target, N, witnesses, work, span):
    """Replay inputs through the declared bound and through a guard page.

    The default mode's validation. Under VP_SINK_OBJECT the contract is about the
    harness's own setup and validate_bound_sink is what runs, building the replay with
    the harness so the program checked is the program described; derive returns to
    _derive_sink before reaching here, so this never sees the flag.
    """
    excluded = 0
    binary, _ = _build_replay(target, work)
    def replay(ins):
        for r in _replay(binary, ins, work, span):
            yield None if r is None else (*r, 0)

    domain = 1 << (8 * N)
    if domain <= FULL_REPLAY_LIMIT:
        inputs, it = _domain_inputs(N), _domain_inputs(N)
        scope = f"every one of the {domain} inputs in the domain"
    else:
        inputs, it = sorted(witnesses), sorted(witnesses)
        scope = f"the {len(witnesses)} witnesses the run produced"

    replayed = replay(inputs)
    missed = spurious = fires = n_replayed = 0
    first_missed = first_spurious = b""

    for w, r in zip(it, replayed, strict=True):
        if r is None:
            raise engine.BuildError(f"the native replay could not take the input {w.hex()!r}")
        declared, faulted, was_excluded = r
        if was_excluded:            # a klee_assume puts it outside the domain
            excluded += 1
            continue
        n_replayed += 1
        fires += declared
        if faulted and not declared:
            missed += 1
            first_missed = first_missed or w
        if declared and not faulted:
            spurious += 1
            first_spurious = first_spurious or w
    return {"replayed": n_replayed, "scope": scope, "fires_on": fires,
            "declared_span": span, "object_bytes": N, "excluded": excluded,
            "missed": missed, "spurious": spurious,
            "first_missed": list(first_missed), "first_spurious": list(first_spurious)}



# How many path conditions of each kind the contract carries; past it the split is incomplete.
SPEC_SPLIT_CAP = int(os.environ.get("VP_SPEC_SPLIT_CAP", "512"))


def spec_split(out, notes, viol):
    """The vulnerable version's run, as path conditions: the paths whose inputs it excluded
    (an access past the redzone) and the paths on which it violates M. Kept as SMT-LIB text,
    so the contract carries them to any tree that counts against it."""
    def texts(stems):
        got = []
        for st in stems[:SPEC_SPLIT_CAP]:
            try:
                got.append(read_text(os.path.join(out, st + ".smt2")))
            except OSError:
                return None
        return got
    excl = list(notes.get("excluded_stems") or [])
    vio = [p.ktest for p in viol if getattr(p, "ktest", None)]
    ex_t, vi_t = (texts(excl), texts(vio)) if out else (None, None)
    complete = (ex_t is not None and vi_t is not None
                and len(excl) <= SPEC_SPLIT_CAP and len(vio) <= SPEC_SPLIT_CAP)
    return {"complete": complete, "excluded": ex_t or [], "violating": vi_t or [],
            "n_excluded": len(excl), "n_violating": len(vio)}

PARTITION_CAP = int(os.environ.get("VP_PARTITION_CAP") or 512)


def _blocks_of(cov_hex):
    """The block indices this path ran, from its own coverage bitmap, or None where it wrote none. Bit i is block
    i, as the engine sizes the bitmap (VP_COV_BYTES = (n_blocks + 7) // 8)."""
    if not cov_hex:
        return None
    try:
        b = bytes.fromhex(cov_hex)
    except ValueError:
        return None
    return [i * 8 + j for i, x in enumerate(b) for j in range(8) if x & (1 << j)]


def path_partition(out, paths, viol, notes, n, cap=None):
    """The vulnerable version's paths, one by one: what the staged differential analysis needs to settle a
    candidate without re-exploring the whole domain.

    Per path: its stem, whether M failed on it, a concrete witness, its path condition BY REFERENCE (the file and
    its size, never the text: the inline texts reach megabytes), and the blocks it ran where the path recorded them.

    blocks is None, never [], where the path wrote no coverage object: a normally terminated path's ktest carries
    vp_cov, an error path's carries the input alone, so for a violating path in sink mode there is nothing to read,
    and zero would read as "ran no blocks". No count is taken here: the model counter needs its own interpreter and
    600 s a path by default, so the counting phase fills that in.

    {"paths": [...], "n": total, "kept": how many are here, "dropped": how many the cap left out,
     "complete": nothing was dropped and every entry could be read, "cap": the cap}
    """
    cap = PARTITION_CAP if cap is None else cap
    viol_stems = {p.ktest for p in (viol or []) if getattr(p, "ktest", None)}
    rows, dropped, unreadable = [], 0, 0
    for p in (paths or []):
        stem = getattr(p, "ktest", None)
        if not stem:
            continue
        if len(rows) >= cap:
            dropped += 1
            continue
        cond, size = stem + ".smt2", None
        try:
            size = os.path.getsize(os.path.join(out, cond)) if out else None
        except OSError:
            unreadable += 1
        wit = None
        if out:
            try:
                import engine as _eng
                wit = bytes(_eng.witness(out, stem, n) or b"").hex() or None
            except Exception:
                wit = None
        rows.append({"stem": stem, "violated": bool(getattr(p, "viol_v", False)),
                     "hit": bool(getattr(p, "hit", False)), "eq": bool(getattr(p, "eq", False)),
                     "witness": wit, "condition": {"file": cond, "bytes": size},
                     "blocks": _blocks_of(getattr(p, "cov", "") or "")})
    n_paths = sum(1 for p in (paths or []) if getattr(p, "ktest", None))
    return {"paths": rows, "n": n_paths, "kept": len(rows), "dropped": dropped,
            "unreadable": unreadable, "cap": cap,
            "violating": sum(1 for r in rows if r["violated"]),
            "with_blocks": sum(1 for r in rows if r["blocks"] is not None),
            "complete": dropped == 0 and unreadable == 0 and n_paths == len(rows),
            # a stem the violation list names but the partition did not reach, so a reader is never left to infer
            # that the partition covers every violating path
            "violating_not_kept": sorted(viol_stems - {r["stem"] for r in rows})[:16]}


def spec_unsound(notes):
    """Whether the undo log refuses this vulnerable-only run, by the rule synthesize.diagnose applies: not
    where every reason is one only the restore reads (engine.RESTORE_ONLY_REASONS), so the contract the loop
    admits is written admitted."""
    why = notes.get("unsound_why") or {}
    return bool(notes.get("unsound")) and not (why and all(r in engine.RESTORE_ONLY_REASONS for r in why))


def _contract(target, harness_c, N, n_blocks, facts, paths, notes, poc, bv, viol, out,
              sink_info=None, adm=None, caller_frame=False):
    cov = notes.get("cov", b"")
    reached = sum(bin(b).count("1") for b in cov)
    coverage = {"blocks": n_blocks, "reached": min(reached, n_blocks),
                "fraction": round(min(reached, n_blocks) / n_blocks, 3) if n_blocks else 0.0}
    poc_ok = poc_reproduced(poc)
    adm = adm or _no_admission(N)
    pinned = notes.get("pinned")
    # Every path of the declared domain must reach the call and return from it. A
    # caller frame may return without calling down; that is what escalation asks.
    skipped = notes.get("not_called", 0)
    # Admission also needs no pinned input byte and a measured count.
    # The symbolic run blocks only where it contradicts the concrete evidence.
    ran = facts["queries"] > 0
    ok = (poc_ok and not bv["missed"] and not bv["spurious"]
          # a domain the counter measures over the paths (by="counting") is measured too, as diagnose
          # takes it
          and not pinned and (adm["inputs"] is not None or bool(adm.get("dynamic")) or adm.get("by") == "counting")
          and (not ran or (not spec_unsound(notes) and (caller_frame or not skipped))))
    if sink_mode():
        # Under the flag admission asks for more, each extra condition a measured fact.
        si = sink_info or {}
        san = bv.get("sanitizer")
        ok = (ok and si.get("decl_err", 1) == 0 and bv.get("checked", False)
              and (san is None or (san["reproduced"] and san["assertion_failed"]))
              # symbolic reproduction: M fails on some path of the run
              and (san is None or len(viol) > 0)
              # every path violating M leaves no input to compare behaviour on
              and not (san is not None and paths and len(viol) == len(paths)
                       and facts["exploration_completed"])
              and not (ran and bv.get("per_path_mismatch")) and not si.get("escapes_v")
              and not si.get("refusal")
              # A domain every input of which reads past the bound proves nothing about
              # any candidate: there is no clean input to compare behaviour on, so every
              # one of them gets the same verdict whatever it changes.
              and not (bv.get("full") and bv.get("replayed")
                       and bv.get("fires_on") == bv.get("replayed")))
    c = {
        "function": target.function,
        # the claim, which any harness that establishes it must establish the same
        "specification": specification(target),
        # and the harness's own text for it, which is evidence about this harness
        "bound_expression": bound_expression(harness_c),
        "harness": {"name": os.path.basename(harness_c), "digest": digest(harness_c)},
        # the deciding bytes of a leaves plan (materialize.leaves_plan), where the carve gave one
        "leaves": getattr(target, "leaves", None),
        "sources": source_closure(target, [target.vulnerable] + list(target.headers)),
        "tool": {"fingerprint": tool_fingerprint()},
        "knobs": engine.run_knobs(),
        # The target's own JSON is a derivation input too: the PoC, the sink argument
        # and the report's sizes all come out of it. Kept apart from "sources", whose
        # names resolve inside the target's directory while this sits beside it.
        "spec": ({"name": os.path.basename(target.spec_file),
                  "digest": digest(target.spec_file)}
                 if getattr(target, "spec_file", "") and os.path.exists(target.spec_file)
                 else {}),
        "domain": {"input_bytes": N, "paths": len(paths), "exploration_completed": facts["exploration_completed"],
                   "queries": facts["queries"], "reasons": facts["reasons"],
                   # space is every N-byte input; inputs is what the harness admits
                   # of it, space minus the inputs an assume is false on.
                   "space": adm["space"], "inputs": adm["inputs"],
                   "excluded": adm["excluded"], "excluded_listed": adm["excluded_listed"],
                   "excluded_file": adm["excluded_file"], "assumes": adm["assumes"],
                   "counted": adm["counted"], "admission": adm["scope"],
                   "exclusion_reasons": adm.get("exclusion_reasons") or [],
                   "flags": (["THIN_DOMAIN"] if adm.get("inputs") is not None
                             and adm["inputs"] < THIN_DOMAIN else []),
                   "by": adm.get("by"), "dynamic": bool(adm.get("dynamic")),
                   "excluded_paths": notes.get("excluded", 0),
                   # A byte of the input the harness fixed by a store, seen at the
                   # call; None when every byte was symbolic there.
                   "pinned": pinned,
                   # Paths on which the function was never called, or never returned.
                   "not_called": skipped},
        "observation": {"bytes": sorted(notes["obs"]), "source": "undo log write set"},
        "coverage": coverage,
        # The violation is the reported crashing input, confirmed by the hardware and
        # caught by the declared bound; the count beside it is only a cross-check.
        "poc": poc,
        "violation": {"present": poc_ok, "paths": len(viol),
                   "witness": poc["bytes"] if poc_ok else
                              (list(engine.witness(out, viol[0].ktest, N)) if viol else [])},
        "bound_validation": bv,
        "harness_unsound": bool(notes["unsound"]),
        # With the reasons, so a reader of the contract on disk applies the same rule as
        # the derivation did. Without them diagnose_contract sees a bare flag and refuses a
        # contract the derivation admits.
        "harness_unsound_why": {r: k for r, (k, _ex) in (notes.get("unsound_why") or {}).items()},
        "admitted": ok,
    }
    if getattr(target, "object_extent", None):
        # the sink object is one object of the program's own allocator, not the reported block
        c["object_extent"] = dict(target.object_extent)
    if sink_mode():
        si = sink_info or {}
        c["sink_object"] = {k: si.get(k) for k in
                            ("enabled", "rz", "input_bytes", "input_layout", "input_layout_why",
                             "allocation_bytes", "base_off",
                             "E_off", "E_is_object_end", "decl_err", "decl_reason",
                             "other_symbolic", "declared")}
        c["sink_object"]["enabled"] = True
        c["checks_by_fn"] = si.get("checks_by_fn", {})
        c["escapes_v"] = si.get("escapes_v", [])
        # Functions the module calls and never defines, stood in by the engine's stubs
        # (stubs.py): the contract, and every verdict under it, is over the module so closed.
        c["stubs"] = si.get("stubs", [])
        # Calls into harness-defined callbacks, instrumented and gated as the module is.
        c["callbacks"] = si.get("callbacks_v", {})
        c["harness_checks_by_fn"] = si.get("harness_checks_by_fn", {})
        c["refusal"] = si.get("refusal")
        # The violation counts only when the replay ran and agreed with the symbolic run.
        c["violation"]["present"] = bool(poc_ok and bv.get("checked") and bv.get("fires_on", 0) > 0
                                      and not bv.get("per_path_mismatch"))
        c["violation"]["raw_paths"] = len(viol)
    # The vulnerable version's own split of its domain, which counting needs for a candidate
    # path the vulnerable version never ran on (see count.split_by_spec).
    c["spec_split"] = spec_split(out, notes, viol)
    # the paths one by one, by reference, for the staged differential analysis
    try:
        c["path_partition"] = path_partition(out, paths, viol, notes, N)
    except Exception as e:
        c["path_partition"] = {"error": f"{type(e).__name__}: {str(e)[:160]}"}
    return c


def derive(target, harness_c, N, work, max_time=900, extra_sources=(), caller_frame=False,
           base_admission=None):
    """Run the vulnerable program alone and read the specification off it. A caller
    frame (escalation) may return without calling down; the frame at the function
    itself must call it on every path."""
    os.makedirs(work, exist_ok=True)
    if sink_mode():
        return _derive_sink(target, harness_c, N, work, max_time, extra_sources, caller_frame,
                            base_admission)
    if not target.poc:
        raise SystemExit(f"target {target.name} has no reported crashing input; it is a "
                         f"required input, because a contract is admitted only when "
                         f"the harness reproduces the reported crash.")
    span = declared_span(target, harness_c, N, os.path.join(work, "probe"),
                         extra_sources=extra_sources)
    # The default mode's two-oracle replay never runs the harness, so a klee_assume
    # in it is seen only here. The reported input goes first, before enumeration.
    admit = _build_admit(target, harness_c, N, os.path.join(work, "admit"), extra_sources)
    poc = reproduce_poc(target, N, os.path.join(work, "poc"), span)
    adm = admission(admit, N, os.path.join(work, "admit"), target.poc_for(N), count=False)
    if adm["poc_excluded"]:
        poc["in_domain"] = False
        poc["excluded_by_assume"] = True
    if not poc_reproduced(poc):
        # The crash was not reproduced, so the symbolic run is not made.
        facts = {"queries": 0, "exploration_completed": False, "path_loss": False,
                 "reasons": ["not run: the reported crashing input was not reproduced"]}
        notes = {"unsound": False, "obs": set(), "cov": b"", "unattributed": 0,
                 "kinds": {}, "faulted_p": 0, "faulted_v": 0, "not_called": 0}
        bv = {"replayed": 0, "scope": "not checked: the crash was not reproduced",
              "fires_on": 0, "declared_span": span, "object_bytes": N,
              "missed": 0, "spurious": 0, "first_missed": [], "first_spurious": []}
        return _contract(target, harness_c, N, 0, facts, [], notes, poc, bv, [], "",
                         adm=adm, caller_frame=caller_frame), facts, [], notes
    # The admitted count, measured before any symbolic work.
    adm = admission(admit, N, os.path.join(work, "admit"), target.poc_for(N))
    adm["exclusion_reasons"] = exclusion_reasons(target, harness_c, N, adm, work, extra_sources)

    linked, n_blocks = engine.build_spec(target, harness_c, N, os.path.join(work, "spec"),
                                        extra_sources=extra_sources)
    out = os.path.join(work, "spec", "kleeout")
    facts, paths, notes = engine.run_klee(linked, out, max_time=max_time, fn=target.function,
                                                dynamic=engine.dynamic_bound(harness_c))

    viol = [p for p in paths if p.viol_v]
    wits = set()
    for k in glob.glob(os.path.join(out, "*.ktest")):
        w = engine.witness(out, os.path.basename(k)[:-len(".ktest")], N)
        if len(w) == N:
            wits.add(w)
    if not facts["queries"] or notes["unsound"]:
        # Nothing was explored, or the window cannot be trusted; skip the replay.
        bv = {"replayed": 0, "scope": "not checked: the run had a more basic problem",
              "fires_on": 0, "declared_span": span, "object_bytes": N,
              "missed": 0, "spurious": 0, "first_missed": [], "first_spurious": []}
    else:
        bv = validate_bound(target, N, wits, os.path.join(work, "replay"), span)

    return _contract(target, harness_c, N, n_blocks, facts, paths, notes, poc, bv, viol, out,
                     adm=adm, caller_frame=caller_frame), facts, paths, notes


def _refusal(e):
    """An engine.BuildError that is a refusal of the program's shape, not a build
    failure: its text starts with the signal's name. Returns the record or None."""
    t = str(e)
    for sig in (engine.ACCESS_NOT_CHECKABLE, engine.INPUT_NOT_PREFIX):
        if t.startswith(sig):
            return {"signal": sig, "detail": t[len(sig) + 1:].strip()}
    return None


def _derive_sink(target, harness_c, N, work, max_time, extra_sources, caller_frame=False,
                 base_admission=None):
    """derive() under VP_SINK_OBJECT=1.

    In order: the declaration, the reported crash natively, then the symbolic run
    with every path replayed on its own witness and the two oracles over the domain.
    A refusal of the vulnerable program's shape is recorded rather than raised.
    """
    empty_facts = {"queries": 0, "exploration_completed": False, "path_loss": False, "reasons": []}
    empty_notes = {"unsound": False, "obs": set(), "cov": b"", "unattributed": 0,
                   "kinds": {}, "faulted_p": 0, "faulted_v": 0, "not_called": 0}
    os.makedirs(os.path.join(work, "probe"), exist_ok=True)
    try:
        engine.input_layout(target, N, harness_c)
    except engine.BuildError as e:
        r = _refusal(e)
        if r is None:
            raise
        facts = dict(empty_facts, reasons=["not run: " + r["detail"][:120]])
        poc = {"bytes": list(target.poc_for(N) or b""), "in_domain": target.poc_for(N) is not None,
               "faulted": False, "declared": False, "checks_in_function": 0}
        sink = {"enabled": True, "rz": engine.RZ, "input_bytes": N, "decl_err": 0, "refusal": r}
        return _contract(target, harness_c, N, 0, facts, [], empty_notes, poc,
                         _unchecked(0, N, r["detail"][:120]), [], "", sink_info=sink,
                         caller_frame=caller_frame), facts, [], empty_notes
    engine.check_harness(target, os.path.join(work, "probe"), harness_c,
                         (f"VP_N={N}", *engine.sink_defines(target, N, harness_c)))
    sink = declared_span(target, harness_c, N, os.path.join(work, "probe"),
                         extra_sources=extra_sources)
    if isinstance(sink, dict):
        sink["dynamic_bound"] = engine.dynamic_bound(harness_c)
    span = sink["span"]
    if sink["decl_err"]:
        facts = dict(empty_facts, reasons=["not run: the sink object was not declared"])
        poc = {"bytes": list(target.poc_for(N) or b""), "in_domain": target.poc_for(N) is not None,
               "faulted": False, "declared": False, "checks_in_function": 0}
        bv = _unchecked(span, N, "the sink object was not declared")
        return _contract(target, harness_c, N, 0, facts, [], empty_notes, poc, bv, [], "",
                         sink_info=sink, caller_frame=caller_frame), facts, [], empty_notes
    # Before any run: the search, the symbolic run and the domain's count all span it. The loop
    # searches for no other input, so nothing spans the extra bytes there.
    loop_mode = os.environ.get("VP_L_LOOP") == "1"
    if not loop_mode:
        declared_extra(sink)

    searched = None
    out = os.path.join(work, "spec", "kleeout")
    explored = {}

    def _explore():
        """The symbolic run, made once: before the search where one is needed, since its
        violating paths are candidates, and reused after it."""
        if not explored:
            info = {}
            linked, n_blocks = engine.build_spec(target, harness_c, N, os.path.join(work, "spec"),
                                                extra_sources=extra_sources, info=info)
            sink.update(info)
            facts, paths, notes = engine.run_klee(linked, out, max_time=max_time, fn=target.function,
                                                dynamic=engine.dynamic_bound(harness_c))
            # enumeration (on unless VP_ENUM_NATIVE=0): a small live domain the run did not finish, every input natively instead
            if (os.environ.get("VP_ENUM_NATIVE", "1") != "0" and not facts["exploration_completed"]
                    and (facts.get("halted") or facts.get("mem_capped"))):
                import enumerate_native
                native = enumerate_native.spec_hook(target, harness_c, N, work, linked, out, facts,
                                                    seen=enumerate_native.seen(out, paths, N))
                if native is not None:
                    facts, paths, notes = native
            explored.update(n_blocks=n_blocks, facts=facts, paths=paths, notes=notes)
        return explored

    def _search(why):
        """The harness's own setup, over the domain, for an input that faults at the
        report's line. `why` says what sent it looking, for the record."""
        try:
            wits = witness_inputs(out, _explore()["paths"], N,
                                  N + int((sink.get("declared") or {}).get("bytes") or 0))
        except engine.BuildError:
            wits = []                       # raised again where the run is made
        found, elsewhere, at_line, seen = search_poc_sink(target, harness_c, N, os.path.join(work, "poc"),
                                                          extra_sources, sink_info=sink, witnesses=wits)
        rec = {"found": found is not None, "at_line": at_line, "why": why, "witnesses": len(wits),
               "elsewhere": [elsewhere[0].hex(), elsewhere[1]] if elsewhere else None,
               "seen": seen,
               # The search varies the declared input and nothing else. Where the
               # harness made further objects symbolic, those were zero throughout,
               # so a crash needing another value cannot be found by it.
               "others_symbolic": sink.get("other_symbolic", 0)}
        if found is not None:
            target.poc[N] = found
        return rec

    try:
        # the loop takes the PoC run's input or none: a searched input is not the PoC run's state
        if target.poc_for(N) is None and not loop_mode:
            searched = _search("no input on record at this length")
        poc = _poc_real(target, N, work, span, harness_c, extra_sources)
        if searched is None and not loop_mode and not poc_reproduced(poc):
            # The recorded input came from a naive call; one this harness drives to the
            # reported line replaces it.
            searched = _search("the input on record does not reproduce through this harness")
            if searched["found"]:
                poc = _poc_real(target, N, work, span, harness_c, extra_sources)
        if searched:
            poc["searched"] = searched
    except engine.BuildError as e:
        r = _refusal(e)
        if r is None:
            raise
        sink["refusal"] = r
        facts = dict(empty_facts, reasons=["not run: " + r["detail"][:120]])
        poc = {"bytes": list(target.poc_for(N) or b""), "in_domain": target.poc_for(N) is not None,
               "faulted": False, "declared": False, "checks_in_function": 0}
        bv = _unchecked(span, N, "an access the check cannot cover: " + r["detail"][:120])
        return _contract(target, harness_c, N, 0, facts, [], empty_notes, poc, bv, [], "",
                         sink_info=sink, caller_frame=caller_frame), facts, [], empty_notes
    poc_ok = poc_reproduced(poc)
    if not poc_ok and (not poc["in_domain"] or sink["other_symbolic"] == 0):
        facts = dict(empty_facts,
                     reasons=["not run: the reported crashing input was not reproduced"])
        bv = _unchecked(span, N, "the crash was not reproduced")
        return _contract(target, harness_c, N, 0, facts, [], empty_notes, poc, bv, [], "",
                         sink_info=sink, caller_frame=caller_frame), facts, [], empty_notes
    # Otherwise the harness leaves something besides the input symbolic, so the input
    # alone does not fix the environment. The symbolic run is made and the reported
    # input replayed under every environment the run found for it.

    run = _explore()
    n_blocks, facts, paths, notes = run["n_blocks"], run["facts"], run["paths"], run["notes"]
    viol = [p for p in paths if p.viol_v]
    # every path with a record, with its own bytes
    ktests = []
    for p in paths:
        if not p.ktest:
            continue
        kp = os.path.join(out, p.ktest + ".ktest")
        objs = ktest.read(kp)
        rec = ktest.record(objs)
        if rec is None:
            continue
        rec["ktest"] = p.ktest
        ktests.append((objs, rec))
    if not poc_ok:
        want = bytes(target.poc_for(N))
        same = [(objs, rec) for objs, rec in ktests
                if _input_bytes(objs, N) == want]
        hits = []
        if same:
            try:
                binary, _ = _build_replay_sink(target, harness_c, N, os.path.join(work, "poc"),
                                               extra_sources)
                res = _replay_lines(binary, [_witness_line(o) for o, _ in same],
                                    os.path.join(work, "poc", "witness"))
                hits = [rec["ktest"] for (o, rec), r in zip(same, res, strict=True)
                        if r and r.declared and r.faulted]
            except engine.BuildError:
                hits = []
        poc["faulted"] = poc["declared"] = bool(hits)
        poc["environments"] = len(same)
        poc["via_witness"] = hits[0] if hits else ""
        poc_ok = bool(hits)
    if not facts["queries"]:
        bv = _unchecked(span, N, "the run asked the solver nothing")
    else:
        try:
            # The harness is validated once, on the reported input, by the report's sanitizer.
            sc = sanitizer_check(target, harness_c, N, work, extra_sources)
            # A klee_assume narrows the domain: the native replay counts what it admits,
            # and decides nothing else.
            cnt = {}
            if "klee_assume" in read_text(harness_c):
                rb = validate_bound_sink(target, harness_c, N, ktests, os.path.join(work, "replay"),
                                         span, sink, extra_sources=extra_sources)
                cnt = {k: rb[k] for k in ("full", "replayed", "excluded", "excluded_listed",
                                          "excluded_file", "assumes", "sampled",
                                          "witness_replayed") if k in rb}
            bv = {"checked": sc["checked"], "by": "sanitizer", "sanitizer": sc,
                  "scope": ("the reported input under the sanitizer: "
                            + ("reproduces the report" if sc["reproduced"] else
                               "does not reproduce the report")
                            + (", and M fails on it" if sc["assertion_failed"] else
                               ", and M does not fail on it")),
                  "replayed": 1, "full": False, "fires_on": int(sc["assertion_failed"]),
                  "missed": 0, "spurious": 0, "first_missed": [], "first_spurious": [],
                  "per_path_mismatch": 0, "witness_replayed": 0,
                  "assumes": "klee_assume" in read_text(harness_c),
                  "declared_span": span, "object_bytes": N}
            bv.update(cnt)
            bv["full"] = bool(cnt.get("full"))
        except engine.BuildError as e:
            r = _refusal(e)
            if r is not None:
                sink["refusal"] = r
            bv = _unchecked(span, N, ("the native replay ran out of its time: " if isinstance(e, ReplayBudget)
                                      else "the native replay did not build or run: ")
                            + str(e).strip()[:200])
    adm = _admission_sink(N, bv, sink, base_admission)
    adm["poc_excluded"] = bool(poc.get("excluded_by_assume"))
    adm["exclusion_reasons"] = exclusion_reasons(target, harness_c, N, adm, work, extra_sources)
    c = _contract(target, harness_c, N, n_blocks, facts, paths, notes, poc, bv, viol, out,
                  sink_info=sink, adm=adm, caller_frame=caller_frame)
    import stub_validation
    if stub_validation.mode() and bv.get("checked"):
        # the stubs against their callees' own code, on the witnesses on which M fails (stub_validation.py)
        try:
            c["stub_validation"] = stub_validation.check(
                target, harness_c, N, os.path.join(work, "stub_validation"),
                [_witness_line(objs) for objs, rec in ktests if rec.get("viol_v")], extra_sources=extra_sources)
        except Exception as e:
            c["stub_validation"] = {"mode": stub_validation.mode(), "error": f"{type(e).__name__}: {str(e)[:200]}"}
    return c, facts, paths, notes


def write_contract(c, path):
    """Write the contract, copying the listing of excluded inputs beside it as
    contract_<target>_N<n>_excluded.txt. The work directory's copy is overwritten by
    the next derivation of the same target and length."""
    d = c.get("domain") or {}
    src = d.get("excluded_file")
    if src and os.path.exists(src):
        dst = (path[:-len(".json")] if path.endswith(".json") else path) + "_excluded.txt"
        if os.path.abspath(src) != os.path.abspath(dst):
            shutil.copy(src, dst)
        d["excluded_file"] = dst
    with open(path, "w") as fh:
        json.dump(c, fh, indent=2)
    return path


# The engine files a contract rests on, taken by directory so none is missed.
def tool_files():
    """Every engine file a contract rests on, sorted, runtime included."""
    pats = [os.path.join(L.COMMON, "*.py")]
    pats += [os.path.join(L.CONTRACT_SYNTHESIS, "*" + e) for e in (".py", ".c", ".h")]
    pats += [os.path.join(RT, "*" + e) for e in (".c", ".h")]
    return sorted({f for p in pats for f in glob.glob(p)})


def tool_fingerprint():
    """One digest over that code.

    Recorded when a contract is written and compared when one is reused, so a refusal
    can be told apart from a refusal that no longer holds. Every name and body is
    length-prefixed, so no two different sets of files can hash alike."""
    h = hashlib.sha256()
    for path in tool_files():
        rel = os.path.relpath(path, L.SRC).encode()
        body = read_bytes(path) if os.path.exists(path) else b"<absent>"
        h.update(b"%d:" % len(rel) + rel + b"%d:" % len(body) + body)
    return h.hexdigest()[:16]


def source_closure(target, names):
    """The program files a contract was derived against, with digests: the named ones and the
    headers they include from the target's directory (shim.h pulls in closure.h)."""
    digests, queue = {}, list(names)
    while queue:
        f = queue.pop()
        if f in digests:
            continue
        path = target.path(f)
        if not os.path.exists(path):
            continue
        digests[f] = digest(path)
        for inc in re.findall(r'^[ \t]*#[ \t]*include[ \t]*"([^"]+)"', read_text(path), re.M):
            if inc not in digests and os.path.exists(target.path(inc)):
                queue.append(inc)
    return digests


_REUSED = []


def retry_reasons(target, c):
    """Why a recorded contract should be derived again: a recorded dependency (source, spec,
    harness, engine) that changed. An unrecorded dependency or a missing harness never counts."""
    why = []
    for f, want in (c.get("sources") or {}).items():
        path = target.path(f)
        if not os.path.exists(path):
            why.append(f"{f} is gone since the contract was derived")
        elif digest(path) != want:
            why.append(f"{f} has changed since the contract was derived")
    spec = c.get("spec") or {}
    sp = getattr(target, "spec_file", "")
    if spec.get("digest") and sp and os.path.exists(sp) and digest(sp) != spec["digest"]:
        why.append(f"{spec.get('name') or 'the target spec'} has changed since the "
                   f"contract was derived")
    was = (c.get("tool") or {}).get("fingerprint")
    if was and was != tool_fingerprint():
        # A rerun of one phase on a finished cell judges on the contract the cell admitted (VP_REUSE_ADMITTED=1)
        if os.environ.get("VP_REUSE_ADMITTED") == "1" and c.get("admitted"):
            if not _REUSED:
                _REUSED.append(was)
                print(f"[1] the admitted contract is reused although the engine has changed since it was derived "
                      f"(VP_REUSE_ADMITTED=1; derived under {was}, now {tool_fingerprint()})")
        else:
            why.append("the engine has changed since the contract was derived")
    # The sink object's size, which the carve's object extent sets (carve_plan.json). differential_analysis
    # refuses a contract whose extent is not the target's, so phase 1 must count that as a reason to derive
    # again rather than hand one forward that phase 2 will not take.
    _ew = c.get("object_extent")
    _en = getattr(target, "object_extent", None)
    ext_was = _ew.get("object_size") if isinstance(_ew, dict) else None
    ext_now = _en.get("object_size") if isinstance(_en, dict) else None
    if ext_was != ext_now:
        why.append(f"the target's object extent is {ext_now or 'none'}, not the "
                   f"{ext_was or 'none'} the contract was derived with")
    h = c.get("harness") or {}
    name = h.get("name") or ""
    path = next((q for q in L.harness_places(target.directory, name)
                 if name and os.path.exists(q)), None)
    if path is not None and h.get("digest") and digest(path) != h["digest"]:
        why.append(f"{name} has changed since the contract was derived")
    return why


def contract_path(target, N):
    """Where the contract lives. A contract derived under VP_SINK_OBJECT=1 is kept
    under a different name, so neither mode judges against the other's
    specification. VP_CONTRACT overrides the path."""
    override = os.environ.get("VP_CONTRACT")
    if override:
        return os.path.abspath(override)
    sink = bool(os.environ.get("VP_SINK_OBJECT"))
    return os.path.join(L.WORK, f"contract_{target.name}_N{N}{'_sink' if sink else ''}"
                                f"{L.bound_suffix()}.json")


def impact_contract_path(target, N, cand=None):
    """Where a candidate's contract lives: C_vul at contract_path, extended with the bytes that
    candidate's change decides on (extend.py). Without a candidate, the union over all of them."""
    p = contract_path(target, N)
    return (p[:-len(".json")] if p.endswith(".json") else p) + "_impact" + (f"_{cand}" if cand else "") + ".json"


def impact_harness_path(target, cand=None):
    """The harness of a candidate's contract, beside it in the work tree."""
    return os.path.join(L.WORK, f"harness_{target.name}_impact" + (f"_{cand}" if cand else "") + ".c")


def admission_text(d, N):
    """One line saying how much of the declared domain the harness admits."""
    space, inputs = d.get("space"), d.get("inputs")
    if inputs is None:
        return f"NOT COUNTED: {d.get('admission', 'no admission count was made')}"
    if inputs < space:
        return (f"{inputs} of {space} {N}-byte inputs admitted by the harness "
                f"({d.get('excluded')} excluded by klee_assume)")
    return f"all {space} {N}-byte inputs admitted by the harness ({d.get('admission', '')})"


def reference_harness(target):
    """The harness the engine tests with when the agent has not written one."""
    return (os.path.join(L.CONTRACT_SYNTHESIS, "harness_reference.c")
            if target.name == "strntol" else target.path("harness_reference.c"))


def input_bytes(harness_c, given=None):
    """The input length: the one given, else the harness's own `#define VP_N`."""
    n = given if given is not None else L.declared_input_bytes(harness_c)
    if n is None:
        sys.exit(f"{os.path.basename(harness_c)} declares no input length "
                 f"(#define VP_N n) and none was given")
    return n


def derived_input_bytes(target):
    """The input length the engine derived from the report and the program (oracle.py), or None."""
    e = (getattr(target, "environment", None) or {})
    if e.get("status") != "READY":
        return None
    return ((e.get("domain") or {}).get("n")) or None


def resolve_input_bytes(target, given=None):
    """The input length for a run: the one given, else the one pinned in the
    environment, else the one contract on disk for this target, else the one the
    engine derived for it, else the reference harness's declaration."""
    if given is not None:
        return given
    if L.DEFAULT_N is not None:
        return L.DEFAULT_N
    lengths = L.contract_lengths(target.name, bool(os.environ.get("VP_SINK_OBJECT")))
    if len(lengths) == 1:
        return lengths[0]
    n = derived_input_bytes(target)
    if n is not None:
        return n
    if len(lengths) > 1:
        sys.exit(f"contracts exist for {target.name} at N={lengths}; say which with --n")
    return input_bytes(reference_harness(target))


def main():
    target = targetspec.TARGETS[targetspec.default_target()]
    harness = sys.argv[2] if len(sys.argv) > 2 else reference_harness(target)
    given = int(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1] != "-" else L.DEFAULT_N
    N = input_bytes(harness, given)
    t0 = time.time()
    # The exploration budget, from verify.py or the agent loop; 900s by default.
    max_time = int(os.environ.get("VP_MAX_TIME") or 900)
    # a harness that bounds sizes is derived at each planned t (bounds.py), not at the real size
    if sink_mode() and bounded.current_t() is None:
        try:
            bounds_declared = bounded.parse_file(harness)
        except bounded.Declaration as e:
            print(f"the harness did not build: BOUND: B0: {e}")
            return 1
        if bounds_declared:
            import bounds
            master, _ = bounds.derive_family(target, harness, N, max_time)
            return 0 if master and master.get("admitted") else 1
    print(f"specification run for {target.function} ({target.name}), "
          f"domain = all {N}-byte inputs")
    print(f"harness: {os.path.basename(harness)}  exploration budget {max_time}s\n")
    try:
        c, facts, paths, notes = derive(target, harness, N,
                                        L.spec_tree(target.name, N, sink=sink_mode()),
                                        max_time=max_time)
    except engine.BuildError as e:
        print(f"the harness did not build: {e}")
        return 1
    d = c["domain"]
    print(f"[exploration]      {d['paths']} paths, {d['queries']} solver queries, "
          f"exploration {'completed' if d['exploration_completed'] else 'PARTIAL'}"
          + (f"  ({'; '.join(d['reasons'])})" if d["reasons"] else ""))
    print("[precondition]     " + admission_text(d, N))
    for e in d.get("exclusion_reasons") or []:
        print(f"[precondition]       excluded {e['excluded']} by {e['rule']}"
              + (f" (harness line {e['line']}: {e['text']})" if e.get("line") else f" ({e['text']})"))
    if "THIN_DOMAIN" in (d.get("flags") or []):
        print(f"[precondition]     THIN_DOMAIN: {d.get('inputs')} admitted input(s), fewer than {THIN_DOMAIN}")
    if d.get("pinned"):
        pf = d["pinned"]
        print(f"[concretized]      byte {pf['byte']} of the declared input is concrete at the "
              f"call ({pf['concrete']} of {pf['of']} bytes): the harness stored into the "
              f"input after making it symbolic")
    print(f"[write set]        the call writes {c['observation']['bytes']} byte(s), "
          f"read off the undo log")
    cv = c["coverage"]
    print(f"[coverage]         the domain reaches {cv['reached']} of the function's "
          f"{cv['blocks']} basic blocks ({cv['fraction']:.0%})")
    pc = c["poc"]
    sr = pc.get("searched") or {}
    if sr and not sr.get("found"):
        el = sr.get("elsewhere")
        print(f"[poc]              no input faults at line {sr.get('at_line')}, the report's, through this harness"
              + (f"; the first fault elsewhere: {bytes.fromhex(el[0])!r} at line {el[1]}" if el else "; no input faulted at all"))
    else:
        print(f"[poc]              the reported crashing input {bytes(pc['bytes'])!r}"
              + (" (found by the search through the harness)" if sr.get("found") else "") + ": "
              + ("not an input of this domain" if not pc["in_domain"] else
                 f"faults under the guard page: {'yes' if pc['faulted'] else 'NO'}; "
                 f"the declared bound fires on it: {'yes' if pc['declared'] else 'NO'}; "
                 f"{pc['checks_in_function']} check(s) inside the function"))
    print(f"[reachability]     {'the crash is reproduced' if c['violation']['present'] else 'NOT reproduced'}; "
          f"the symbolic run violates the bound on {c['violation']['paths']} path(s)")
    if sink_mode():
        so = c["sink_object"]
        # Where the input is memory of its own the object holds none of it, so saying
        # the input sits inside it names bytes that are not there.
        span = so["E_off"] - so["base_off"]
        holds = (f"the {N}-byte input at offset {so['base_off']}" if span == N else
                 f"{span} byte(s) at offset {so['base_off']}, the input elsewhere")
        print(f"[sink object]      engine-owned, {so['allocation_bytes']} byte(s): a redzone of {so['rz']}, "
              f"{holds}, a redzone of {so['rz']}; declared E at offset {so['E_off']}"
              + ("" if so["decl_err"] == 0 else f"; DECLARATION ERROR: {so['decl_reason']}"))
        cb = c.get("checks_by_fn") or {}
        print(f"[bounds checks]    {sum(cb.values())} access check(s) over {len(cb)} function(s): "
              + ", ".join(f"{k} {v}" for k, v in sorted(cb.items(), key=lambda kv: -kv[1])))
        if c.get("stubs"):
            print(f"[stubs]            {len(c['stubs'])} function(s) the module calls and never defines, stood in by "
                  f"zero-returning stubs: " + ", ".join(c["stubs"][:12]) + (" ..." if len(c["stubs"]) > 12 else ""))
        if c.get("escapes_v"):
            print(f"[escapes]          {len(c['escapes_v'])} place(s) leave the module: "
                  + ", ".join(k for k, _ in c["escapes_v"][:4]))
        if c.get("callbacks"):
            hc = c.get("harness_checks_by_fn") or {}
            print(f"[callbacks]        calls into harness-defined callbacks, instrumented and "
                  f"gated as the module is: {c['callbacks']}, with checks placed inside "
                  f"the harness in " + ", ".join(f"{k} ({v})" for k, v in sorted(hc.items()) if v))
        if c.get("refusal"):
            print(f"[refused]          {c['refusal']['signal']}: {c['refusal']['detail'][:160]}")
    b = c["bound_validation"]
    print(f"\n[bound validation] the harness declares a span of {b['declared_span']} byte(s) "
          f"for an object of {b['object_bytes']}")
    print(f"                   replayed {b['scope']} through both oracles")
    print(f"                   the declared bound fires on {b['fires_on']} of them")
    print(f"                   reads past the end that it misses:    {b['missed']}")
    print(f"                   reads it flags that never went past:  {b['spurious']}")
    if sink_mode():
        print(f"                   every path replayed on its own witness: "
              f"{b.get('witness_replayed', 0)} path(s), "
              f"{b.get('per_path_mismatch', 0)} disagreeing with the symbolic run")
    path = contract_path(target, N)
    if not c["admitted"]:
        # Recorded under its signal name so a later reader of the JSON can say why.
        # Local import; synthesize imports this module.
        from synthesize import diagnose_contract
        sig, why = diagnose_contract(c)
        c["refusal"] = {"signal": sig, "detail": why}
    write_contract(c, path)
    print(f"\ncontract {'ADMITTED' if c['admitted'] else 'REJECTED'}, "
          f"written to {os.path.basename(path)}  ({time.time()-t0:.1f}s)")
    if not c["admitted"]:
        sig, why = c["refusal"]["signal"], c["refusal"]["detail"]
        print(f"\n  refused: {sig}" + (f"  ({why})" if why else ""))
        if sig in SIG.ALL:
            print(f"  {SIG.text(sig)}")
        if pc.get("excluded_by_assume"):
            print("  POC_OUTSIDE_DOMAIN: a klee_assume in the harness is false on the "
                  "reported crashing input, so the domain does not contain the crash.")
        elif sig == "NO_VIOLATION":
            print("  the reported crashing input is known to fault, so a domain on which "
                  "nothing reads past the bound does not contain it, or the bound is wrong.")
        elif d.get("pinned"):
            print("  INPUT_PINNED: the domain the run explored is not the domain the "
                  "harness declares; a constraint belongs in klee_assume, not a store.")
        elif d.get("inputs") is None and d.get("assumes"):
            print("  DOMAIN_NOT_COUNTED: the harness narrows the domain with klee_assume "
                  "and the number of inputs it admits could not be measured.")
        else:
            print("  a rejected contract means there is nothing to verify against; "
                  "no candidate may be judged under it.")
    return 0 if c["admitted"] else 1


if __name__ == "__main__":
    sys.exit(main())
