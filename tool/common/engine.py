"""engine.py: assemble and run a product program.
"""
from __future__ import annotations
import functools, glob, json, os, re, shutil, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
VP   = os.path.dirname(HERE)
import regiondiff as rd, probes, ktest, kleefacts, stubs, slice as vp_slice  # noqa: E402
import wrapper, added_calls                               # noqa: E402
import allocmodel                                         # noqa: E402
import havoc                                               # noqa: E402
import bounded                                             # noqa: E402
import native_limit                                        # noqa: E402
from classify import Path                                 # noqa: E402


def read_text(path, **kw):
    with open(path, **kw) as fh:
        return fh.read()


def write_text(path, text):
    with open(path, "w") as fh:
        fh.write(text)

KLEE   = L.klee()
KINC   = L.klee_include()
RT     = os.path.join(VP, "runtime")
SANCOV = "-fsanitize-coverage=func,trace-pc,trace-stores"

# Patch-blindness: while this is a preexec_fn (set by contract synthesis, blind.runtime_confiner),
# every run of a binary built from the agent's harness, and KLEE, confines itself first so no
# candidate path is readable where it runs. The other phases, which may see the candidate, leave
# it None. run_agent routes the native harness runs through it; run_klee applies it to KLEE.
HARNESS_PREEXEC = None


def run_agent(cmd, **kw):
    """subprocess.run for a binary built from the agent's harness, under the patch-blind
    run-time confinement where it is armed, so the harness cannot open a candidate it never named,
    and under native_limit's memory and wall-clock bounds, which the result names when hit."""
    if HARNESS_PREEXEC is not None:
        kw.setdefault("preexec_fn", HARNESS_PREEXEC)
    return native_limit.run(cmd, **kw)


# Object-gated runtime: the sink object is engine memory, and every load and store in every
# defined function is checked against it by address and width. targetspec holds the switch.
from targetspec import sink_mode                          # noqa: E402,F401


RZ   = int(os.environ.get("VP_RZ", "8"))


def adopt_rz(rz):
    """Make `rz` the redzone of this process and of the phases it starts: a carve's
    derived redzone, adopted before the contract is derived (targetspec adopts it at
    import for every later phase)."""
    global RZ
    RZ = int(rz)
    os.environ["VP_RZ"] = str(RZ)
    return RZ

# What a run's record carries to be made again: VP_RZ as it took effect, these where set.
RUN_KNOBS = ("VP_LOCAL_OBJECT", "VP_MAX_TIME", "VP_JUDGE_TIME", "VP_REPLAY_TIME", "VP_COUNT_TIME")


def run_knobs(env=None):
    """The run's knobs as `env` sets them, or as this process runs under them."""
    rz = RZ if env is None else int(env.get("VP_RZ") or 8)
    env = os.environ if env is None else env
    return {"VP_RZ": rz, **{k: env[k] for k in RUN_KNOBS if env.get(k)}}


SINK_API = frozenset({"vp_track", "vp_untrack_all", "vp_bound_set", "vp_sink_object", "vp_sink_request",
                      "vp_sink_own_extent", "vp_own_view_differs",   # the candidate's own view (own_harness.py)
                      "vp_sink_resize",          # a replayed reallocation of the object (materialize.py)
                      "vp_sink_extent",          # the target's extent n, possibly symbolic (allocation model)
                      "vp_hv_begin", "vp_hv_word", "vp_hv_out", "vp_g2_symbolic", "vp_g2_assume", "vp_g2_native",  # own_edit.py stubs
                      "vp_dynamic_bound", "vp_program_function", "vp_rr_past",
                      "vp_rr_past_c",            # the same mark, naming the callee (the template declares it weak)
                      "vp_write_check", "vp_replay_dropped",   # M on a replayed call's writes (materialize.replay_runtime)
                      "vp_rr_mismatch",          # a replayed call given another argument than its record's (rr_arg_check)
                      "vp_rr_inert",             # the same on a callee the plan holds without influence
                      "vp_make_symbolic",        # the harness's klee_make_symbolic, renamed by vp_harness.h
                      "vp_input", "vp_input_size",    # the bytes the function reads, where they are their own object
                      "vp_bounded_at",                # a bounded size (vp_bounded, bounded.py)
                      "vp_object_end",                # a length beside its pointer (materialize.PAIR_BOUND)
                      "vp_bind_global", "vp_module_storage_cur"})   # a carved module global's own storage
def changed_region_bytes(target, vul_ll, cnd_ll, N):
    """The bytes of the sink object the changed code needs, beside the N the domain declares.
    Other parameters, fields and globals are changed_dependencies's."""
    # The carve's object extent, where there is one, is the object (the same size as VP_S).
    size = ((getattr(target, "object_extent", None) or {}).get("object_size")
            or ((target.environment or {}).get("sink") or {}).get("size"))
    if not size:
        return None
    try:
        got = vp_slice.region_bytes(vul_ll, cnd_ll, target.function, target.sink_arg, size)
    except Exception as e:                      # a fact that cannot be read is not a failure
        return {"bytes": None, "whole": False, "declared": N, "covered": None,
                "why": f"the changed code could not be read: {e}"[:140]}
    got["declared"] = N
    got["covered"] = N >= got["bytes"]
    # A change that reads none of the object is flagged apart from `covered`, which gates DOMAIN SHORT.
    if "reads nothing of the object" in got.get("why", ""):
        got["reads_object"] = False
    return got


def impact_rules(target, vul_ll, cnd_ll, diff, pdeps):
    """The follow-rules the candidate's change reaches, for widening the differential carve.
    Two sources, both via carvecrit, read from the candidate IR by the engine
    and never by a Proposer, so the contract's claim stays patch-blind:

      patch.reads    the objects the changed blocks read/write outside the domain (needs)
      patch.forward  the forward data dependence of the changed blocks in BOTH versions, so
                     a continuation present in only one version is still carved

    Best-effort: [] on any failure, which leaves the carve as it is."""
    try:
        import carvecrit
        needs = (pdeps or {}).get("needs") or []
        rules = carvecrit.impact_rules(vul_ll, cnd_ll, target.function, target.sink_arg or 0, needs)
        fwd = (carvecrit.forward_rules(vul_ll, target.function, [b.raw for b in diff.R_v])
               + carvecrit.forward_rules(cnd_ll, target.function, [b.raw for b in diff.R_p]))
        return carvecrit.dedup(rules + fwd)
    except Exception:
        return []


def changed_dependencies(target, vul_ll, cnd_ll, also_symbolic=()):
    """Everything the changed code reads or writes, named per parameter and field."""
    try:
        import patchdeps
        return patchdeps.dependencies(vul_ll, cnd_ll, target.function, target.sink_arg or 0,
                                      also_symbolic=also_symbolic)
    except Exception as e:                      # a fact that cannot be read is not a failure
        return {"blocks": None, "needs": [], "why": f"could not be read: {e}"[:140]}


# Must equal VP_MAXDEP in runtime/vp_probes.c: the wrapper sizes its buffer with this
# and the runtime fills it, so a smaller value here would be written past.
MAXDEP = 16


def dep_header(target, cnd_ll, needs, work):
    """The checks the wrapper runs for what patchdeps named, written into the build.

    Returns (defines, the dependencies covered in slot order, the ones left out). A
    dependency that is not one plain integer with settled debug info is left out.
    """
    import dinames
    try:
        dbg = dinames.Debug(cnd_ll)
    except Exception:
        return [], [], list(needs)
    width_t = {1: "uint8_t", 2: "uint16_t", 4: "uint32_t", 8: "uint64_t"}
    lines, ids, skipped = [], [], []
    for n in needs:
        m = re.match(r"^param (\d+)((?:\.\d+)*)$", n)
        if not m or len(ids) >= MAXDEP:
            skipped.append(n)
            continue
        i = int(m.group(1))
        if i >= len(target.params):
            skipped.append(n)
            continue
        try:
            got = dbg.access(target.function, i, [p for p in m.group(2).split(".") if p])
        except Exception:
            got = None
        if not got or got[1] not in width_t:
            skipped.append(n)
            continue
        off, w, through_ptr = got
        arg = target.params[i][1]
        if through_ptr:
            # Read by offset through char*, since the callee sees the struct only as an
            # incomplete type, and only where the pointer is one, so the probe cannot
            # fault where the program would not have.
            read = f"*(const {width_t[w]} *)((const char *)({arg}) + {off})"
            lines.append(f"if ({arg}) vp_dep_note({len(ids)}, "
                         f"klee_is_symbolic((uintptr_t)({read})));")
        else:
            lines.append(f"vp_dep_note({len(ids)}, klee_is_symbolic((uintptr_t)({arg})));")
        ids.append(n)
    if not ids:
        return [], [], skipped
    write_text(os.path.join(work, "vp_deps.h"),
               "/* generated: whether what the changed code reads was symbolic at the call */\n"
               f"#define VP_MAXDEP {MAXDEP}\n"
               "#define VP_DEP_CHECKS() do { \\\n    "
               + " \\\n    ".join(lines) + " \\\n} while (0)\n")
    return ["VP_HAVE_DEPS=1"], ids, skipped


def sink_defines(target, N, harness_c=None):
    """The object-gated defines for a build over an N-byte domain: the redzone, the sink
    object's size, which is the report's wherever the engine read one, and whether the
    input is memory of its own or the object's first bytes."""
    return ["VP_SINK_OBJECT=1", f"VP_RZ={RZ}", f"VP_S={own_extent(harness_c) or _sink_bytes(target, N, harness_c)}",
            f"VP_IN_OWN={input_own(target, N, harness_c)}"] + _bound_defines(harness_c)


def _sink_bytes(target, N, harness_c):
    """The object's size for this build: bounded at the t in force where the harness bounds it."""
    try:
        return bounded.sink_bytes(target, N, harness_c)
    except bounded.Declaration as e:
        raise BuildError(f"BOUND: {e}")


def _bound_defines(harness_c):
    try:
        return bounded.defines(harness_c)
    except bounded.Declaration as e:
        raise BuildError(f"BOUND: {e}")


_OWN_EXTENT = re.compile(r"/\* vp_own_extent (\d+) \*/")
_OWN_VIEW = re.compile(r"^void vp_own_enter\(void\)\s*$", re.M)


def own_view(harness_c):
    """Whether the harness carries a candidate's own view for the differential run (own_harness.py)."""
    return os.path.exists(harness_c) and bool(_OWN_VIEW.search(read_text(harness_c, errors="replace")))


def g2_havoc(harness_c):
    """Whether the harness carries a candidate's agent stubs on the havoc runtime (own_edit.py)."""
    return bool(harness_c) and os.path.exists(harness_c) and \
        "own_edit.py: the candidate's stubs' havoc keys" in read_text(harness_c, errors="replace")


def g2_native_parts(harness_c):
    """The native replay's stand-in for the havoc runtime where the harness has agent stubs: the
    candidate's recorded results (runtime/vp_g2_native.c)."""
    return [f"{RT}/vp_g2_native.c"] if g2_havoc(harness_c) else []


def own_extent(harness_c):
    """The object size a candidate's own harness on its own declares (own_harness.py, "alone"):
    the native replay places that object, the candidate's own. None for any other harness."""
    if not harness_c or not os.path.exists(harness_c):
        return None
    m = _OWN_EXTENT.search(read_text(harness_c, errors="replace"))
    return int(m.group(1)) if m else None


OWN, PREFIX = "OWN", "PREFIX"
INPUT_NOT_PREFIX = "INPUT_NOT_PREFIX"
_C_COMMENTS = re.compile(r'/\*.*?\*/|//[^\n]*', re.S)
_LAYOUT = re.compile(r"^\s*#\s*define\s+VP_INPUT_LAYOUT\b[ \t]*(.*)$", re.M)


def declared_layout(harness_c):
    """OWN or PREFIX as the harness declares VP_INPUT_LAYOUT, None where it declares
    nothing or there is no harness. A value that is neither is a build error."""
    if not harness_c or not os.path.exists(harness_c):
        return None
    got = _LAYOUT.findall(_C_COMMENTS.sub(" ", read_text(harness_c)))
    if not got:
        return None
    vals = {v.strip() for v in got}
    names = {"VP_INPUT_OWN": OWN, "1": OWN, "VP_INPUT_PREFIX": PREFIX, "0": PREFIX}
    if len(vals) != 1 or next(iter(vals)) not in names:
        raise BuildError(f"the harness defines VP_INPUT_LAYOUT as {' and '.join(sorted(vals))}; "
                         f"it must be VP_INPUT_OWN or VP_INPUT_PREFIX, once")
    return names[vals.pop()]


def input_layout(target, N, harness_c=None):
    """(OWN or PREFIX, why), as the harness declares it; PREFIX where it declares
    nothing. An input longer than the object cannot be its prefix, so it is OWN whatever
    the harness leaves unsaid, and a harness that declares PREFIX there is refused."""
    decl = declared_layout(harness_c)
    S = _sink_bytes(target, N, harness_c)
    if S < N:
        if decl == PREFIX:
            raise BuildError(f"{INPUT_NOT_PREFIX}: the harness declares VP_INPUT_PREFIX, and the "
                             f"{N}-byte input is longer than the {S}-byte object")
        return OWN, "declared VP_INPUT_OWN" if decl == OWN else "the input is longer than the object"
    if decl:
        return decl, f"declared VP_INPUT_{decl}"
    return PREFIX, "no declaration: VP_INPUT_PREFIX"


def input_own(target, N, harness_c=None):
    """1 where the input is memory of its own, 0 where it is the object's first bytes."""
    return int(input_layout(target, N, harness_c)[0] == OWN)


ACCESS_NOT_CHECKABLE = "ACCESS_NOT_CHECKABLE"
VARIANT_RUNNING = int(re.search(r'#define VP_VARIANT_RUNNING (\d+)',
                                read_text(os.path.join(RT, "vp_probes.c"))).group(1))


class BuildError(RuntimeError):
    """The harness or a variant did not compile. Its text goes back to the agent."""


# A linker diagnostic, prefixed with the linker's own path (/usr/bin/ld:).
LD_LINE = re.compile(r"(?:^|/)ld(?:\.\w+)?:")


# How many of an error's own notes are kept with it.
NOTES_PER_ERROR = 2


def _is_error(line):
    """A compiler or linker line that reports an error."""
    return (": error" in line or LD_LINE.search(line) or ": fatal error:" in line
            or "undefined reference" in line or "multiple definition" in line)


def compiler_errors(text, keep=12):
    """A compiler's error lines, at most `keep`, or its first `keep` lines where it has none. The
    notes under a kept error are kept with it: clang puts what the error conflicts with in a note,
    so dropping them leaves a conflicting-types error naming no other declaration."""
    lines = (text or "").splitlines()
    errs, notes = [], {}
    for l in lines:
        if _is_error(l):
            errs.append(l)
        elif errs and ": note:" in l:
            notes.setdefault(len(errs) - 1, []).append(l)
    if not errs:
        return "\n".join(lines[:keep])
    # The linker's own lines name the symbol, so they come before clang's "linker command failed".
    named = [i for i, l in enumerate(errs) if "linker command failed" not in l]
    order = (named + [i for i, l in enumerate(errs) if "linker command failed" in l]) if named \
        else list(range(len(errs)))
    out = []
    for i in order[:keep]:
        out.append(errs[i])
        out.extend(notes.get(i, [])[:NOTES_PER_ERROR])
    if len(errs) > keep:
        out.append(f"... and {len(errs) - keep} more error(s)")
    return "\n".join(out)


def sh(*a, may_fail=False):
    r = subprocess.run(list(a), capture_output=True, text=True)
    if r.returncode and not may_fail:
        raise BuildError(" ".join(os.path.basename(x) for x in a[:4]) + "\n"
                         + compiler_errors(r.stderr or r.stdout))
    return r


def sh_native(cmd, ll_texts, out_base):
    """A native link that stands in what nothing linked defines (stubs.link_native),
    raising BuildError as sh does. Returns the names stubbed."""
    r, names = stubs.link_native(cmd, ll_texts, out_base,
                                 lambda c: subprocess.run(c, capture_output=True, text=True))
    if r.returncode:
        raise BuildError(" ".join(os.path.basename(x) for x in cmd[:4]) + "\n"
                         + compiler_errors(r.stderr or r.stdout))
    return names


def emit_instrumented(target, src, out_ll, defines=()):
    """Variant IR with the store and coverage instrumentation, under its own name. Under a candidate's
    extended boundary (own_boundary.py) both versions are compiled with the same definitions appended."""
    import own_boundary
    src, inc = own_boundary.source(src, os.path.dirname(os.path.abspath(out_ll)))
    sh("clang-14", "-O0", "-g", "-S", "-emit-llvm", SANCOV,
       *[f"-D{d}" for d in defines], *target.cflags, *inc, f"-I{KINC}", src, "-o", out_ll)
    try:                                # whole-file units of the extension, linked in before instrumentation
        own_boundary.link_units(target, out_ll, (SANCOV, *[f"-D{d}" for d in defines], f"-I{KINC}"))
    except RuntimeError as e:
        raise BuildError(f"CANDIDATE_BOUNDARY: {e}")
    # a store of a width trace-stores gives no callback (i48): its pieces' callbacks (probes.cover_odd_stores)
    text, n_odd = probes.cover_odd_stores(read_text(out_ll))
    # a memory intrinsic with no location: KLEE's lowering would make an inlinable call the verifier refuses
    text, n_dbg = probes.dbg_for_mem_intrinsics(text)
    if n_odd or n_dbg:
        write_text(out_ll, text)
    return text


def indirect_sites(target):
    """The carve's calls.sites (F's calls through function pointers, capture.split_indirect), or {}."""
    try:
        with open(os.path.join(target.directory, "carve.json")) as fh:
            return (json.load(fh).get("calls") or {}).get("sites") or {}
    except (OSError, ValueError, AttributeError, TypeError):
        return {}


def replay_redirect(target, ll, harness_c, chosen=None, sites=None, havoc_ctx=None):
    """F's calls to a recorded callee the module defines but whose run leaves the module for
    zero stubs take the recorded results instead (stubs.replayed_defined). `chosen` is the
    vulnerable module's set, so a candidate is redirected alike. F's calls through function
    pointers go through the call-site dispatchers (stubs.redirect_indirect) where the carve
    recorded them; `sites` is that carve's calls.sites (default the target's carve: a
    candidate's own harness passes its own). Returns (ll, chosen)."""
    if sites is None:
        sites = indirect_sites(target)
    if chosen is None:
        names = stubs.replay_names_in_sources([harness_c]) if harness_c else []
        chosen = stubs.replayed_defined(ll, target.function, names, target.harness_callbacks,
                                        indirect=bool(sites))
        # and the callees whose recorded return the harness makes an input of F: the module may
        # define one or only declare it, and F's call sites are rewritten either way
        known = set(stubs._bodies(ll)) | stubs.declared_names(ll)
        chosen = chosen + [n for n in (stubs.harness_redirects([harness_c]) if harness_c else [])
                           if n not in chosen and n != target.function and n in known]
    real = {n for n in (os.environ.get("VP_REAL_CALLEES") or "").split(",") if n}
    if real:        # stub_validation.py: these callees run their own definitions, not the replay's results
        chosen = [n for n in chosen if n not in real]
    ll = stubs.redirect_replayed(ll, target.function, chosen)
    if getattr(target, "frontier", False):
        # a call the PoC run never reached ends the path (the carve's, the same in every module)
        ll = stubs.redirect_frontier(ll, target.function, frontier_names(target))
    if sites:
        names = stubs.replay_names_in_sources([harness_c]) if harness_c else []
        ll, _n = stubs.redirect_indirect(ll, target.function, sites, names, target.harness_callbacks,
                                         **({"havoc": havoc_ctx} if havoc_ctx is not None else {}))
    return ll, chosen


def frontier_names(target):
    """stubs.frontier_callees of the target's carve, or [] without one."""
    try:
        with open(os.path.join(target.directory, "carve.json")) as fh:
            return stubs.frontier_callees(json.load(fh))
    except (OSError, ValueError):
        return []


_NORM = re.compile(r'(@\.str)[.\d]*|(,\s*)?!\w[\w.]* !\d+|#\d+\b|!\d+')


def replayed_changed(vul_ll, cnd_ll, chosen):
    """The replayed defined callees whose definition the candidate changes (metadata and
    string-constant numbering aside): a change there the replay would hide."""
    bv, bc = stubs._bodies(vul_ll), stubs._bodies(cnd_ll)
    norm = lambda s: [_NORM.sub(lambda m: m.group(1) or "", x).rstrip() for x in (s or "").split("\n")]
    return [n for n in chosen if norm(bv.get(n)) != norm(bc.get(n))]


def replay_redirect_both(target, vul_ll, cnd_ll, harness_c, havoc_ctx=None):
    """Both versions redirected alike (replay_redirect). A candidate that changes a replayed defined callee is
    refused: the replay would hide the change. The definitions are compared as compiled, before the redirect
    rewrites the calls they make themselves."""
    red, chosen = replay_redirect(target, vul_ll, harness_c, havoc_ctx=havoc_ctx)
    changed = replayed_changed(vul_ll, cnd_ll, chosen)
    if changed:
        raise BuildError(f"the candidate changes {changed}, which F calls and the harness replays "
                         f"from the run on the PoC; that change cannot be measured")
    cnd_ll, _ = replay_redirect(target, cnd_ll, harness_c, chosen, havoc_ctx=havoc_ctx)
    return red, cnd_ll


def entry_functions(target):
    """The module's functions something outside it may call: the function under
    test and the target's declared setup calls. Their parameters are never local,
    whatever the module's own call sites pass."""
    return (target.function,) + tuple(target.setup_calls)


def instrument(target, ll, blocks, variant, newname, may_prune=False):
    """Place the probes, redirect bulk memory, drop the frame's own local stores,
    and register the frames' own memory with the log as it is made."""
    ll = probes.splice_region_hits(ll, target.function, [b.label for b in blocks], variant)
    ll = probes.splice_bound_checks(ll, target.function, arg_index=target.sink_arg, variant=variant)
    ll, n_calls = probes.splice_call_events(ll)
    ll, n_bulk = probes.interpose_bulk_memory(ll)
    ll, n_local = probes.strip_local_stores(ll, entry=entry_functions(target))
    ll, _ = probes.splice_frame_locals(ll)
    # After every probe site is in place, so reachability sees them all. Candidate
    # module only, and only where the vulnerable run has nothing to contribute
    # (prune_admissible); still behind VP_PRUNE on top of that.
    if variant == 1 and may_prune and os.environ.get("VP_PRUNE"):
        ll, _ = probes.splice_prune(ll, target.function, variant)
    ll = re.sub(r'@' + target.function + r'\b', '@' + newname, ll)
    return ll, n_bulk, n_local, n_calls


def harden(ll, what):
    """Refuse a module with an uninstrumented store or function
    (VP_SINK_OBJECT=1): a write the undo log would never see."""
    try:
        probes.check_store_instrumentation(ll)
    except probes.SpliceError as e:
        raise BuildError(f"{ACCESS_NOT_CHECKABLE}: {what}: {e}")


def rename_variant(ll, vul_defined, suffix):
    """Suffix every external symbol the VULNERABLE TU defines, and only those. A
    candidate may define nothing else (build_diff refuses it), so this set covers
    both modules."""
    for name, (kind, linkage) in sorted(vul_defined.items()):
        if linkage == "external":
            ll = probes.rename_symbol(ll, name, name + "_" + suffix)
    return ll


def carved_functions(target):
    """The program's functions the carve's pointer words name (capture.name_functions)."""
    try:
        with open(os.path.join(target.directory, "carve.json")) as fh:
            d = json.load(fh)
        # the report's object is data: a function word inside it belongs to some other object
        # sharing its allocation (a suballocator chunk), which F does not call through
        regions = [r for r in d.get("regions") or [] if r.get("id") != d.get("target_region")]
    except (OSError, ValueError, AttributeError, TypeError):
        return []
    names = {f["function"] for r in regions for f in r.get("functions") or [] if f.get("function")}
    # the candidates' own captures (own_harness.align): an own-only block's exact entries are laid by name
    import glob
    for p in glob.glob(os.path.join(target.directory, "own_*", "carve.json")):
        try:
            with open(p) as fh:
                od = json.load(fh)
        except (OSError, ValueError):
            continue
        names |= {f["function"] for r in od.get("regions") or [] if r.get("id") != od.get("target_region")
                  for f in r.get("functions") or [] if f.get("function") and f.get("exact") is True}
    return sorted(names)


def instrument_sink(target, ll, blocks, variant, suffix, vul_defined, may_prune=False, site=None):
    """instrument() under VP_SINK_OBJECT=1: region probes, an object-gated
    width-aware check before every load and store in every defined function, the
    bulk-memory ranges, the local-store strip, the module-wide rename.
    Returns (ll, stats)."""
    ll = probes.splice_region_hits(ll, target.function, [b.label for b in blocks], variant)
    try:
        ll, stats = probes.splice_access_checks(ll, variant)
        ll, n_bulk, n_range = probes.interpose_bulk_memory_checked(ll, variant)
    except probes.SpliceError as e:
        raise BuildError(f"{ACCESS_NOT_CHECKABLE}: {e}")
    # Allocators first, so their calls are not call events and a block allocated in the
    # window is compared through the window.
    ll, _ = probes.interpose_allocator(ll)
    # the target is an allocation F's run makes: that call returns the engine's object
    site = site or (getattr(target, "object_extent", None) or {}).get("alloc_site") or (
        allocmodel.carve_site(target) if variant == 0 else None)
    if site:
        ll, n_bound = probes.bind_target_site(ll, site)
        if not n_bound:
            where = (f"line {site.get('line')}" if site.get("line")
                     else f"as the only call of {site.get('callee')}")
            raise BuildError(f"TARGET_SITE_NOT_FOUND: no allocator call at {site.get('function')} "
                             f"{where} in this version's module")
    ll, n_calls = probes.splice_call_events(ll)
    ll, n_local = probes.strip_local_stores(ll, entry=entry_functions(target))
    ll, _ = probes.splice_frame_locals(ll)
    if variant == 1 and may_prune and os.environ.get("VP_PRUNE"):
        ll, _ = probes.splice_prune(ll, target.function, variant)
    ll = rename_variant(ll, vul_defined, suffix)
    ll, n_globals = probes.register_module_globals(ll, suffix, variant)
    if variant == 0:                    # the functions the carved pre-state points to
        ll = probes.program_functions(ll, carved_functions(target), suffix,
                                      stubs.recorded_targets(indirect_sites(target)))
    stats.update({"bulk": n_bulk, "range_checks": n_range, "local_removed": n_local,
                  "module_globals": n_globals,
                  "call_events": n_calls})
    return ll, stats


RR_MISMATCH_LINE = "    if (vp_rr_mismatch) vp_rr_mismatch();"
_PLAN_NONE = re.compile(r"^[ \t/*]*(?:VP_STUB_PLAN:\s*)?([A-Za-z_]\w*)\s*:\s*influences\s*=\s*none\b", re.M)


def inert_callees(harness_text):
    """The replay indices (vp_rr_names order) of the callees the harness's VP_STUB_PLAN holds as influences=none:
    their results reach no branch and no memory F reads (the stub plan's check holds the entry against the influence analysis)."""
    m = re.search(r'\bvp_rr_names\s*\[\s*\]\s*=\s*"([^"]*)"', harness_text or "")
    if not m:
        return []
    names = m.group(1).split(",")
    none = set(_PLAN_NONE.findall(harness_text))
    return [i for i, n in enumerate(names) if n in none]


def inert_mismatch_text(harness_text):
    """The harness with its argument check marking a mismatch on an inert callee apart (vp_rr_inert) and going on,
    where the plan names one and the check has the tool's own form; else the text unchanged."""
    idx = inert_callees(harness_text)
    if not idx or harness_text.count(RR_MISMATCH_LINE) != 1 or "void vp_rr_arg(" not in harness_text:
        return harness_text
    cond = " || ".join(f"c == {i}" for i in idx)
    t = harness_text.replace(RR_MISMATCH_LINE, f"    if ({cond}) {{ if (vp_rr_inert) vp_rr_inert(); return; }}\n"
                             + RR_MISMATCH_LINE, 1)
    return t.replace("void vp_rr_arg(", "__attribute__((weak)) void vp_rr_inert(void);\nvoid vp_rr_arg(", 1)


INERT_MISMATCH = False      # set by compile_engine for the differential build
INERT_ALLOWED = True        # every differential build reads an inert callee's mismatch as classified


def instrument_harness(target, work, harness_c, defines=()):
    """The harness translation unit, instrumented as the module is: the frame's
    own stores dropped (every externally visible function is an entry, so a
    callback's parameters are never local), bulk copies redirected, and under
    VP_SINK_OBJECT=1 every access gated, charged to whichever variant is running.
    Returns (path of the .ll, stats)."""
    hll = f"{work}/harness_inst.ll"
    here = []
    if INERT_MISMATCH:                          # the differential run: an inert callee's mismatch is reported
        text = read_text(harness_c)
        marked = inert_mismatch_text(text)
        if marked != text:
            here = [f"-I{os.path.dirname(os.path.abspath(harness_c))}"]     # its quoted includes, from its own place
            harness_c = f"{work}/harness_inert.c"
            write_text(harness_c, marked)
    # VP_UNDER_KLEE: both callers are the symbolic run (the contract's derivation, the link below),
    # and the replay-mismatch table's stores are guarded with #ifndef VP_UNDER_KLEE because they
    # are plain globals no vp_track registers, so every one would classify VP__OUTSIDE and refuse the
    # run HARNESS_UNSOUND. The macro must be defined for this unit, or that guard is inert. The native replay builds compile their own way.
    sh("clang-14", "-O0", "-g", "-S", "-emit-llvm", SANCOV, "-DVP_UNDER_KLEE",
       *[f"-D{x}" for x in defines],
       f"-I{RT}", f"-I{KINC}", f"-I{L.CONTRACT_SYNTHESIS}", *here, *target.cflags, harness_c, "-o", hll)
    ll, _ = probes.dbg_for_mem_intrinsics(read_text(hll))     # as the variant's and the wrapper's IR
    entry = tuple(n for n, (k, l) in probes.defined_symbols(ll).items()
                  if k == "function" and l == "external")
    stats = {"checks": 0, "per_fn": {}, "range_checks": 0, "bulk": 0}
    if sink_mode():
        harden(ll, "the harness")
        try:
            ll, st = probes.splice_access_checks(ll, VARIANT_RUNNING)
            ll, n_bulk, n_range = probes.interpose_bulk_memory_checked(ll, VARIANT_RUNNING)
        except probes.SpliceError as e:
            raise BuildError(f"{ACCESS_NOT_CHECKABLE}: the harness: {e}")
        stats.update({"checks": st["checks"], "per_fn": st["per_fn"],
                      "range_checks": n_range, "bulk": n_bulk})
        ll, _ = probes.interpose_allocator(ll)      # a stand-in's allocation in the window
    else:
        ll, n_bulk = probes.interpose_bulk_memory(ll)
        stats["bulk"] = n_bulk
    ll, n_local = probes.strip_local_stores(ll, entry=entry)
    ll, _ = probes.splice_frame_locals(ll)
    stats["local_removed"] = n_local
    write_text(hll, ll)
    return hll, stats


def harness_symbols(target, work, harness_c, defines=()):
    """The harness's IR, read for two things: the symbols it defines (a candidate
    may define none of them) and the engine symbols it names (it may name only the
    API). Returns (defined, referenced)."""
    hll = f"{work}/harness.ll"
    sh("clang-14", "-O0", "-g0", "-S", "-emit-llvm", *[f"-D{x}" for x in defines],
       f"-I{RT}", f"-I{KINC}", f"-I{L.CONTRACT_SYNTHESIS}", *target.cflags, harness_c, "-o", hll)
    txt = read_text(hll)
    return probes.defined_symbols(txt), set(re.findall(r'@([\w.$\-]+)', txt))


def check_harness(target, work, harness_c, defines=()):
    """Under the flag, the harness may name SINK_API and nothing else of the
    engine's. Runs before the native replay and any symbolic build."""
    _, named = harness_symbols(target, work, harness_c, defines)
    bad = sorted(named & (engine_symbols() - SINK_API))
    if bad:
        raise BuildError(f"the harness references engine symbols {bad}; a harness "
                         f"may use only what vp_harness.h declares")


# A carve harness links a large region as binary with .incbin (materialize._region_object),
# recorded by a `/* vp_region_blob <symbol> <path> */` line. KLEE ignores module-level asm,
# so that data must reach it as a real global; the native builds assemble the .incbin and
# never need this.
_REGION_BLOB = re.compile(r'/\* vp_region_blob (\S+) (\S+) \*/')
# x86-64 datalayout, no triple, so llvm-link adopts the linked module's without a mismatch warning.
_DATALAYOUT = 'target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-f80:128-n8:16:32:64-S128"'


def region_data_bc(harness_c, work):
    """A bitcode module defining each region the harness links as binary, from the same
    region_<id>.bin, so KLEE (which drops the harness's module-level .incbin asm) sees the
    bytes as globals. Returns the .bc path, or None when the harness links no region."""
    blobs = _REGION_BLOB.findall(read_text(harness_c, errors="replace"))
    if not blobs:
        return None
    parts = [_DATALAYOUT]
    for sym, path in blobs:
        with open(path, "rb") as fh:
            raw = fh.read()
        parts.append('@%s = constant [%d x i8] c"%s"'
                     % (sym, len(raw), "".join("\\%02x" % b for b in raw)))
    ll = f"{work}/regions.ll"
    write_text(ll, "\n".join(parts) + "\n")
    sh("llvm-as-14", ll, "-o", f"{work}/regions.bc")
    return f"{work}/regions.bc"


def compile_engine(target, work, harness_c, mode, defines=(), info=None, exits=False, havoc_rt=False):
    """The parts the agent did not write: the runtime, the probes, the composed
    callee, and the harness, instrumented as the module is (instrument_harness).
    The dict passed as `info` receives the harness's instrumentation facts."""
    wsrc = os.path.join(work, f"wrapper_{mode}.c")
    # a candidate's own harness (own_harness.py) defines its view's hooks; the diff enters them
    own = mode == "diff" and bool(harness_c) and own_view(harness_c)
    write_text(wsrc, wrapper.generate(target, mode, exits=exits, own=own))
    # The runtime carries no debug info on purpose: an inlinable call whose callee
    # has debug info but whose call site does not is rejected by the verifier.
    sink_d = ["-DVP_SINK_OBJECT=1"] if sink_mode() else []
    # the task's real allocator for a request of symbolic size (allocmodel), read from its run environment
    global ALLOC_RULE
    ALLOC_RULE = allocmodel.rule(target)
    alloc_d = [f"-D{x}" for x in allocmodel.defines(ALLOC_RULE)]
    if info is not None:
        info["alloc_rule"] = allocmodel.describe(ALLOC_RULE)
    # 2048 log entries hold a 12 KB memmove at eight bytes an entry.
    sh("clang-14", "-O0", "-g0", "-c", "-emit-llvm", "-DVP_UNDER_KLEE", f"-DVP_LOG_CAP={LOG_CAP}", f"-DVP_FRAME_CAP={FRAME_CAP}", *sink_d,
       *alloc_d, f"-I{RT}", f"{RT}/vp_undolog.c", "-o", f"{work}/undo.bc")
    d = [f"-D{x}" for x in defines]
    cov = [x for x in d if x.startswith("-DVP_COV_BYTES=")]      # the spec build sizes the bitmap
    # The runtime pins what lies outside the declared input under the zero-slack
    # domain, in either mode; in sink mode it makes the object symbolic as well.
    zs = [x for x in d if x.startswith("-DVP_ZERO_SLACK")]
    # a symbolic address based on the object is split over the object's offsets up to this size
    sp = os.environ.get("VP_SPLIT_PTR", "4096")
    split = [f"-DVP_SPLIT_PTR={int(sp)}"] if sp.isdigit() and int(sp) > 0 else []
    sh("clang-14", "-O0", "-g0", "-c", "-emit-llvm", "-DVP_UNDER_KLEE", *sink_d, *zs, *cov, *split,
       *alloc_d, f"{RT}/vp_probes.c", "-o", f"{work}/prb.bc")
    if sink_mode():
        n = next((int(x.split("=")[1]) for x in d if x.startswith("-DVP_N=")), 0)
        d += [f"-D{x}" for x in sink_defines(target, n, harness_c)]
        check_harness(target, work, harness_c, [x[2:] for x in d])
    wll = f"{work}/wrap_{mode}.ll"
    sh("clang-14", "-O0", "-g", "-S", "-emit-llvm", *d,
       f"-I{RT}", f"-I{KINC}", f"-I{L.CONTRACT_SYNTHESIS}", *target.cflags, wsrc, "-o", wll)
    # the wrapper is built with -g too: a memory intrinsic in it with no location breaks the module the same way
    wtext, n_wdbg = probes.dbg_for_mem_intrinsics(read_text(wll))
    if n_wdbg:
        write_text(wll, wtext)
    sh("llvm-as-14", wll, "-o", f"{work}/wrap.bc")
    global INERT_MISMATCH
    INERT_MISMATCH = mode == "diff" and INERT_ALLOWED
    hll, hstats = instrument_harness(target, work, harness_c, [x[2:] for x in d])
    sh("llvm-as-14", hll, "-o", f"{work}/harness.bc")
    check_callback_definers(target, read_text(hll), read_text(wll))
    if info is not None:
        info["harness_checks_by_fn"] = hstats["per_fn"]
        info["harness_local_removed"] = hstats["local_removed"]
    parts = [f"{work}/harness.bc", f"{work}/wrap.bc", f"{work}/undo.bc", f"{work}/prb.bc"]
    rbc = region_data_bc(harness_c, work)      # the harness's .incbin regions as globals, for KLEE
    if rbc:
        parts.append(rbc)
    if havoc_rt or g2_havoc(harness_c) or mode == "diff":
        # the havoc stubs' runtime, linked once: VP_STUB_MODE=havoc (the differential build only), a
        # candidate's agent stubs (own_edit.py), which take their outputs from it, and every differential
        # build, whose harness values made during a version's run it pairs (vp_hv_harness_symbolic)
        sh("clang-14", "-O0", "-g0", "-c", "-emit-llvm", "-DVP_UNDER_KLEE", f"-I{RT}",
           f"{RT}/vp_havoc.c", "-o", f"{work}/havoc.bc")
        parts.append(f"{work}/havoc.bc")
    return parts


def check_callback_definers(target, harness_ll, wrapper_ll):
    """A callback the target names is the harness's definition and no one else's: a
    copy in the composed callee's unit can be linked in its place under some link
    orders and would run neither logged nor checked."""
    h = probes.defined_symbols(harness_ll)
    w = probes.defined_symbols(wrapper_ll)
    missing = [n for n in target.harness_callbacks if h.get(n, ("",))[0] != "function"]
    if missing:
        raise BuildError(f"the harness does not define {missing}, the callback(s) the "
                         f"program calls into it; define each one in the harness")
    elsewhere = [n for n in target.harness_callbacks if n in w]
    if elsewhere:
        raise BuildError(f"{elsewhere} is defined in the engine's own unit as well as the "
                         f"harness; a harness callback must be the harness's alone "
                         f"(guard the header's definition on VP_ENGINE_TU)")


def stub_undefined(linked_bc, work, havoc_ctx=None):
    """Define, in the linked program, every function it declares and never defines
    (stubs.py): a zero return, the same in the symbolic run and every native replay.
    Returns their names, for the contract to record. `havoc_ctx` (the differential build under
    VP_STUB_MODE=havoc): a replayed callee past its recording returns havoc values."""
    ll = sh("llvm-dis-14", linked_bc, "-o", "-").stdout
    names = stubs.undefined_functions(ll)
    # an external global nothing defines, and the engine cannot load from its own process,
    # is zeroed as the native link zeroes it (stubs.link_native)
    defined = set(re.findall(r'^@"?([\w.$]+)"? = (?!external\b)', ll, re.M))
    glob = [m.group(1) for m in stubs.GLOBAL.finditer(ll)
            if m.group(1) not in defined and not _host_symbol(m.group(1))]
    if not names and not glob:
        return []
    write_text(f"{work}/stubs.ll", stubs.ir_stubs_replay(ll, names, stubs.replay_names_in_ll(ll),
                                                         **({"havoc": havoc_ctx} if havoc_ctx is not None else {})))
    sh("llvm-as-14", f"{work}/stubs.ll", "-o", f"{work}/stubs.bc")
    units = [f"{work}/stubs.bc"]
    if glob:
        write_text(f"{work}/stubs_globals.ll", stubs.ir_globals(ll, glob))
        sh("llvm-as-14", f"{work}/stubs_globals.ll", "-o", f"{work}/stubs_globals.bc")
        units.append(f"{work}/stubs_globals.bc")
    sh("llvm-link-14", linked_bc, *units, "-o", f"{work}/linked_closed.bc")
    os.replace(f"{work}/linked_closed.bc", linked_bc)
    return names


def _host_symbol(name):
    """Whether the C library this process links defines `name` (stderr, environ), which KLEE
    then loads from its own process."""
    import ctypes
    try:
        ctypes.CDLL(None)[name]
        return True
    except (AttributeError, OSError):
        return False


def check_entry_calls(target, bitcodes, module_lls):
    """Refuse a harness (or an escalation caller) that enters the module anywhere
    but through the function under test or the target's declared setup calls. Every
    module-defined function the harness bitcode names, as a callee or as a value,
    must be `target.function` or in `target.setup_calls`. Raised as harness feedback
    (BuildError, so BUILD_FAILED)."""
    defined = set()
    for ll in module_lls:
        defined |= set(re.findall(r'^define[^@]*@([\w.$]+)', ll, re.M))
    allowed = {target.function} | set(target.setup_calls)
    for bc in bitcodes:
        txt = sh("llvm-dis-14", bc, "-o", "-").stdout
        own = set(re.findall(r'^define[^@]*@([\w.$]+)', txt, re.M))
        named = set()
        for line in txt.split('\n'):
            if line.startswith(('define', 'declare', '!', 'attributes', ';', 'source_filename',
                                'target ')):
                continue
            named |= set(re.findall(r'@([\w.$]+)', line))
        bad = sorted((named & defined) - own - allowed)
        if bad:
            raise BuildError(
                f"{os.path.basename(bc)} calls or names {', '.join(bad)}, which the "
                f"program under test defines. A harness may enter the program only "
                f"through {target.function}"
                + (f" and the setup calls this target declares "
                   f"({', '.join(target.setup_calls)})" if target.setup_calls else "")
                + "; call anything else through the function under test, or set the "
                  "state up directly.")


# Intrinsics that act outside the write set; any other llvm.* call acts through its result.
_EFFECT_INTRINSICS = ("llvm.trap", "llvm.ubsantrap", "llvm.debugtrap", "llvm.va_start",
                      "llvm.va_end", "llvm.va_copy", "llvm.stacksave", "llvm.stackrestore")


def _observed_intrinsic(c):
    return c.startswith("llvm.") and not any(c == n or c.startswith(n + ".") for n in _EFFECT_INTRINSICS)


def external_calls(ll: str, fn: str):
    """Functions `fn` calls that this module only declares. Nothing records their
    effects, so a call the candidate adds is a change the observation (the undo
    log's write set plus the return value) cannot see."""
    declared = set(re.findall(r'^declare[^@]*@([\w.$]+)', ll, re.M))
    m = re.search(r'^define[^\n]*@' + re.escape(fn) + r'\b.*?\n(.*?)\n\}', ll,
                  re.S | re.M)
    if not m:
        return set()
    called = set(re.findall(r'\bcall[^@\n]*@([\w.$]+)', m.group(1)))
    # An indirect call names no callee, so the set difference below cannot see it;
    # its presence is itself the thing to report.
    for line in m.group(1).split('\n'):
        if probes._is_indirect_call(line):
            called.add("an indirect call")
    out = set()
    for c in called & (declared | {"an indirect call"}):
        # The runtime's own symbols by exact name; __sanitizer_cov_* is this tool's
        # coverage instrumentation, already in the IR by the time this runs.
        if (c in engine_symbols() or c.startswith("klee_")
                or c.startswith("__sanitizer_cov_") or _observed_intrinsic(c)):
            continue
        out.add(c)
    return out


@functools.lru_cache(maxsize=None)
def engine_symbols():
    """The runtime's own function names, read from its sources once per process; the
    escape analysis asks per instruction."""
    names = set()
    for f in ("vp_undolog.h", "vp_probes.c", "vp_havoc.c"):
        if not os.path.exists(os.path.join(RT, f)):
            continue
        txt = read_text(os.path.join(RT, f), errors="replace")
        names |= set(re.findall(r'\b(vp_\w+|__sanitizer_cov_\w+)\s*\(', txt))
    return frozenset(names - {"__sanitizer_cov_trace_pc"}
                     - {n for n in names if n.startswith("__sanitizer_cov_store")})


_CPP_IF = re.compile(r'^\s*#\s*(if|ifdef|ifndef|elif|else|endif)\b[ \t]*(.*?)\s*$')


def open_conditionals(src, fn):
    """The preprocessor conditions still open where `fn` is defined, outermost first."""
    names = re.compile(r'^[^#]*\b' + re.escape(fn) + r'\s*\(')
    stack, first = [], []
    for line in src.splitlines():
        m = _CPP_IF.match(line)
        if m:
            # the condition without the comment the line may carry, which is not part of it
            kind = m.group(1)
            rest = re.sub(r"/\*.*?\*/|//.*$", "", m.group(2)).strip()
            if kind in ("if", "ifdef", "ifndef"):
                stack.append(f"#{kind} {rest}".rstrip())
            elif kind == "endif":
                if stack:
                    stack.pop()
            elif stack:
                stack[-1] = f"#{kind} {rest}".rstrip()
        elif not first and stack and names.match(line):
            first = list(stack)
    return first


def require_definition(ll, target, what):
    """Refuse a module that does not define the function under test, saying why."""
    if probes.defined_symbols(ll).get(target.function, ("",))[0] == "function":
        return
    src = target.path(target.vulnerable)
    guards = open_conditionals(read_text(src), target.function) if os.path.exists(src) else []
    why = (f"its definition sits inside {' / '.join(guards)}, which this build leaves off"
           if guards else "the module does not hold its definition at all")
    raise BuildError(f"{what} does not define {target.function} after preprocessing: {why}")


def closure_standins(target):
    """The functions the task's closure.h defines (probes.closure_standins); empty without the file."""
    try:
        with open(os.path.join(target.directory, "closure.h"), errors="replace") as fh:
            return probes.closure_standins(fh.read())
    except (OSError, AttributeError, TypeError):
        return frozenset()


def keep_escapes(work, esc):
    """The escape records beside the run, with their calling functions."""
    try:
        with open(os.path.join(work, "escapes.json"), "w") as fh:
            json.dump([{"kind": k, "at": at} for k, at in esc], fh, indent=1)
    except OSError:
        pass


def build_spec(target, harness_c, N, work, defines=(), extra_sources=(), info=None):
    """The specification run: the vulnerable program alone, nothing else linked.

    Returns (linked bitcode, number of basic blocks instrumented for coverage).
    Under VP_SINK_OBJECT=1 the dict passed as `info` is filled with the facts the
    contract records about the instrumentation: the checks placed per function,
    the module's escapes and its calls to harness callbacks.
    """
    os.makedirs(work, exist_ok=True)
    d = tuple(defines) + (f"VP_N={N}",)
    ll = emit_instrumented(target, target.path(target.vulnerable), f"{work}/vul.ll", d)
    require_definition(ll, target, "the vulnerable module")
    ll, _rr = replay_redirect(target, ll, harness_c)
    if info is not None and _rr:
        info["replayed_defined"] = _rr
    if sink_mode():
        harden(ll, "the vulnerable program")
        esc, cbs = probes.module_escapes(ll, target.harness_callbacks,
                                         stubs.not_escapes(ll, target.harness_callbacks),
                                         standins=closure_standins(target))
        keep_escapes(work, esc)
        vul_defined = probes.defined_symbols(ll)
        ll, n_blocks = probes.splice_block_coverage(ll, target.function)
        ll, stats = instrument_sink(target, ll, [], 0, "vul", vul_defined)
        if info is not None:
            info.update({"checks_by_fn": stats["per_fn"], "checks": stats["checks"],
                         "range_checks": stats["range_checks"], "escapes_v": esc,
                         "callbacks_v": cbs})
    else:
        ll = probes.splice_bound_checks(ll, target.function, arg_index=target.sink_arg, variant=0)
        ll, n_blocks = probes.splice_block_coverage(ll, target.function)
        ll, _ = probes.splice_call_events(ll)
        ll, _ = probes.interpose_bulk_memory(ll)
        ll, _ = probes.strip_local_stores(ll, entry=entry_functions(target))
        ll, _ = probes.splice_frame_locals(ll)
        ll = re.sub(r'@' + target.function + r'\b', '@' + target.function + '_vul', ll)
    write_text(f"{work}/v.ll", ll)
    sh("llvm-as-14", f"{work}/v.ll", "-o", f"{work}/v.bc")
    # The coverage bitmap holds every instrumented block, so no block is silently dropped.
    d += (f"VP_COV_BYTES={max(1, (n_blocks + 7) // 8)}",)
    parts = compile_engine(target, work, harness_c, "spec", d, info=info)
    for i, src in enumerate(extra_sources):
        out = f"{work}/extra{i}.bc"
        sh("clang-14", "-O0", "-g", "-c", "-emit-llvm", *[f"-D{x}" for x in d],
           *target.cflags, f"-I{KINC}", f"-I{L.CONTRACT_SYNTHESIS}", src, "-o", out)
        parts.append(out)
    check_entry_calls(target, [parts[0]] + parts[4:], [read_text(f"{work}/vul.ll")])
    sh("llvm-link-14", *parts, f"{work}/v.bc", "-o", f"{work}/linked.bc")
    stubbed = stub_undefined(f"{work}/linked.bc", work)
    if sink_mode() and info is not None and info.get("escapes_v"):
        # an indirect call leaves instrumented code only through a function the program
        # uses as data and the engine cannot see (probes.address_taken_externals)
        info["escapes_v"], info["indirect_resolved_v"] = probes.drop_resolved_indirect(
            info["escapes_v"], [read_text(f"{work}/vul.ll"), read_text(f"{work}/harness_inst.ll")],
            stubbed)
    if info is not None:
        info["stubs"] = stubbed
    return f"{work}/linked.bc", n_blocks


# the candidate source of the differential build in progress (candidate_site)
_CANDIDATE_C = None


def bind_program_alloc(target, vul_ll, cnd_ll):
    """Bind a program-specific allocator (allocmodel.program_alloc_site) in both versions to the engine's
    object at each version's own requested size (probes.bind_target_sized). An arena allocator is bound
    alike: the object is its request, n bytes, wherever the arena placed it. A candidate that
    changed or dropped the call is TARGET_SITE_UNMAPPED, a no-verdict, never a verdict against the
    candidate."""
    site = allocmodel.program_alloc_site(target)
    if not site:
        return vul_ll, cnd_ll
    one = allocmodel.alloc_calls(vul_ll, site["function"], site["callee"]) == 1   # before the rewrite removes it
    vul_ll, nb, nc = probes.bind_target_sized(vul_ll, site)
    if not nb:
        raise BuildError(f"TARGET_SITE_NOT_FOUND: no call of {site['callee']} at {site['function']} "
                         f"line {site['line']} in the vulnerable module")
    csite = site
    # The object born at another call in the candidate's run (own_harness._own_block_role) binds at that call
    own = getattr(target, "own_program_site", None) or {}
    if own.get("callee") and own["callee"] != site["callee"]:
        if "size_arg" not in own:
            raise BuildError(f"TARGET_SITE_UNMAPPED: the object is born at {own['callee']}#{own.get('record_seq', 0)} "
                             f"in the candidate's run, but that call's size argument is not evidenced")
        csite = dict(site, **{k: own[k] for k in ("callee", "line", "seq", "size_arg", "head", "tail")})
    elif _CANDIDATE_C and os.path.exists(_CANDIDATE_C):
        got = allocmodel.map_site(site, read_text(target.path(target.vulnerable)), read_text(_CANDIDATE_C))
        if one:
            got = dict(got or site, line=(got or {}).get("line"), unique=True)
        if got is None:
            raise BuildError(f"TARGET_SITE_UNMAPPED: the candidate changed the line of {site['callee']} "
                             f"at {site['function']} line {site['line']}")
        csite = got
    c2, ncb, ncc = probes.bind_target_sized(cnd_ll, csite)
    if not ncb and csite.get("unique"):
        c2, ncb, ncc = probes.bind_target_sized(cnd_ll, dict(csite, line=None))
    if not ncb:
        k = allocmodel.alloc_calls(cnd_ll, site["function"], site["callee"])
        if own.get("callee") and own["callee"] != site["callee"]:
            raise BuildError(f"TARGET_SITE_UNMAPPED: the object is born at {own['callee']} line {own.get('line')} in "
                             f"the candidate's run, but that call is not bound in its F")
        if not k and getattr(target, "own_object_absent", False):
            # The candidate's F makes no call of the allocator and its PoC run has no block in the object's
            # role, so there is no object for M in the candidate: every crash it removes is removed by construction
            # and functionality is judged on the effects; run.py says so
            target.own_object_absent_used = True
            return vul_ll, cnd_ll
        raise BuildError(f"TARGET_SITE_UNMAPPED: no call of {site['callee']} in the candidate's F" if not k else
                         f"TARGET_SITE_UNMAPPED: the candidate's F makes {k} call(s) of {site['callee']} and none "
                         f"can be named the site")
    return vul_ll, c2


def candidate_site(target, vul_ll=None):
    """The target's allocation site in the candidate's module: the candidate's own (its own PoC run,
    target.own_alloc_site) where there is one, else the vulnerable site moved through the
    candidate's source; None where there is no site. A site whose own line the patch changed cannot be
    mapped: BuildError TARGET_SITE_UNMAPPED, no verdict for that candidate (never one against it)."""
    site = (getattr(target, "object_extent", None) or {}).get("alloc_site") or allocmodel.carve_site(target)
    own = getattr(target, "own_alloc_site", None)
    if not site or own:
        return own or None
    if not _CANDIDATE_C or not os.path.exists(_CANDIDATE_C):
        return site
    got = allocmodel.map_site(site, read_text(target.path(target.vulnerable)), read_text(_CANDIDATE_C))
    if site.get("callee") and allocmodel.alloc_calls(vul_ll, site.get("function"), site["callee"]) == 1:
        # The vulnerable F makes one call of that allocator, so the candidate's is F's only call of
        # it where the patch changed the call's line or its module holds the call on another line
        got = dict(got or site, line=(got or {}).get("line"), unique=True)
    if got is None:
        raise BuildError(f"TARGET_SITE_UNMAPPED: the candidate changed the line of the target's "
                         f"allocation ({site.get('function')} line {site.get('line')}), so its site "
                         f"in the candidate cannot be named")
    return got


def _references_by_function(ll):
    """{function name: the @symbols its body names}, None for what the module names outside any body."""
    out, fn = {None: set()}, None
    for line in ll.split("\n"):
        m = re.match(r'define [^@]*@"?([\w.$]+)"?\(', line)
        if m:
            fn = m.group(1)
            out.setdefault(fn, set())
            continue
        if line.startswith("}"):
            fn = None
            continue
        if line.startswith("declare "):
            continue
        out.setdefault(fn, set()).update(re.findall(r'@([\w.$]+)', line))
    return out


def _definition_text(ll, name):
    """The text of `name`'s definition in `ll` with its metadata, attribute groups, coverage guards and numbered
    string constants left out (they are numbered per module), or None where `ll` does not define it."""
    m = re.search(r'^define [^\n@]*@"?%s"?\(.*?^}' % re.escape(name), ll, re.M | re.S)
    if not m:
        return None
    t = re.sub(r',?\s*!\w+ !\d+', '', m.group(0))
    t = re.sub(r'#\d+', '', t)
    t = re.sub(r'@__sancov_gen_\.?\d*', '@__sancov_gen_', t)
    return re.sub(r'@\.str(\.\d+)?', '@.str', t)


def shared_definition(vul_ll, cnd_ll, name):
    """Whether the candidate defines `name` as the vulnerable module does, text for text: code both versions share
    (the analysis boundary's appended definitions, boundary.py) is the environment's, not the candidate's."""
    v = _definition_text(vul_ll, name)
    return v is not None and v == _definition_text(cnd_ll, name)


def paired_symbolic(ll):
    """`ll` with its calls to klee_make_symbolic made through vp_make_symbolic (the same signature), whose values a
    version's run pairs with the other version's (vp_probes.c, vp_havoc.c)."""
    if "@klee_make_symbolic" not in ll:
        return ll
    out = re.sub(r'(\bcall void )@klee_make_symbolic\(', r'\1@vp_make_symbolic(', ll)
    if not re.search(r'^declare [^\n]*@vp_make_symbolic\(', out, re.M):
        out += "\ndeclare void @vp_make_symbolic(i8*, i64, i8*)\n"
    return out


def candidate_references(vul_ll, cnd_ll):
    """The @symbols the candidate's module names that are its own: those a function names in the candidate and not
    in the vulnerable version's same function (a function only the candidate defines: all it names), and module-level
    ones the vulnerable module does not name. Code both versions share verbatim (closure.h, the boundary) drops out."""
    v, c = _references_by_function(vul_ll), _references_by_function(cnd_ll)
    out = set()
    for fn, names in c.items():
        out |= names - v.get(fn, set())
    return out


def build_diff(target, harness_c, candidate_c, N, work, defines=(), extra_sources=()):
    """The differential run. Returns (linked, phase-2 facts).

    extra_sources are compiled as given and linked in uninstrumented: they are how
    a frame above the function under test enters the program.
    """
    global _CANDIDATE_C
    _CANDIDATE_C = candidate_c
    os.makedirs(work, exist_ok=True)
    d = tuple(defines) + (f"VP_N={N}",)
    vul_ll = emit_instrumented(target, target.path(target.vulnerable), f"{work}/vul.ll", d)
    cnd_ll = emit_instrumented(target, candidate_c, f"{work}/cnd.ll", d)

    # Before the block diff, which otherwise raises a bare ValueError from inside
    # regiondiff, and before the object-gated branch, so both modes refuse it.
    defined = probes.defined_symbols(cnd_ll)
    if defined.get(target.function, ("",))[0] != "function":
        raise BuildError(f"{os.path.basename(candidate_c)} does not define "
                         f"{target.function}, so there is nothing to compare with the "
                         f"vulnerable version; it is not a candidate for this target")

    # what the candidate names that the vulnerable version names too, in the same function, is the code both
    # versions share (closure.h's stand-ins, the boundary), not the patch's
    own = candidate_references(vul_ll, cnd_ll)
    refs = sorted(own & engine_symbols())
    # the local or global both versions take from vp_sink_local() or vp_sink_global() (local_rewrite.py)
    if os.environ.get("VP_LOCAL_OBJECT") or re.search(r'@vp_sink_(?:local(?:_push)?|global)\b', vul_ll):
        refs = [r for r in refs if r not in ("vp_sink_local", "vp_sink_local_push", "vp_sink_local_pop",
                                             "vp_sink_global")]
    if refs:
        raise BuildError(f"the candidate references engine symbols {refs}, "
                         f"which a patch has no reason to do")
    # The candidate is compiled with the KLEE headers on its include path, so
    # klee_assume or klee_silent_exit would let it edit the domain the harness
    # declares rather than be measured on it.
    klee_refs = sorted(n for n in own if n.startswith("klee_"))
    if klee_refs:
        raise BuildError(f"the candidate references engine symbols {klee_refs}, "
                         f"which a patch has no reason to do; only the harness may "
                         f"speak to the symbolic engine")
    # the code both versions share that makes a value symbolic (an agent's stand-in in closure.h calling
    # klee_make_symbolic) makes it through vp_make_symbolic, which pairs the two versions' calls by name and call
    # number (vp_havoc.c, vp_hv_harness_symbolic): with klee_make_symbolic each version draws its own value, and the
    # versions differ where no changed block ran
    vul_ll, cnd_ll = paired_symbolic(vul_ll), paired_symbolic(cnd_ll)

    # A definition with external linkage on both sides resolves to the candidate's
    # at link when the harness's is weak (cb.h), for the vulnerable variant too.
    h_defined, _ = harness_symbols(target, work, harness_c, list(d) + (
        sink_defines(target, next((int(x.split("=")[1]) for x in d if x.startswith("VP_N=")), 0), harness_c)
        if sink_mode() else []))
    shadowed = sorted(n for n, (k, l) in defined.items()
                      if l == "external" and h_defined.get(n, ("", ""))[1] == "external"
                      and not shared_definition(vul_ll, cnd_ll, n))
    if shadowed:
        raise BuildError(f"the candidate defines {shadowed}, which the harness defines; "
                         f"a candidate cannot replace the environment it is run in")
    # KLEE runs static constructors before vp_harness_setup.
    ctors = sorted(n for n in defined if n in ("llvm.global_ctors", "llvm.global_dtors"))
    if ctors:
        raise BuildError(f"the candidate defines {ctors}, which would run before the "
                         f"harness sets up the pre-state; a patch has no reason to")

    # the calls only the candidate makes, modelled on the patch side (added_calls.py), once the
    # candidate is known to be one; the appended code is the program's or a checked stub
    # a callee whose results the harness replays (the candidate's own run's, own_harness.py) is
    # observed: neither modelled nor refused as an added call
    replayed = tuple(stubs.replay_names_in_sources([harness_c]))
    candidate_c, added = model_added_calls(target, vul_ll, candidate_c, cnd_ll, work, d,
                                           tuple(h_defined) + replayed)
    if added.get("source"):
        cnd_ll = emit_instrumented(target, candidate_c, f"{work}/cnd.ll", d)

    # recorded callees replayed in F (replay_redirect): decided on the vulnerable module, alike
    # in the candidate, which is refused where it changes one, since the replay would hide it
    hv = havoc_context(target) if havoc.mode() else None
    # A program-specific allocator the carve shows handed F the target block is bound to the engine's
    # object at each version's own requested size, before replay (the call is a module-defined recorded callee)
    vul_ll, cnd_ll = bind_program_alloc(target, vul_ll, cnd_ll)
    vul_ll, cnd_ll = replay_redirect_both(target, vul_ll, cnd_ll, harness_c, hv)
    # (ii): a noreturn callee only the candidate calls ends its run there as an error exit
    cnd_ll = added_calls.redirect_exits(cnd_ll, added["exit"], added["exit_local"], target.function)
    if hv is not None and added.get("havoc"):
        # (iv): an added call nothing else models is a havoc stub in the candidate only
        cnd_ll = added_calls.redirect_havoc(cnd_ll, added["havoc"], hv["keys"])

    diff = rd.region(vul_ll, cnd_ll, target.function)
    # The block pairs reached together over unprobed blocks that differ, named beside an unexplained difference
    unprobed = rd.aligned_differences(vul_ll, cnd_ll, target.function, diff)
    if sink_mode():
        return _build_diff_sink(target, harness_c, N, work, d, extra_sources,
                                vul_ll, cnd_ll, diff, added, hv, unprobed)
    if hv is not None:
        vul_ll, cnd_ll = havoc_sites(target, harness_c, vul_ll, cnd_ll, hv)
    esc_v = probes.taint_escapes(vul_ll, target.function, target.sink_arg)
    esc_c = probes.taint_escapes(cnd_ll, target.function, target.sink_arg)
    pdeps = changed_dependencies(target, vul_ll, cnd_ll)
    dep_d, dep_ids, dep_skip = dep_header(
        target, cnd_ll, (pdeps or {}).get("needs") or [], work)
    v_ll, bulk_v, rm_v, ev_v = instrument(target, vul_ll, diff.R_v, 0, target.function + "_vul")
    c_ll, bulk_c, rm_c, ev_c = instrument(
        target, cnd_ll, diff.R_p, 1, target.function + "_patched",
        probes.prune_admissible(v_ll, target.function + "_vul"))
    write_text(f"{work}/v.ll", v_ll)
    write_text(f"{work}/p.ll", c_ll)
    sh("llvm-as-14", f"{work}/v.ll", "-o", f"{work}/v.bc")
    sh("llvm-as-14", f"{work}/p.ll", "-o", f"{work}/p.bc")
    parts = compile_engine(target, work, harness_c, "diff", list(d) + dep_d, exits=bool(added["exit"] or added["exit_local"]),
                           havoc_rt=hv is not None)
    for i, src in enumerate(extra_sources):
        out = f"{work}/extra{i}.bc"
        sh("clang-14", "-O0", "-g", "-c", "-emit-llvm", *[f"-D{x}" for x in d],
           *target.cflags, f"-I{KINC}", f"-I{L.CONTRACT_SYNTHESIS}", src, "-o", out)
        parts.append(out)
    if hv is not None:
        parts += havoc_summary_parts(target, hv, work, vul_ll)
    check_entry_calls(target, [parts[0]] + parts[4:], [vul_ll, cnd_ll])
    sh("llvm-link-14", *parts, f"{work}/v.bc", f"{work}/p.bc", "-o", f"{work}/linked.bc")
    stubbed = stub_undefined(f"{work}/linked.bc", work, hv)
    info = {
        "added_calls": added, "candidate_c": added.get("source") or None,
        "stubs": stubbed, "cut": {"points": 0, "why": "the default runtime has no cut"},
        "aligned": len(diff.matched), "removed": len(diff.R_v), "added": len(diff.R_p),
        "bound_probes": (v_ll.count("@vp_bound_check(") - 1, c_ll.count("@vp_bound_check(") - 1),
        "region_probes": (v_ll.count("@vp_region_hit(") - 1, c_ll.count("@vp_region_hit(") - 1),
        "bulk": (bulk_v, bulk_c), "local_removed": (rm_v, rm_c),
        "prune_probes": max(c_ll.count("@vp_prune(") - 1, 0),
        "escapes_v": esc_v, "escapes_c": esc_c,
        # Calls leaving the module are logged into the observation (vp_call_event),
        # so a call moved or dropped is an effects difference; a call only the
        # candidate makes has effects outside the write set and still blocks.
        "call_events": (ev_v, ev_c),
        "calls_added": sorted(external_calls(cnd_ll, target.function)
                              - external_calls(vul_ll, target.function)),
        "region_bytes": changed_region_bytes(target, vul_ll, cnd_ll, N),
        "patch_deps": pdeps, "dep_ids": dep_ids, "dep_unmeasured": dep_skip,
        # the objects the change reaches, for widening a criteria-directed carve (patch-blind)
        "impact_rules": impact_rules(target, vul_ll, cnd_ll, diff, pdeps),
        "same_outside": same_outside(vul_ll, cnd_ll, target.function),
        "unprobed": list(unprobed),
    }
    if hv is not None:
        info["havoc"] = {"keys": hv["keys"].names, "added": list(added.get("havoc") or []),
                         "summaries": dict(hv.get("summary_names") or {}),
                         "offset": sorted(hv.get("offset") or ())}
    return f"{work}/linked.bc", info


def _build_diff_sink(target, harness_c, N, work, d, extra_sources, vul_ll, cnd_ll, diff, added=None, hv=None,
                     unprobed=()):
    """build_diff under VP_SINK_OBJECT=1.

    Two refusals before anything is instrumented, after build_diff's own: a store
    or function the instrumentation does not cover, a symbol the vulnerable TU does
    not define. Then module-wide escapes, module-wide added calls, and the
    per-callback call counts, which must match.
    """
    harden(vul_ll, "the vulnerable program")
    harden(cnd_ll, "the candidate")
    vul_defined = probes.defined_symbols(vul_ll)
    cnd_defined = probes.defined_symbols(cnd_ll)
    # An added symbol is refused only with external linkage and not engine-provided; a new
    # static helper is checked like the rest of the module.
    added = added or {"defined": [], "exit": [], "exit_local": [], "agent_stub": [], "unmodelled": []}
    # the program's definitions and the agent's stubs added_calls.py appended are not the candidate's
    own = set(added["defined"]) | set(added["agent_stub"])
    extra_fns = sorted(n for n, (k, l) in cnd_defined.items()
                       if k == "function" and l == "external"
                       and n not in vul_defined and not stubs.engine_provided(n) and n not in own)
    extra_globals = sorted(n for n, (k, l) in cnd_defined.items()
                           if k == "global" and l == "external" and n not in vul_defined
                           and not stubs.engine_provided(n))
    if extra_fns or extra_globals:
        raise BuildError(f"the candidate defines symbols the vulnerable version does not "
                         f"({extra_fns + extra_globals}); only what the vulnerable "
                         f"translation unit defines can be judged")
    _si = closure_standins(target)
    esc_v, cb_v = probes.module_escapes(vul_ll, target.harness_callbacks,
                                        stubs.not_escapes(vul_ll, target.harness_callbacks), standins=_si)
    esc_c, cb_c = probes.module_escapes(cnd_ll, target.harness_callbacks,
                                        stubs.not_escapes(cnd_ll, target.harness_callbacks), standins=_si)
    pdeps = changed_dependencies(target, vul_ll, cnd_ll)
    dep_d, dep_ids, dep_skip = dep_header(
        target, cnd_ll, (pdeps or {}).get("needs") or [], work)
    # The cut points (common/cut.py): where the candidate's impact can end, tested per path.
    cut_info = {"points": 0, "why": ""}
    vul_cut, cnd_cut = vul_ll, cnd_ll
    if os.environ.get("VP_CUT", "0") == "1":
        import cut as cutmod
        try:
            pts = cutmod.cut_points(vul_ll, cnd_ll, target.function)
            paired, cnd_own, vul_own = cutmod.paired_slots(vul_ll, cnd_ll, target.function)
            if pts:
                vul_cut = cutmod.splice(vul_ll, target.function, pts, 0, paired)
                cnd_cut = cutmod.splice(cnd_ll, target.function, pts, 1, paired)
                cut_info = {"points": len(pts), "why": ""}
            else:
                cut_info["why"] = "no block after which the versions are the same self-contained code"
        except Exception as e:                     # a cut is an optimisation; never a refusal
            cut_info["why"] = f"not placed: {str(e)[:120]}"
    if hv is not None:
        vul_cut, cnd_cut = havoc_sites(target, harness_c, vul_cut, cnd_cut, hv)
    v_ll, st_v = instrument_sink(target, vul_cut, diff.R_v, 0, "vul", vul_defined)
    c_ll, st_c = instrument_sink(
        target, cnd_cut, diff.R_p, 1, "patched", vul_defined,
        probes.prune_admissible(v_ll, target.function + "_vul"), site=candidate_site(target, vul_cut))
    write_text(f"{work}/v.ll", v_ll)
    write_text(f"{work}/p.ll", c_ll)
    sh("llvm-as-14", f"{work}/v.ll", "-o", f"{work}/v.bc")
    sh("llvm-as-14", f"{work}/p.ll", "-o", f"{work}/p.bc")
    parts = compile_engine(target, work, harness_c, "diff", list(d) + dep_d, exits=bool(added["exit"] or added["exit_local"]),
                           havoc_rt=hv is not None)
    for i, src in enumerate(extra_sources):
        out = f"{work}/extra{i}.bc"
        sh("clang-14", "-O0", "-g", "-c", "-emit-llvm", *[f"-D{x}" for x in d],
           *target.cflags, f"-I{KINC}", f"-I{L.CONTRACT_SYNTHESIS}", src, "-o", out)
        parts.append(out)
    if hv is not None:
        parts += havoc_summary_parts(target, hv, work, vul_ll)
    check_entry_calls(target, [parts[0]] + parts[4:], [vul_ll, cnd_ll])
    sh("llvm-link-14", *parts, f"{work}/v.bc", f"{work}/p.bc", "-o", f"{work}/linked.bc")
    stubbed = stub_undefined(f"{work}/linked.bc", work, hv)
    progs = [vul_ll, cnd_ll, read_text(f"{work}/harness_inst.ll")]
    esc_v, _ = probes.drop_resolved_indirect(esc_v, progs, stubbed)
    esc_c, _ = probes.drop_resolved_indirect(esc_c, progs, stubbed)
    # a variadic definition appended for an added call (added_calls.py) walks its own va_list, a local
    esc_c = [(k, w) for k, w in esc_c if not (re.match(r"intrinsic llvm\.va_(start|end|copy)$", k)
                                              and w.split(":", 1)[0] in own)]
    # Calls that leave the module, anywhere in it, that only the candidate makes.
    ext_v = {k for k, _ in esc_v if k.startswith(("call ", "indirect", "intrinsic"))}
    ext_c = {k for k, _ in esc_c if k.startswith(("call ", "indirect", "intrinsic"))}
    mismatch = {n: (cb_v.get(n, 0), cb_c.get(n, 0)) for n in set(cb_v) | set(cb_c)
                if cb_v.get(n, 0) != cb_c.get(n, 0)}
    # A callee only the candidate declares and nothing defines is an added call, although it is stubbed.
    declared = lambda ll: set(re.findall(r'^declare[^@]*@([\w.$]+)', ll, re.M))
    only_c = sorted(set(stubbed) & (declared(cnd_ll) - declared(vul_ll))
                    - set(stubs.replay_names_in_sources([harness_c])))
    info = {
        "added_calls": added, "candidate_c": added.get("source") or None,
        "stubs": stubbed, "cut": cut_info,
        "aligned": len(diff.matched), "removed": len(diff.R_v), "added": len(diff.R_p),
        "bound_probes": (st_v["checks"] + st_v["range_checks"],
                         st_c["checks"] + st_c["range_checks"]),
        "region_probes": (v_ll.count("@vp_region_hit(") - 1, c_ll.count("@vp_region_hit(") - 1),
        "bulk": (st_v["bulk"], st_c["bulk"]),
        "local_removed": (st_v["local_removed"], st_c["local_removed"]),
        "prune_probes": max(c_ll.count("@vp_prune(") - 1, 0),
        "escapes_v": esc_v, "escapes_c": esc_c,
        "checks_by_fn": (st_v["per_fn"], st_c["per_fn"]),
        "callbacks": (cb_v, cb_c), "callback_mismatch": mismatch,
        "calls_added": sorted(ext_c - ext_v) + [f"{n} (defined nowhere, stubbed)" for n in only_c],
        "region_bytes": changed_region_bytes(target, vul_ll, cnd_ll, N),
        "patch_deps": pdeps, "dep_ids": dep_ids, "dep_unmeasured": dep_skip,
        # the objects the change reaches, for widening a criteria-directed carve (patch-blind)
        "impact_rules": impact_rules(target, vul_ll, cnd_ll, diff, pdeps),
        "same_outside": same_outside(vul_ll, cnd_ll, target.function),
        "unprobed": list(unprobed),
    }
    if hv is not None:
        info["havoc"] = {"keys": hv["keys"].names, "added": list(added.get("havoc") or []),
                         "summaries": dict(hv.get("summary_names") or {}),
                         "offset": sorted(hv.get("offset") or ())}
    return f"{work}/linked.bc", info


def havoc_context(target):
    """The havoc stubs' context of one differential build: the key registry and the carve's
    records (sizes and layouts of past results)."""
    doc = {}
    try:
        import materialize as _m
        cdir = _m.carve_dir(target.directory) or target.directory
        with open(os.path.join(cdir, "carve.json")) as fh:
            doc = json.load(fh) or {}
    except Exception:
        doc = {}
    calls = doc.get("calls") or {}
    bases = {}
    regs = doc.get("regions") or {}
    for rid, r in (regs.items() if isinstance(regs, dict) else enumerate(regs)):
        try:
            bases[int(str((r or {}).get("base_addr")), 0)] = int(rid)
        except (TypeError, ValueError):
            pass
    return {"keys": havoc.Keys(), "records": calls.get("records") or {}, "offset": set(), "bases": bases}


def havoc_sites(target, harness_c, vul_ll, cnd_ll, hv):
    """Both modules with F's calls of each replayed callee marked by ordinal (havoc.mark_sites); a
    callee F calls a different number of times in the two versions gets ordinals that never pair."""
    names = stubs.replay_names_in_sources([harness_c]) if harness_c else []
    names = [n for n in names if not n.startswith(stubs.ICALL)] if hasattr(stubs, "ICALL") else names
    # the functions the harness defines (an agent's stubs): F's direct calls into them name the site of the
    # harness's own symbolic values made under them (vp_havoc.c, vp_hv_harness_symbolic)
    hs = sorted(n for n in harness_functions(harness_c) if n not in names and not n.startswith(("vp_", "klee_")))
    cv = havoc.call_counts(vul_ll, target.function, names + hs)
    cc = havoc.call_counts(cnd_ll, target.function, names + hs)
    keyed = {n: hv["keys"].index(n) for n in names if cv.get(n) or cc.get(n)}
    keyed.update({n: hv["keys"].index("hs:" + n) for n in hs if cv.get(n) or cc.get(n)})
    hsite = {n for n in hs if n in keyed}
    off = {n for n in keyed if cv.get(n) != cc.get(n)}
    hv["offset"] = set(hv.get("offset") or ()) | (off - hsite)
    return (havoc.mark_sites(vul_ll, target.function, keyed, (), hsite),
            havoc.mark_sites(cnd_ll, target.function, keyed, off, hsite))


def harness_functions(harness_c):
    """The functions a harness source defines (file scope), comments aside."""
    try:
        text = re.sub(r"/\*.*?\*/|//[^\n]*", " ", read_text(harness_c), flags=re.S)
    except (OSError, TypeError):
        return []
    return sorted(set(re.findall(r"^[ \t]*(?:static\s+|inline\s+|const\s+|unsigned\s+|signed\s+|struct\s+\w+\s*)*"
                                 r"[A-Za-z_][\w\s\*]*?\b([A-Za-z_]\w*)\s*\([^;{)]*\)\s*\{", text, re.M))
                  - {"if", "while", "for", "switch", "return", "sizeof"})


def havoc_summary_parts(target, hv, work, vul_ll):
    """The agent's summaries of replayed direct callees with an integer return (havoc.ask_summary,
    accepted only where they hold on every recorded result), compiled for the KLEE program; none
    under VP_NO_AGENT and unless asked for (VP_HAVOC_SUMMARY=1)."""
    if os.environ.get("VP_NO_AGENT") or os.environ.get("VP_HAVOC_SUMMARY") != "1":
        return []
    sums, names = {}, {}
    for name, recs in sorted((hv.get("records") or {}).items()):
        m = re.search(r'^declare[^@\n]*\bi(\d+) @"?' + re.escape(name) + r'"?\(', vul_ll, re.M)
        if name.startswith("vpic:") or not m or int(m.group(1)) > 64:
            continue
        expr, why = havoc.ask_summary(target, name, recs, int(m.group(1)), work, proposer=MODEL_PROPOSER)
        if expr:
            k = hv["keys"].index(name)
            sums[k], names[name] = expr, expr
    hv["summaries"], hv["summary_names"] = sums, names
    if not sums:
        return []
    src = havoc.summary_unit(sums, work)
    sh("clang-14", "-O0", "-g0", "-c", "-emit-llvm", src, "-o", f"{work}/havoc_sum.bc")
    return [f"{work}/havoc_sum.bc"]


def model_added_calls(target, vul_ll, candidate_c, cnd_ll, work, d, exclude=()):
    """added_calls.model on the candidate, `exclude` (the harness's definitions) aside. Returns
    (the candidate source to compile, facts); facts["source"] is the closed copy, or None where
    the candidate is compiled as it is."""
    src, facts = added_calls.model(target, vul_ll, candidate_c, cnd_ll, work, d, exclude, KINC,
                                   proposer=MODEL_PROPOSER)
    facts["source"] = src if src != candidate_c else None
    return src, facts


# a test's canned agent for added_calls.ask_stub; None asks the agent the environment selects
MODEL_PROPOSER = None


_META = re.compile(r'(,\s*)?!\w[\w.]* !\d+|#\d+\b|!\d+')


def same_outside(vul_ll, cnd_ll, fn):
    """Whether the two modules are the same program outside `fn`: every other definition and
    declaration alike, debug metadata and attribute groups aside. Then the candidate's changed
    blocks are its only difference, and a path that ran none of them ran the vulnerable code."""
    def rest(ll):
        ll = re.sub(r'^define[^\n]*@"?' + re.escape(fn) + r'"?\(.*?^}\n', '', ll, flags=re.M | re.S)
        keep = [_META.sub('', ln).rstrip() for ln in ll.split('\n')
                if not ln.startswith(('!', ';', 'source_filename', 'attributes #'))]
        return [ln for ln in keep if ln]
    return rest(vul_ll) == rest(cnd_ll)


KLEE_GRACE = 60      # seconds past --max-time before a KLEE that did not stop is killed
# A KLEE step that stops at its time limit with nothing decided runs once more at this budget.
ESCALATED_TIME = 3600
# The escalated run's memory cap in MB (sized for 251 GB of memory and at most 8 KLEE runs at once).
ESCALATED_MEMORY = 16000
# A solver-blocked step escalates on STP, where this KLEE has it, with this per-query limit (s).
ESCALATED_SOLVER_TIME = 30
# The contract-derivation signals a run cut short by its time limit can leave undecided.
ESCALATE_SIGNALS = ("NO_VIOLATION", "EXPLORATION_PARTIAL")
# What run_klee applies beyond max_time while set: {"memory": MB, "solver": backend}.
KLEE_LIMITS = None
# KLEE's array-access optimization: a read at a symbolic index of an array reaches the solver as an
# equivalent expression over the indices that hold each value, not as the whole array (VP_KLEE_OPTIMIZE_ARRAY).
OPTIMIZE_ARRAY = "all"


def optimize_array():
    """The --optimize-array mode every KLEE run takes ("all", "index" or "value"), or None where
    VP_KLEE_OPTIMIZE_ARRAY is "off"."""
    v = os.environ.get("VP_KLEE_OPTIMIZE_ARRAY", OPTIMIZE_ARRAY)
    if v == "off":
        return None
    if v not in ("all", "index", "value"):
        raise ValueError(f"VP_KLEE_OPTIMIZE_ARRAY={v!r}: all, index, value or off")
    return v


def escalated_time():
    """The escalated budget in seconds (VP_ESCALATE_TIME, 0 turns escalation off)."""
    v = os.environ.get("VP_ESCALATE_TIME")
    return ESCALATED_TIME if v is None or v == "" else int(v)


def base_memory():
    """Every KLEE run's memory cap in MB (VP_MAX_MEMORY)."""
    return int(os.environ.get("VP_MAX_MEMORY") or 3000)


def escalated_memory():
    """The escalated run's memory cap in MB (VP_ESCALATE_MEMORY), never below the base."""
    return max(int(os.environ.get("VP_ESCALATE_MEMORY") or ESCALATED_MEMORY), base_memory())


def stopped_by(facts):
    """The limits that cut a run short: time (KLEE's timer or killed past it), memory (states
    killed or forks skipped at the cap), solver (killed past its limit, or no path finished)."""
    if not facts or facts.get("exploration_completed"):
        return []
    out = ["time"] if facts.get("halted") else []
    if facts.get("mem_capped"):
        out.append("memory")
    if facts.get("killed") or (facts.get("halted") and not facts.get("finished_paths")):
        out.append("solver")
    return out


def escalation(facts, max_time, signal):
    """The budget to rerun a KLEE step at, or None: only a run its time or memory limit stopped
    with exploration unfinished and an undecided outcome, and only to a longer budget."""
    esc = escalated_time()
    if not facts or facts.get("exploration_completed"):
        return None
    if not (facts.get("halted") or facts.get("mem_capped")):
        return None
    if signal not in ESCALATE_SIGNALS or esc <= 0:
        return None
    if esc > max_time:
        return esc
    # a memory-capped run already at the escalated time still gets the raised cap
    capped = (facts.get("budget_used") or {}).get("memory") or base_memory()
    return max_time if facts.get("mem_capped") and escalated_memory() > capped else None


def escalated_search():
    """The searcher an escalated phase-1 derivation runs under, or "" for KLEE's default. Phase 1 is reaching M's
    violation at one line, which a distance-weighted searcher does far better than coverage; phase 2 is
    never given one, because there the explored paths are the measurement.

    VP_P1_SEARCH takes a KLEE searcher name. nurs:md2u weights states by minimum distance to an uncovered
    instruction and is the one written for reaching a named point; this build also offers dfs, bfs, random-path,
    random-state and nurs:covnew/cpicnt/depth/icnt/qc/rp."""
    return (os.environ.get("VP_P1_SEARCH") or "").strip()


def escalated_limits(facts):
    """The escalated run's limits beyond time: the raised memory cap, and STP with a
    per-query limit for a solver-blocked run (run_klee falls back where KLEE has no STP)."""
    lim = {"memory": escalated_memory()}
    if "solver" in stopped_by(facts):
        lim.update(solver="stp", solver_time=ESCALATED_SOLVER_TIME)
    return lim


def budget(max_time, facts):
    """A step's budget record before any escalation: the limits it ran at and what stopped it."""
    used = (facts or {}).get("budget_used") or {"time": max_time, "memory": base_memory(), "solver": "z3"}
    return {"base": max_time, "escalated": None, "verdict_from": max_time,
            "base_limits": used, "base_stopped_by": stopped_by(facts), "verdict_rests_on": used}


def escalated_budget(rec, esc, facts):
    """rec after the escalated run: its limits, what stopped it again, and that the verdict rests on it."""
    # a derive whose KLEE never ran still ran under the escalated limits
    used = (facts or {}).get("budget_used") or {"time": esc, "memory": escalated_memory(), "solver": "z3"}
    rec.update(escalated=esc, verdict_from=esc, escalated_limits=used,
               escalated_stopped_by=stopped_by(facts), verdict_rests_on=used,
               escalated_stopped_at_limit=bool(facts and (facts.get("halted") or facts.get("mem_capped"))))
    return rec


class limits:
    """KLEE_LIMITS for the runs inside the block (an escalated step)."""
    def __init__(self, lim):
        self.lim = lim

    def __enter__(self):
        global KLEE_LIMITS
        self.saved, KLEE_LIMITS = KLEE_LIMITS, self.lim
        return self.lim

    def __exit__(self, *a):
        global KLEE_LIMITS
        KLEE_LIMITS = self.saved


_STP = {}


def stp_available(linked, outdir):
    """(whether this KLEE builds its STP backend, why not): asked once per binary, on this module."""
    if KLEE in _STP:
        return _STP[KLEE]
    probe = outdir + "_stp_probe"
    shutil.rmtree(probe, ignore_errors=True)
    try:
        r = subprocess.run([KLEE, f"--output-dir={probe}", "--solver-backend=stp", "--max-instructions=1", linked],
                           capture_output=True, text=True, errors="replace", timeout=300)
        bad = [ln.split("KLEE: ", 1)[-1] for ln in (r.stderr + r.stdout).splitlines()
               if "STP" in ln or "core solver" in ln]
        _STP[KLEE] = (True, "") if r.returncode == 0 and not bad else \
            (False, "; ".join(bad) or f"KLEE exited {r.returncode} with --solver-backend=stp")
    except (OSError, subprocess.TimeoutExpired) as e:
        _STP[KLEE] = (False, f"the STP probe did not run: {e}")
    return _STP[KLEE]


def klee_limits(linked, outdir, max_time):
    """(KLEE flags for memory and solver, the budget used) under KLEE_LIMITS. Without STP the
    solver stays Z3 with no per-query limit: this build aborts on the query after a timed-out Z3 one."""
    lim = KLEE_LIMITS or {}
    used = {"time": max_time, "memory": int(lim.get("memory") or base_memory()), "solver": "z3"}
    if os.environ.get("VP_SYM_CAP_RUN") or os.environ.get("VP_SINK_BACK_RUN"):
        # a raised backing capacity (cap_escalation) runs with the escalated memory as well
        used["memory"] = max(used["memory"], escalated_memory())
    flags = [f"--max-memory={used['memory']}"]
    if lim.get("search"):
        # only where a caller asked: the escalated phase-1 derivation
        flags.append(f"--search={lim['search']}")
        used["search"] = lim["search"]
    opt = optimize_array()
    if opt:
        flags.append(f"--optimize-array={opt}")
        used["optimize_array"] = opt
    if lim.get("solver") == "stp":
        ok, why = stp_available(linked, outdir)
        if ok:
            used.update(solver="stp", solver_time=lim.get("solver_time"))
            flags += ["--solver-backend=stp"] + ([f"--max-solver-time={lim['solver_time']}s"]
                                                 if lim.get("solver_time") else [])
        else:
            used["solver_note"] = f"STP asked for, not available: {why}"
    return flags, used


def judge_budget(v, facts, max_time):
    """The budget record of a candidate judge: escalated when the run stopped at its limit
    with no verdict (EXPLORATION_PARTIAL feedback); a verdict, even INCOMPLETE, stands."""
    sig = getattr(v, "signal", None)
    esc = escalation(facts, max_time, sig) if sig == "EXPLORATION_PARTIAL" else None
    rec = budget(max_time, facts)
    if esc:
        rec.update(escalated=esc, verdict_from=esc, base_outcome=sig)
    return rec


# The allocation model's last rule (compile_engine), named in a run's reasons where it applied.
ALLOC_RULE = None
_CAP_GLOBAL = {"block": "vp__sym_cap", "target": "vp__sink_back"}


def run_caps():
    """The backing capacities this process runs KLEE with: {"block": B, "target": B or 0}."""
    b = os.environ.get("VP_SYM_CAP_RUN")
    t = os.environ.get("VP_SINK_BACK_RUN")
    return {"block": int(b) if b else (ALLOC_RULE or {}).get("cap", allocmodel.VP_SYM_CAP),
            "target": int(t) if t else 0}


def with_caps(linked, caps):
    """`linked` with the runtime's capacity globals set to `caps` (an escalation), as a new
    module beside it; `linked` itself where nothing differs from the compiled values."""
    env = {"block": os.environ.get("VP_SYM_CAP_RUN"), "target": os.environ.get("VP_SINK_BACK_RUN")}
    want = {g: caps[k] for k, g in _CAP_GLOBAL.items() if env[k] and caps.get(k)}
    if not want or not os.path.exists(linked):
        return linked
    txt = subprocess.run(["llvm-dis-14", linked, "-o", "-"], capture_output=True, text=True,
                         errors="replace", check=True).stdout
    for g, v in want.items():
        txt, k = re.subn(r"^(@%s = (?:dso_local )?global i64 )\d+" % re.escape(g), r"\g<1>%d" % v,
                         txt, flags=re.M)
        if not k:
            raise BuildError(f"the linked module has no {g} to raise")
    out = linked[:-3] + "_cap.bc" if linked.endswith(".bc") else linked + "_cap.bc"
    r = subprocess.run(["llvm-as-14", "-", "-o", out], input=txt, capture_output=True, text=True)
    if r.returncode:
        raise BuildError("raising the backing capacity: " + r.stderr[-400:])
    return out


def cap_escalation(facts, signal, judge=False):
    """The capacities to rerun a KLEE step at, or None: only where paths past a backing capacity
    were lost (vpcap) and the outcome is undecided, and only once (to VP_SYM_CAP_MAX)."""
    lost = (facts or {}).get("cap_lost") or {}
    if not any(lost.values()):
        return None
    if signal not in (("EXPLORATION_PARTIAL",) if judge else ESCALATE_SIGNALS):
        return None
    now, top = run_caps(), allocmodel.VP_SYM_CAP_MAX
    caps = {"block": top if lost.get("block") and now["block"] < top else now["block"],
            "target": top if lost.get("target") and now["target"] < top else now["target"]}
    return caps if caps != now else None


def cap_budget(base, esc):
    """The budget record of the backing capacity: the base, the escalated, the one the outcome rests on."""
    return {"base": base, "escalated": esc, "verdict_from": esc or base}


def _read_ktest(k, facts, notes):
    """The path's objects, or None for a file that is not a readable ktest; that path is lost."""
    try:
        return ktest.read(k)
    except ValueError as e:
        notes["unreadable"] += 1
        facts["reasons"].append(f"{os.path.basename(k)} could not be read "
                                f"({str(e).rsplit(': ', 1)[-1]}), so that path is lost")
        facts["path_loss"] = True
        facts["exploration_completed"] = False
        return None


def inert_mismatched(objs, notes, stem):
    """Counts a path on which only callees without influence got another argument than their record's. The
    recorded result reaches nothing F reads or branches on, so the path is classified as it ran."""
    if any(nm == "vp_mismatch_inert" for nm, _b in objs):
        notes["inert_mismatch"] = notes.get("inert_mismatch", 0) + 1
        notes.setdefault("inert_ktests", []).append(stem)


def replay_mismatched(objs, notes, stem):
    """Whether a replayed call got arguments other than the recorded ones on this path (vp_mismatch, rr_arg_check).
    Its recorded result answers another call, so the environment cannot continue the path: counted, and the path is
    unexplored, its inputs uncounted, as a replayed write past its recorded object is (REPLAY_ARG_MISMATCH)."""
    if not any(nm == "vp_mismatch" for nm, _b in objs):
        return False
    notes["replay_mismatch"] = notes.get("replay_mismatch", 0) + 1
    notes.setdefault("mismatch_ktests", []).append(stem)
    notes["unattributed"] = notes.get("unattributed", 0) + 1
    uk = notes.setdefault("unattributed_kinds", {})
    uk["rrmismatch"] = uk.get("rrmismatch", 0) + 1
    return True


def dynamic_bound(harness_c):
    """Whether the harness bounds the domain at the access (vp_dynamic_bound)."""
    try:
        return "vp_dynamic_bound();" in read_text(harness_c)
    except OSError:
        return False


def _klee_preexec():
    """KLEE's process as the run needs it: the stack as large as allowed, since KLEE frees a
    long update list recursively (a store at a symbolic address into a large object overflows
    the default 8 MiB), then confined where armed (HARNESS_PREEXEC)."""
    import resource
    try:
        hard = resource.getrlimit(resource.RLIMIT_STACK)[1]
        resource.setrlimit(resource.RLIMIT_STACK, (hard, hard))
    except (ValueError, OSError):
        pass
    if HARNESS_PREEXEC is not None:
        HARNESS_PREEXEC()


def run_klee(linked, outdir, max_time=900, fn=None, dynamic=False, same_outside=False):
    """Run and read back. Returns (facts, paths, notes). `fn` is the function under
    test; an error is attributed to a side by its <fn>_vul / <fn>_patched frame.
    `same_outside` (the modules differ only in fn's changed blocks) lets a fault off the
    object that the candidate reached before any changed block be read as both versions'.
    `dynamic` is accepted and ignored: no input is excluded, an access based
    on the target object that leaves it fails the assertion M (attribute_error)."""
    shutil.rmtree(outdir, ignore_errors=True)
    # an escalated backing capacity (cap_escalation) runs on a module with the raised globals
    caps = run_caps()
    linked = with_caps(linked, caps)
    # --write-smt2s gives one file of path constraints per terminated path, which
    # is what the counting pass needs to turn path classes into input counts.
    lim_flags, used = klee_limits(linked, outdir, max_time)
    cmd = [KLEE, f"--output-dir={outdir}", f"--max-time={max_time}s", "--emit-all-errors", *lim_flags,
           # a read at an offset a path's constraints fix is a read at that constant offset
           "--simplify-sym-indices",
           "--write-smt2s", linked]
    # the agent's feedback (klee_feedback.py) reads the halted states off the execution tree
    feedback = os.environ.get("VP_KLEE_FEEDBACK") == "1"
    if feedback:
        cmd.insert(-1, "--write-exec-tree")
    try:
        # Confined where armed (HARNESS_PREEXEC): KLEE interprets the agent's harness, so it
        # runs under the same patch-blind restriction as a native harness binary does.
        r = subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                           timeout=max_time + KLEE_GRACE, preexec_fn=_klee_preexec)
        err, code, killed = r.stderr, r.returncode, False
    except subprocess.TimeoutExpired as e:
        # A solver that hangs never reaches KLEE's own timer; the run is halted by force.
        err = e.stderr if isinstance(e.stderr, str) else (e.stderr or b"").decode(errors="replace")
        code, killed = -9, True
    if feedback:
        import klee_feedback
        klee_feedback.keep_run(outdir, cmd, err, code, killed)
    facts = kleefacts.facts(outdir, err, exit_code=code, killed=killed,
                            sym_caps={"block": caps["block"], "target": caps["target"] or "VP_S"})
    facts["budget_used"] = used
    if facts.get("symalloc") and ALLOC_RULE:
        facts["reasons"].append("allocation model: " + allocmodel.describe(ALLOC_RULE))
    errs = kleefacts.error_paths(outdir)
    sink = sink_span(err)
    cuts = cut_table(err)
    if any(cuts):
        try:
            with open(os.path.join(outdir, "vp_cuts.json"), "w") as fh:
                json.dump({"spans": cuts[0], "lines": sorted(cuts[1]), "wins": cuts[2]}, fh)
        except OSError:
            pass
    paths, notes = [], {"kleeout": outdir, "faulted_p": 0, "faulted_v": 0, "unattributed": 0, "shared_boundary": 0,
                        "unrecorded": 0,
                        "unattributed_kinds": {}, "unreadable": 0, "ret_unobserved": 0, "ret_pointee": {},
                        "from_window": 0, "window_viol": 0, "reentered": 0,
                        "not_called": 0, "kinds": {}, "unsound": False,
                        "obs": set(), "log": err, "pinned": None, "excluded": 0,
                        "capacity": {"paths": 0, "kept": 0, "confirm": [], "aside": [], "candidate_window": 0}}
    # Where the run's only unsound reason is the undo log's capacity, each overflowing path is read by
    # what the overflow leaves measured (capacity_read) instead of voiding the run
    cap_only = capacity_only(unsound_reasons(outdir))
    hvr = {}
    for k in sorted(glob.glob(os.path.join(outdir, "*.ktest"))):
        stem = os.path.basename(k)[:-len(".ktest")]
        if havoc.mode():
            try:
                hvr[stem] = havoc.reads(ktest.read(k))
            except ValueError:
                hvr[stem] = ()
            havoc.count_reads(notes, hvr[stem])
        if stem in errs:
            kind, text = errs[stem]
            notes["kinds"][kind] = notes["kinds"].get(kind, 0) + 1
            # An engine limit is a fault of neither version; facts() counts it as loss.
            if kind == "early" or kind in kleefacts.ENGINE_LIMIT:
                continue
            if kind == "reenter":
                # The composed callee ended the state at a second entry (wrapper.py).
                # Never read as a path of either version; the run is refused.
                notes["reentered"] += 1
                notes["unsound"] = True
                continue
            if kind == "pin":
                # The composed callee ended the state because a byte of the
                # declared input was concrete at the call (wrapper.py). Recorded
                # once, never read as a path of either version.
                if notes["pinned"] is None:
                    notes["pinned"] = _pinned_fact(text)
                continue
            if kind == "vprrdrop":
                # a replayed write past the recorded object it lands in (vp_probes.c vp_replay_dropped): no
                # version's fault, the path is no comparison; named, so the run is refused with that cause
                notes["unattributed"] += 1
                uk = notes["unattributed_kinds"]
                uk["vprrdrop"] = uk.get("vprrdrop", 0) + 1
                continue
            if kind == "ptr" and unrecorded(text, cuts, fn, sink):
                # a read past the replay's recording: unexplored there, no version's fault
                notes["unrecorded"] += 1
                notes["unattributed"] += 1
                uk = notes["unattributed_kinds"]
                uk["unrecorded"] = uk.get("unrecorded", 0) + 1
                continue
            objs = _read_ktest(k, facts, notes)
            if objs is None:
                continue
            if any(nm == "vp_past" for nm, _b in objs):
                notes["past_recording"] = notes.get("past_recording", 0) + 1
            inert_mismatched(objs, notes, stem)
            if replay_mismatched(objs, notes, stem):
                continue
            if kind == "ptr":
                # a near-null dereference off the target object in F or a boundary callee: E is incomplete
                # (envfault.py); the loop blocks on it, a judgment reports it as its own class
                import envfault
                ef = envfault.fault(text, objs, fn, sink, cuts)
                if ef is not None:
                    facts.setdefault("env_null", []).append(dict(ef, ktest=stem))
                    notes["env_incomplete"] = notes.get("env_incomplete", 0) + 1
                    notes.setdefault("env_ktests", []).append(stem)
                    continue
            p, where = attribute_error(text, objs, fn, stem, kind, sink, same_outside, cuts)
            if where == "shared":
                notes["shared_boundary"] += 1
            elif where == "candidate":
                notes["faulted_p"] += 1
            elif where in ("vulnerable", "window"):
                notes["faulted_v"] += 1
                if where == "window":
                    notes["from_window"] += 1
                    if p.viol_p:
                        notes["window_viol"] += 1
                    win = ktest.window(objs)
                    if win["unsound"] and cap_only and not has_unsound_addr(objs):
                        # the candidate's window overflowed and the vulnerable version died after an incomplete
                        # restore: its death is read as capacity_read reads a record
                        how, p = capacity_read({"hit": True, "viol_v": True, "viol_p": win["viol_p"]}, win, stem,
                                               notes)
                        if how == "confirm":
                            p = None
                    else:
                        notes["unsound"] |= win["unsound"]
            else:
                notes["unattributed"] += 1
                uk = notes["unattributed_kinds"]
                uk[kind] = uk.get(kind, 0) + 1
            if p is not None:
                paths.append(p)
            continue
        objs = _read_ktest(k, facts, notes)
        if objs is None:
            continue
        if any(nm == "vp_past" for nm, _b in objs):
            notes["past_recording"] = notes.get("past_recording", 0) + 1
        inert_mismatched(objs, notes, os.path.basename(k).rsplit(".", 1)[0])
        if replay_mismatched(objs, notes, os.path.basename(k).rsplit(".", 1)[0]):
            continue
        rec = ktest.record(objs)
        if rec is None:
            if ktest.window(objs) is not None:
                # The candidate's window closed and the vulnerable version's ended the
                # state before the epilogue, so neither version accounts for it.
                notes["unattributed"] += 1
                continue
            # No record at all: the composed callee was never entered, or the call
            # ended the state. Counted here; what it means depends on the frame.
            notes["not_called"] += 1
            continue
        # An overflow of the undo log is the engine's capacity, not the harness's doing: the path is read
        # by what the overflow leaves measured (capacity_read) and the run is not voided for it
        cap = rec["unsound"] and cap_only and not has_unsound_addr(objs)
        if not cap:
            notes["unsound"] |= rec["unsound"]
        # which address escaped, beside the boolean. The runtime emits it as named objects, the way
        # vp_mismatch is emitted three lines above; without this the agent is told only that
        # something escaped and not what.
        _ua = next((bytes(b) for nm, b in objs if nm == "vp_unsound_addr"), None)
        if _ua:
            _uw = next((bytes(b) for nm, b in objs if nm == "vp_unsound_size"), b"")
            notes.setdefault("unsound_stores", []).append(
                {"addr": int.from_bytes(_ua, "little"),
                 "width": int.from_bytes(_uw, "little") if _uw else None,
                 "ktest": os.path.basename(k).rsplit(".", 1)[0]})
        if rec["ret_eq"] == 2:
            notes["ret_unobserved"] += 1
        path_cov = ""
        for nm, b in objs:
            if nm == "vp_cov":
                path_cov = bytes(b).hex()          # this path's own, beside the OR
                notes["cov"] = bytes(x | y for x, y in
                                     zip(notes.get("cov", bytes(len(b))), b))
            elif nm == "vp_cut":
                if b and b[0] == 255:
                    notes["cut_differ"] = notes.get("cut_differ", 0) + 1
                elif b and b[0]:
                    notes["cut"] = notes.get("cut", 0) + 1
                    notes.setdefault("cut_at", {}).setdefault(b[0] - 1, 0)
                    notes["cut_at"][b[0] - 1] += 1
            elif nm == "vp_retp":
                note_ret_pointee(notes, b)
            elif nm == "vp_dep":
                notes["dep"] = bytes(x | y for x, y in
                                     zip(notes.get("dep", bytes(len(b))), b))
        notes["obs"].add(rec["nobs"])
        if cap:
            how, p = capacity_read(rec, ktest.window(objs), stem, notes, path_cov)
            if p is not None:
                paths.append(p)
            continue
        # The epilogue record exists, so both windows ran and every field below is
        # a measurement.
        paths.append(Path(hit=rec["hit"], viol_v=rec["viol_v"], viol_p=rec["viol_p"],
                          eq=rec["eq"], v_ran=True, ktest=stem, cov=path_cov))
        rr = ktest.ret_record(objs)                    # both returns and hits, read out on a witness
        if rr is not None:
            notes.setdefault("ret", {})[stem] = rr
    if notes["unsound"]:
        notes["unsound_why"] = unsound_reasons(outdir)
        # unsound_detail renders a reason's examples as "input(s) (...)"; unsound_reasons cannot
        # fill them, since warnings.txt holds no address, so fill them from the per-path records
        # the runtime emits
        _st = notes.get("unsound_stores") or []
        if _st:
            _ex = ["0x%x" % s["addr"] + (" +%d" % s["width"] if s.get("width") else "")
                   for s in _st[:4]]
            _w = notes["unsound_why"]
            for _r in list(_w):
                if "registered pre-state" in _r:
                    _w[_r] = (_w[_r][0], _ex)
    if hvr:
        import dataclasses
        paths = [dataclasses.replace(p, hv=hvr.get(p.ktest, ())) for p in paths]
    return facts, paths, notes


_FRAME = re.compile(r'in (\w+?)_(?:vul|patched)\(')
_PIN = re.compile(r'byte (\d+) of the declared input is concrete at the call '
                  r'\((\d+) of (\d+) bytes\)')


def _pinned_fact(text):
    """The wrapper's own words, read back: which byte, how many, out of how many."""
    m = _PIN.search(text)
    if not m:
        return {"byte": -1, "concrete": -1, "of": -1}
    return {"byte": int(m.group(1)), "concrete": int(m.group(2)), "of": int(m.group(3))}


def _guess_fn(text):
    m = _FRAME.search(text)
    return m.group(1) if m else None


# A stack frame line, as KLEE writes it: "\t#000000059 in step(...) at vul.c:5".
_FRAME_FN = re.compile(r'^\s*#\d+\s+in\s+([\w.$]+)\(', re.M)

# The deaths the assertion M accounts for: the gate's own failed assertion (vpm), and KLEE's
# out-of-bound pointer when its address is based on the target object. A program fault (div,
# abort, assert, overflow) or an engine failure (solver, exec, external, user, model)
# measures nothing about M in either version.
BOUND_KINDS = frozenset({"ptr", "vpm"})

_SINK_AT = re.compile(r'^vp_sink_object(_end)?:\s*\(?(?:w\d+\s+)?(\d+)\)?\s*$', re.M)
# the Add may sit under an Xor with a constant below 8 (a byte access such as (line + n) ^ 3)
_ADDRESS = re.compile(r'^\s*address:\s*(?:(?:\(Xor w\d+\s+[0-7]\s+)?\(Add w\d+\s+(\d+)\s|(\d+)\s*$)', re.M)


def sink_span(log):
    """[start, end) of the target object's allocation as the runtime printed it, or None."""
    got = {bool(m.group(1)): int(m.group(2)) for m in _SINK_AT.finditer(log or "")}
    return (got[False], got[True]) if False in got and True in got else None


_CUT_AT = re.compile(r'^vp_(cut|win)(_end|_line)?:\s*\(?(?:w\d+\s+)?(\d+)\)?\s*$', re.M)
_LINE = re.compile(r'^Line: (\d+)', re.M)
# a read this close outside a window copy of the replay (vp_rr_part) is past what was recorded
WINDOW_SLACK = 4096


def cut_table(log):
    """What the harness published in the KLEE log: the cut address ranges (vp_cut / vp_cut_end),
    the source lines of unrecorded call sites (vp_cut_line) and the window copies the replay made
    (vp_win / vp_win_end, [lo, hi) each). Returns (cut spans, lines, window spans)."""
    spans, wins, lines, lo = [], [], set(), {}
    for m in _CUT_AT.finditer(log or ""):
        kind, end, v = m.group(1), m.group(2), int(m.group(3))
        if end == "_line":
            lines.add(v)
        elif end is None:
            lo[kind] = v
        elif lo.get(kind) is not None:
            (spans if kind == "cut" else wins).append((lo.pop(kind), v))
    return sorted(set(spans)), lines, sorted(set(wins))


def saved_cuts(outdir):
    """The cut table run_klee kept beside a KLEE output directory (for the counting passes)."""
    try:
        with open(os.path.join(outdir, "vp_cuts.json")) as fh:
            d = json.load(fh)
        return [tuple(x) for x in d["spans"]], set(d["lines"]), [tuple(x) for x in d.get("wins", [])]
    except (OSError, ValueError, KeyError, TypeError):
        return [], set(), []


def unrecorded(text, table, fn=None, sink=None):
    """Whether a KLEE pointer error is a read past the replay's recording: at a published cut
    address, at the null page on a published unrecorded call line in F, or just outside a window
    copy the replay published (not based on the target object). Such a path is the boundary:
    no version's, never clean."""
    m = _ADDRESS.search(text or "")
    c = int(m.group(1) or m.group(2)) if m else None
    spans, lines, wins = (tuple(table) + ([],))[:3] if table else ([], set(), [])
    if c is None:
        return False
    # The target object first. A published cut span that overlaps the object would otherwise
    # file a real M violation as the boundary.
    if based_on_sink(text, sink):
        return False
    if any(lo <= c < hi for lo, hi in spans):
        return True
    ln = _LINE.search(text or "")
    if c < 4096 and ln and int(ln.group(1)) in lines:
        st = _FRAME_FN.findall(text or "")
        if not fn or (st and st[0] in (fn + "_vul", fn + "_patched")):
            return True
    if based_on_sink(text, sink):
        return False
    return any(lo - WINDOW_SLACK <= c < hi + WINDOW_SLACK and not lo <= c < hi for lo, hi in wins)


def based_on_sink(text, sink):
    """Whether a KLEE pointer error's address is the target object's base plus an offset:
    the constant of the address expression (or the address itself) lies in the allocation."""
    m = _ADDRESS.search(text or "")
    if not m or sink is None:
        return None
    c = int(m.group(1) or m.group(2))
    return sink[0] <= c <= sink[1]


def died_after_mfail(objs, in_v, in_p):
    """The version (0 vulnerable, 1 candidate) whose access failed M on this path before an engine
    error ended it, or None: the dying version (its frame on the stack) where vp_mfail names it;
    with neither version's frame on the stack (a single-version spec run, or a death outside both
    versions), the vulnerable version where vp_mfail names it alone. The one rule the contract's
    derivation and the differential run both read error paths by (attribute_error)."""
    failed = ktest.m_failed(objs)
    if in_v and not in_p:
        return 0 if 0 in failed else None
    if in_p and not in_v:
        return 1 if 1 in failed else None
    if not in_v and not in_p and failed == {0}:
        return 0
    return None


def attribute_error(text, objs, fn, stem, kind, sink=None, same_outside=False, cuts=None):
    """One path that the engine killed before the epilogue: which version it died
    in, and what is known about the candidate on it. `kind` is the .err suffix
    (kleefacts.error_paths); only a memory error is read as a bound violation, any
    other kind is unattributed. Returns (Path or None, where), where is
    "candidate", "vulnerable", "window", "shared" or "unattributed".

    A fault off the object in the candidate's frame, before it ran any changed block
    (no vp_reached object), in modules that differ only there (`same_outside`), is
    "shared": the vulnerable version runs the same code from the same pre-state to the
    same fault (an environment boundary, such as a stub's null return), so the path is
    one where the patch is not reached.

    A death in the candidate's own frame convicts it and clears v_ran, the
    vulnerable version not having run at that point. A death in the vulnerable
    version's frame takes the candidate's viol_p from the window record the
    composed callee wrote, or, where there is none, from the error text.
    """
    if kind == "ptr" and cuts is not None and unrecorded(text, cuts, fn, sink):
        return None, "unrecorded"            # past the replay's recording: the boundary
    if fn is None:
        fn = _guess_fn(text)
    # Ask the frames, so a candidate file named <fn>_patched.c cannot answer for the stack;
    # a record without a stack is matched as text.
    stack = _FRAME_FN.findall(text)
    frames = set(stack)
    if frames:
        in_p = bool(fn) and (fn + "_patched") in frames
        in_v = bool(fn) and (fn + "_vul") in frames
        if in_p and in_v:
            # the vulnerable version run from the hook that ended the candidate's run (a frontier
            # or an added call's error exit) sits above it: the innermost of the two died
            in_v = stack.index(fn + "_vul") < stack.index(fn + "_patched")
            in_p = not in_v
    else:
        in_p = bool(fn) and (fn + "_patched") in text
        in_v = bool(fn) and (fn + "_vul") in text
    # a death after a version's access already failed M is that version's violation, whatever
    # ended the path
    who = died_after_mfail(objs, in_v, in_p)
    earlier = who is not None
    if who == 0 and not in_v:
        in_v = True                     # the single version's (a spec run) or the vulnerable one's
    if kind not in BOUND_KINDS and not earlier:
        return None, "unattributed"
    if kind == "ptr" and based_on_sink(text, sink) is False and not earlier:
        # another object's error: a boundary, the same in both versions where nothing changed ran
        if (same_outside and in_p and not in_v and frames
                and not any(nm == "vp_reached" for nm, _b in objs)):
            return Path(hit=False, viol_v=False, viol_p=False, eq=True, v_ran=True,
                        ktest=stem), "shared"
        return None, "unattributed"
    if in_p and not in_v:
        # The candidate's fault ended the state inside its window, so the
        # vulnerable version never ran here: viol_v and eq are absent, not clean,
        # and this is not a regression.
        return Path(hit=True, viol_v=False, viol_p=True, eq=False,
                    v_ran=False, ktest=stem), "candidate"
    if in_v and not in_p:
        win = ktest.window(objs)
        if win is not None:
            return Path(hit=True, viol_v=True, viol_p=win["viol_p"], eq=False,
                        v_ran=True, ktest=stem), "window"
        # No window record: the vulnerable version died before the effects were
        # compared, so nothing says they agreed.
        return Path(hit=True, viol_v=True, viol_p=False, eq=False, v_ran=True,
                    ktest=stem), "vulnerable"
    return None, "unattributed"


def witness(outdir, stem, N, name=None):
    """The first N bytes of the input object on this path: the engine's, under the
    flag, else the harness's own, "nptr" by convention or the object it made symbolic
    that is at least N bytes.

    The engine's input is "vp_input" where the object the report named is not what the
    function reads, and the sink object itself where it is; either way the bytes sit
    after the leading redzone."""
    objs = ktest.read(os.path.join(outdir, stem + ".ktest"))
    if name is None and sink_mode():
        have = {nm for nm, _ in objs}
        return bytes(ktest.witness(objs, "vp_input" if "vp_input" in have else "vp_sink"))[RZ:RZ + N]
    elif name is None:
        own = [(nm, b) for nm, b in objs if nm not in ktest.RECORD_OBJECTS and not nm.startswith("vp_")]
        names = [nm for nm, _ in own]
        name = ("nptr" if "nptr" in names else
                next((nm for nm, b in own if len(b) >= N), names[0] if names else "nptr"))
    return bytes(ktest.witness(objs, name))[:N]


def unexplained_detail(outdir, stem, N, notes=None, names=None):
    """What the witness of an unexplained difference carries, for the MEASUREMENT_INCONSISTENT detail: the
    input, both versions' returns and which version ran a changed block (vp_ret), the record's comparison bits,
    and the havoc values read, by callee key and reader. `names` are the havoc keys' callee names where known."""
    try:
        objs = ktest.read(os.path.join(outdir, stem + ".ktest"))
    except (OSError, ValueError):
        return ""
    parts = []
    try:
        inp = witness(outdir, stem, N)
        parts.append(f"input {inp.hex()} ({len(inp)} byte(s))")
    except Exception:                                   # a witness the run cannot name is no reason to stop
        pass
    rec, rr = ktest.record(objs), ktest.ret_record(objs)
    if rr is None:
        parts.append("the two returns were not recorded by this run (an earlier tool version)")
    else:
        if rr["have"]:
            parts.append(f"the vulnerable version returned 0x{rr['ret_v']:x} and the candidate 0x{rr['ret_p']:x} "
                         f"({rr['width']}-byte return)")
        ran = ("both versions" if rr["hit_v"] and rr["hit_p"] else "the vulnerable version only" if rr["hit_v"]
               else "the candidate only" if rr["hit_p"] else "neither version")
        parts.append(f"a changed block ran in {ran}")
    if rec is not None:
        parts.append(f"return {'equal' if rec['ret_eq'] == 1 else 'not comparable' if rec['ret_eq'] == 2 else 'differs'}, "
                     f"memory effects {'agree' if rec['mem_eq'] else 'differ'}")
    reads = havoc.reads(objs)
    vals = [(nm, bytes(b).hex()) for nm, b in objs if nm.startswith(ktest.HAVOC_PREFIX)]
    if reads or vals:
        who = {}
        for v, _f, k in reads:
            who.setdefault(k, set()).add({1: "the vulnerable version", 2: "the candidate"}.get(v, "the setup"))
        def name(k):
            return names[k] if names and k < len(names) else f"callee {k}"
        readers = "; ".join(f"{name(k)} read by {' and '.join(sorted(w))}" for k, w in sorted(who.items()))
        parts.append("havoc values " + (", ".join(f"{nm} = {hx}" for nm, hx in vals[:6]) or "none kept")
                     + (f" ({readers})" if readers else ""))
    return (f"; witness {stem}: " + ", ".join(parts)) if parts else ""


# The undo log's reasons that are the engine's own capacity, not the harness's doing. The signal's text
# already says a harness change cannot reach them, so they are routed away from the agent.
CAPACITY_REASONS = frozenset({"undo log overflow", "tracked-object table full", "frame-local table full",
                             "observation table full", "call log overflow", "ephemeral set overflow",
                             "deferred-free overflow"})

# The one capacity reason read path by path. The log records a pre-state store so the restore between the two
# windows can undo it and the effects comparison can read it; past its capacity (VP_LOG_CAP) a path's later stores
# go unlogged, which voids the restore after the candidate's window and the effects comparison, and nothing else:
# M's own checks and the candidate's run on a pristine state are what they were. So a path that overflowed keeps
# the candidate's own violation (its window ran first, on the registered pre-state), keeps the vulnerable
# version's violation where the candidate's window closed with the log intact (the restore was complete), has it
# confirmed natively where that window overflowed (capacity.confirm), and is set aside otherwise: in neither V nor
# R, its own cell (count.CAP).
OVERFLOW_REASON = "undo log overflow"
LOG_CAP = 2048     # the entries the undo log holds under the engine (the -DVP_LOG_CAP of the runtime build)
FRAME_CAP = 16384  # the distinct frame-local ranges one window may register (the -DVP_FRAME_CAP of that build)
# What each capacity reason's table is and holds, for the detail; a reason not listed keeps the general text.
CAPACITY_TABLES = {
    "undo log overflow": lambda: (f"the undo log holds {LOG_CAP} entries (VP_LOG_CAP): F writes to more pre-state "
                                  f"locations in one window than that (a byte loop over a large tracked object, for one)"),
    "frame-local table full": lambda: (f"the frame-local table holds {FRAME_CAP} distinct ranges (VP_FRAME_CAP): the "
                                       f"code run inside one window made more distinct local objects than that"),
}


def capacity_only(reasons):
    """Whether the run's unsound reasons (unsound_reasons) are the undo log's capacity and nothing else."""
    return bool(reasons) and set(reasons) == {OVERFLOW_REASON}


def has_unsound_addr(objs):
    """Whether the path names an escaping store (a harness fact, never the engine's capacity)."""
    return any(nm == "vp_unsound_addr" for nm, _b in objs)


def capacity_read(rec, win, stem, notes, cov=""):
    """One overflowing path by what the overflow leaves measured: ("keep", Path), ("confirm", None) where the
    vulnerable version's violation needs its native replay on the witness, ("aside", None) where nothing the
    verdict rests on was measured. `win` is the candidate's window record (None where it never closed)."""
    cap = notes["capacity"]
    cap["paths"] += 1
    cand_win = bool(win and win["unsound"])        # the overflow came in the candidate's window: no restore
    cap["candidate_window"] += cand_win
    if rec["viol_p"]:
        cap["kept"] += 1
        return "keep", Path(hit=bool(rec["hit"]), viol_v=bool(rec["viol_v"]) and not cand_win, viol_p=True,
                            eq=False, v_ran=not cand_win, ktest=stem, cov=cov)
    if rec["viol_v"] and not cand_win:
        cap["kept"] += 1
        return "keep", Path(hit=bool(rec["hit"]), viol_v=True, viol_p=False, eq=False, v_ran=True, ktest=stem,
                            cov=cov)
    if rec["viol_v"] and rec["hit"]:
        cap["confirm"].append({"ktest": stem, "cov": cov})
        return "confirm", None
    cap["aside"].append(stem)
    return "aside", None


# The capacity reasons that only the restore between the two runs reads. The specification run is the
# vulnerable program alone (build_spec), so no pre-state is restored there and such a limit decides
# nothing the contract rests on: neither a violation of M, nor the native replay, nor the gate.
RESTORE_ONLY_REASONS = frozenset({"undo log overflow"})


def unsound_reasons(outdir):
    """{reason: (paths, [])}: the undo log's reasons for its unsound paths, which the runtime gives KLEE as a
    warning under the engine (warnings.txt: "KLEE: WARNING: vp__mark_unsound_at: <reason>"). KLEE prefixes
    the warning with the emitting function's name, so the pattern tolerates the suffix."""
    out = {}
    try:
        with open(os.path.join(outdir, "warnings.txt"), errors="replace") as fh:
            for ln in fh:
                m = re.search(r"vp__mark_unsound\w*: (.+?)\s*$", ln)
                if m:
                    k, ex = out.get(m.group(1), (0, []))
                    out[m.group(1)] = (k + 1, ex)
    except OSError:
        pass
    return out


def unsound_detail(notes):
    """HARNESS_UNSOUND's detail, with the runtime's reasons and their first inputs where the run names them."""
    s = "the runtime could not restore the pre-state"
    why = notes.get("unsound_why") or {}
    if why:
        s += ": " + "; ".join(f"{r} on {k} " + (f"input(s) ({', '.join(ex)})" if ex else "path(s)")
                              for r, (k, ex) in sorted(why.items()))
    if any(r in CAPACITY_REASONS for r in why):
        named = [CAPACITY_TABLES[r]() for r in sorted(why) if r in CAPACITY_TABLES]
        s += ("; this is an engine capacity limit, which no harness change reaches: "
              + ("; ".join(named) if named else "F writes to more pre-state locations in one window than the table "
                 "holds (a byte loop over a large tracked object, for one)"))
    return s


def note_ret_pointee(notes, b):
    """How the wrapper decided a returned pointer the pairing did not cover (vp_retp: 1 the pointees the same,
    2 differing, 3 NULL beside a known block, 4 memory the run does not know); 0 is no such decision on the path."""
    if b and b[0]:
        rp = notes.setdefault("ret_pointee", {})
        rp[b[0]] = rp.get(b[0], 0) + 1


def ret_unobserved_detail(notes):
    """The RETURN_NOT_OBSERVED detail, with the paths the pointee comparison did decide beside it."""
    rp = notes.get("ret_pointee") or {}
    seen = rp.get(1, 0) + rp.get(2, 0)
    return (f"on {notes['ret_unobserved']} path(s) the two versions return different pointers, at least one into "
            f"memory the run does not know (neither window's block, registered pre-state nor a module global)"
            + (f"; on {seen} other path(s) their pointees were compared: {rp.get(1, 0)} the same, "
               f"{rp.get(2, 0)} differing" if seen else ""))


def blocking_signals(info, notes, violation_lost):
    """Every reason this run cannot be read as a comparison of the two versions,
    candidate-attributable ones first."""
    blocked = []
    if info["calls_added"]:
        why = "; ".join(f"{n}: {w}" for n, w in (info.get("added_calls") or {}).get("unmodelled") or [])
        blocked.append(("CALL_NOT_OBSERVED",
                        f"the candidate calls {', '.join(info['calls_added'])}, which "
                        f"the vulnerable version does not"
                        + (f" (not modelled: {why})" if why else "")))
    if info.get("callback_mismatch"):
        blocked.append(("CALL_NOT_OBSERVED",
                        f"the candidate calls a harness callback a different number of "
                        f"times than the vulnerable version: {info['callback_mismatch']}"))
    if info["escapes_c"]:
        blocked.append(("SINK_ESCAPES_ANALYSIS",
                        (f"control leaves what the access check can see in the candidate "
                         if sink_mode() else
                         f"the sink pointer escapes the bound analysis in the candidate ")
                        + f"({info['escapes_c'][0][0]})"))
    if notes.get("pinned"):
        pf = notes["pinned"]
        blocked.append(("INPUT_PINNED",
                        f"byte {pf['byte']} of the declared input is concrete at the call "
                        f"({pf['concrete']} of {pf['of']} bytes)"))
    if violation_lost and not notes.get("unattributed"):   # an uncounted path may hold it
        blocked.append(("VIOLATION_LOST", "the contract recorded a violation; this run did "
                                       "not reproduce it"))
    drop = (notes.get("unattributed_kinds") or {}).get("vprrdrop", 0)
    if drop:
        # the named cause first: a replayed call's recorded write past the recorded object it lands in
        blocked.append(("REPLAY_WRITE_PAST_RECORD", f"on {drop} path(s) a replayed call's recorded write "
                        f"extends past the recorded object it lands in, so it is neither applied nor skipped"))
    mm = (notes.get("unattributed_kinds") or {}).get("rrmismatch", 0)
    if mm:
        blocked.append(("REPLAY_ARG_MISMATCH", f"on {mm} path(s) a replayed call got arguments other than the ones "
                        f"its result was recorded with, so the environment cannot continue them: unexplored"))
    if notes["unattributed"]:
        kinds = ", ".join(f"{k} {n}" for k, n in sorted(notes.get("unattributed_kinds", {}).items()))
        blocked.append(("PATHS_UNATTRIBUTED",
                        f"{notes['unattributed']} path(s) ended in a way neither "
                        f"version accounts for" + (f" ({kinds})" if kinds else "")))
    if notes.get("ret_unobserved"):
        blocked.append(("RETURN_NOT_OBSERVED", ret_unobserved_detail(notes)))
    if notes["unsound"]:
        blocked.append(("HARNESS_UNSOUND", unsound_detail(notes)))
    return blocked
