#!/usr/bin/env python3
"""phase1_tools.py -- the engine's instruments, offered to the agent as tools.

Served to the claude CLI over MCP on stdio, beside src_tools.py's read/grep/glob, so
contract synthesis is a loop the agent drives rather than a submission it makes blind.

    python3 phase1_tools.py <target name> <work root> [budget seconds] [view directory]

Five tools, each the same code a round runs, so what the agent sees is what the engine
will see:

  build     compile the harness and closure, and run the declaration probe (catches
            vp_input called before vp_sink_object).
  slice     the backward dataflow of the reported access: its base, what drives its
            index, the guards on it, what is read through it.
  validate  the concrete oracle: search the declared domain natively, under a guard
            page, for an input that faults at the line the report names.
  explore   the symbolic run: how many paths, how much of the function was reached,
            how many paths violated the bound, where states died and why, and any
            error inside the harness itself with its file and line.
  inspect   the last symbolic run's output, grepped: .err files, messages, warnings
            and per-line coverage.

Two boundaries hold by construction rather than by care.

The candidate is out of reach. Every tool compiles `target.vulnerable` and nothing else,
and against a candidate-free view of the target directory (the `view directory`, from
blind.build_view): the module and its headers, no candidate, no patch, no patched source.
So the only `-I` directory holding the target's own files carries nothing but the module,
no `#include` of the agent's harness resolves to a candidate, and a compiler error names
the view, not the real directory. On top of that each build's own include record is read
(blind.compile_leak) and a harness or closure that pulls a candidate in by an absolute
path, a macro-built include, a symlink, ../ traversal, an .incbin or a named file is
refused before the compiler's output could carry it back. A contract can never be fitted
to the patch it will later judge; phase 1 sees the vulnerable program and the crash
report, which is all it is entitled to.

The verdict stays the engine's. These report what they measured; admission is decided by
the round that follows, so an agent cannot talk itself into a contract.

A budget bounds the lot. `explore` can spend 900 seconds a call, so without one an
agent could cost more in tool calls than a whole round's budget.
"""
import collections, glob, json, os, re, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common"))
sys.path.insert(0, os.path.join(SRC, "contract_synthesis"))

def mismatches(path, harness_text):
    """{input line number: [text]} from the native replay's VP_RR_MM_OUT file: the replayed calls that got an argument
    other than the one their result was recorded with, so that result is not one any run gives them."""
    import re as _re
    m = _re.search(r'vp_rr_names\[\]\s*=\s*"([^"]*)"', harness_text or "")
    names = m.group(1).split(",") if m else []
    out = {}
    try:
        lines = open(path).read().split("\n")
    except OSError:
        return out
    for ln in lines:
        p = ln.split()
        if len(p) != 6 or not all(x.isdigit() for x in p):
            continue
        no, c, k, s, got, rec = (int(x) for x in p)
        nm = names[c] if c < len(names) else f"callee {c}"
        out.setdefault(no, []).append(f"REPLAY MISMATCH: call {s} of {nm} got argument {k} = {got} (0x{got:x}), but its "
                                      f"recorded result was for {rec} (0x{rec:x}); the result it was handed is not one "
                                      f"any run gives that call")
    return out


TOOLS = [
    {"name": "build",
     "description": "Compile a harness and closure against the vulnerable module and run the "
                    "declaration probe. Returns 'ok' or the compiler's own errors, and names any "
                    "declaration mistake such as calling vp_input before vp_sink_object. Cheap; "
                    "use it on every draft before anything else.",
     "inputSchema": {"type": "object",
                     "properties": {"harness": {"type": "string", "description": "the whole harness.c"},
                                    "closure": {"type": "string", "description": "the whole closure.h, empty if none is needed"}},
                     "required": ["harness"]}},
    {"name": "slice",
     "description": "The backward dataflow of an access: the base it is taken from, what drives its "
                    "index, the guards on it, and what is read through it. Use it to learn what the "
                    "harness must vary before writing one.",
     "inputSchema": {"type": "object",
                     "properties": {"line": {"type": "integer", "description": "a line of the function, default the reported one"},
                                    "write": {"type": "boolean", "description": "true for a reported write, default false"}},
                     "required": []}},
    {"name": "validate",
     "description": "Run the harness natively over the declared domain under a guard page and look "
                    "for an input that faults at the line the crash report names. Returns whether one "
                    "was found, where it faulted otherwise, and how many checked accesses landed on "
                    "the engine's object. This is the check a contract must pass.",
     "inputSchema": {"type": "object",
                     "properties": {"harness": {"type": "string"}, "closure": {"type": "string"}},
                     "required": ["harness"]}},
    {"name": "explore",
     "description": "Run the symbolic engine on the harness. Reports how many paths terminated, "
                    "how many blocks of the function were reached, how many paths violated the "
                    "declared bound, where states died and why, any error inside your own harness "
                    "with its file and line, and the directory KLEE wrote its full output to. "
                    "Expensive: prefer build and validate first, and use inspect to investigate "
                    "what this reports rather than guessing.",
     "inputSchema": {"type": "object",
                     "properties": {"harness": {"type": "string"}, "closure": {"type": "string"},
                                    "max_time": {"type": "integer", "description": "seconds, capped by the budget"}},
                     "required": ["harness"]}},
    {"name": "inspect",
     "description": "Grep the last symbolic run's own output, which is where the reason a harness "
                    "failed actually lives. kind=err searches the per-state error files, which name "
                    "the line each state died at; messages and warnings are KLEE's own logs, and "
                    "warnings names externals it could not model; istats holds per-line coverage. "
                    "Free: it reads files the run already wrote.",
     "inputSchema": {"type": "object",
                     "properties": {"pattern": {"type": "string", "description": "a regular expression"},
                                    "kind": {"type": "string",
                                             "description": "err (default), messages, warnings or istats"},
                                    "limit": {"type": "integer", "description": "matches to return, default 40"}},
                     "required": ["pattern"]}},
]


# Offered under the loop, in both phases: a defect the agent suspects in the tool itself, recorded for the maintainers.
DEFECT_TOOL = {"name": "report_tool_defect",
               "description": "Record a defect you suspect in the tool itself: a check that refuses what its own "
                              "rules allow, two checks that contradict each other, a count, a runtime record or a "
                              "message that is wrong. Give what you saw and the evidence (the check's words, the file "
                              "and line, the input). It goes to the tool's maintainers and nothing in this run acts on "
                              "it: do not work around a check you believe is wrong; report it, and keep to what the "
                              "checks allow.",
               "inputSchema": {"type": "object",
                               "properties": {"what": {"type": "string"}, "evidence": {"type": "string"}},
                               "required": ["what", "evidence"]}}


# The contract synthesis loop's own KLEE run (loop.py, VP_L_LOOP=1), offered only there.
KLEE_TOOL = {"name": "klee",
             "description": "Run KLEE on a harness and get the report the loop gives between rounds: the run, the "
                            "solver time by line, where states halted, large symbolic arrays, the violations of M "
                            "with their inputs, and the coverage of the slice and of each patch's impacted lines. "
                            "Each call is bounded in time, and all calls share the round's tool budget.",
             "inputSchema": {"type": "object",
                             "properties": {"harness": {"type": "string"}, "closure": {"type": "string"},
                                            "max_time": {"type": "integer", "description": "seconds, capped"},
                                            "bound_t": {"type": "integer",
                                                        "description": "the bound value to explore at, where the "
                                                                       "harness bounds a size"}},
                             "required": ["harness"]}}


# The stub plan's evidence (calleefx.py), offered under the loop beside klee.
EVIDENCE_TOOLS = [
    {"name": "callee_effects",
     "description": "Static evidence about a callee F calls: from its definition in the program's tree, the values "
                    "its returns can take (integer constants, 0/1 for a comparison, and any return the source cannot "
                    "place), the locations it writes through its parameters and globals or passes on to calls; and, "
                    "by forward slice in F, whether its return or the locals it writes reach the reported access, a "
                    "branch, a changed region or an observable (its influence). Use it before planning a stub.",
     "inputSchema": {"type": "object", "properties": {"callee": {"type": "string"}}, "required": ["callee"]}},
    {"name": "recorded_calls",
     "description": "The calls a run recorded: from the PoC run's capture, and from each candidate's own run where it "
                    "was captured, with return values and the bytes written through arguments. Omit callee for all.",
     "inputSchema": {"type": "object", "properties": {"callee": {"type": "string"}}, "required": []}},
    {"name": "run_harness",
     "description": "Run a harness natively (the program's own build, under the guard page and M's compiled-in "
                    "check) on the inputs you give (hex, at most 16) and get, per input, whether M's bound fired, "
                    "whether it faulted and at which line of the function, and whether it was outside the domain.",
     "inputSchema": {"type": "object",
                     "properties": {"harness": {"type": "string"}, "closure": {"type": "string"},
                                    "inputs": {"type": "array", "items": {"type": "string"}}},
                     "required": ["harness", "inputs"]}},
    {"name": "check_harness",
     "description": "Run the loop's own admission checks on a draft before you submit it: the build; C1-C3 with "
                    "the stub plan and the domain lock; the symbolic run (V at the reported access, coverage of the "
                    "slice and the changed lines, their branch outcomes, null-pointer paths); and the PoC natively. "
                    "Returns the feedback the loop would give. Call it as often as you need; submit when it passes "
                    "or when the budget warning comes. The loop's check after you submit stays authoritative.",
     "inputSchema": {"type": "object",
                     "properties": {"harness": {"type": "string"}, "closure": {"type": "string"},
                                    "max_time": {"type": "integer", "description": "seconds for the symbolic run"}},
                     "required": ["harness"]}},
    {"name": "read_source",
     "description": "The program's own source, as the vulnerable version's tree has it: the definition of a "
                    "function (name), or the lines around a file:line (at). Before you bound a symbolic value, read "
                    "the code that bounds it here and cite it as file:line: a callee's code for a replayed call's "
                    "result (VP_STUB_PLAN constraint=source <file:line>, ...; bound=<output> <relation>), the call "
                    "sites for one of F's parameters (VP_RANGE_PLAN, see callers), the code that relates two input "
                    "locations (VP_RANGE_PLAN <fieldA>, <fieldB> (input bytes K-L, P-Q): assume=...; "
                    "source=<file:line>, ...). The checks verify the citation.",
     "inputSchema": {"type": "object",
                     "properties": {"name": {"type": "string", "description": "a function to show"},
                                    "at": {"type": "string", "description": "file:line to show around"},
                                    "lines": {"type": "integer", "description": "how many lines, default 40"}},
                     "required": []}},
    {"name": "callers",
     "description": "Every call of a function in the program's tree, with file:line and its arguments as written "
                    "(definitions and declarations left out). A VP_RANGE_PLAN entry for one of F's parameters, "
                    "`<name> (argument K): values={...} | [lo, hi]; callers=<file:line>, ...`, must cite all of them; "
                    "a literal argument is checked against the values, a variable one is recorded as cited.",
     "inputSchema": {"type": "object", "properties": {"function": {"type": "string"}}, "required": ["function"]}},
    {"name": "run_program",
     "description": "The real program, the task's own build under ASan, as the PoC ran on it: show_poc=true returns "
                    "the PoC file (text and hex); inputs (hex, at most 4) runs the program on each file you write and "
                    "returns whether it crashed, the sanitizer's error and frames, whether the crash is the reported "
                    "one in F, the exit status and the output's tail. Use it to gather facts (what the program does on "
                    "an input near the PoC) and to validate concretely: a harness state, witness or constraint stands "
                    "only where an input of the real program can reach it. On the candidate side, version=candidate "
                    "runs this candidate's program. The first call for a version may take minutes (a build).",
     "inputSchema": {"type": "object",
                     "properties": {"show_poc": {"type": "boolean"},
                                    "inputs": {"type": "array", "items": {"type": "string"}},
                                    "version": {"type": "string", "description": "vul (default) or candidate"}},
                     "required": []}},
    {"name": "run_callee",
     "description": "Run a callee's own code natively in the program's build, from the state your harness restores. "
                    "Write a harness whose vp_harness_call calls the callee as F would (any arguments over the restored "
                    "state; a few variations are fine) and passes results to vp_obs_ret(long long r) and "
                    "vp_obs_bytes(const char *name, const void *p, unsigned long n); do not stub the callee. Returns "
                    "the observed returns and bytes for each input (hex, at most five, default the PoC). The "
                    "observations are kept and may be cited in a stub plan as constraint=observed.",
     "inputSchema": {"type": "object",
                     "properties": {"callee": {"type": "string"}, "harness": {"type": "string"},
                                    "closure": {"type": "string"},
                                    "inputs": {"type": "array", "items": {"type": "string"}}},
                     "required": ["callee", "harness"]}},
]


# The candidate side's edit only (own_edit.py, VP_L_PHASE=own), whose agent has seen the patches.
REACH_TOOL = {"name": "reach",
              "description": "Run the symbolic engine on a trial harness against one candidate's own F (not the "
                             "vulnerable one) and report, for the lines you give, whether the run covered each and "
                             "which outcomes of a branch on it were taken. Make the locations you suspect block the "
                             "change symbolic in the trial (klee_make_symbolic, klee_assume) to see which values reach "
                             "it; the trial is never submitted, state the widening in VP_REACH_PLAN.",
              "inputSchema": {"type": "object",
                              "properties": {"harness": {"type": "string"}, "closure": {"type": "string"},
                                             "candidate": {"type": "string", "description": "the candidate's name"},
                                             "lines": {"type": "array", "items": {"type": "integer"}},
                                             "max_time": {"type": "integer", "description": "seconds, capped"}},
                              "required": ["harness", "candidate", "lines"]}}


# The domain agent's (contract synthesis only): the gate on a plan, and which bytes of a region decide M.
DOMAIN_TOOLS = [
    {"name": "check_domain",
     "description": "The domain gate on an input plan, the one the tool runs on the plan you answer with: D1 each "
                    "location is a carved byte (not a pointer or code word, not read-only), one per input byte; D2 "
                    "each, varied alone, changes M's outcome or how far the checked accesses reach; D3 the PoC's own "
                    "values there fail M natively; D5 some input fails M and some returns cleanly. A location is "
                    "{region, off}, {arg, byte} (an integer parameter of F) or {ret, byte} (a recorded call's first "
                    "return). The locations are varied alone and together. Returns PASS or FAIL with the probe.",
     "inputSchema": {"type": "object",
                     "properties": {"locations": {"type": "array", "items": {
                         "type": "object", "properties": {"region": {"type": ["integer", "string"]},
                                                          "off": {"type": "integer"},
                                                          "arg": {"type": "integer"},
                                                          "ret": {"type": "string"},
                                                          "byte": {"type": "integer"}}}}},
                     "required": ["locations"]}},
    {"name": "run_widening",
     "description": "Run the tool's path widening from the PoC run on an update you give: the variables it releases, "
                    "in order (each a list of locations: {region, off}, {arg, byte} or {ret, byte}, with an optional "
                    "range [lo, hi] over its bytes read as an unsigned value, the low byte first), and optionally a "
                    "whole closure.h for the harness to run with. Leave out variables to widen the slice's own. "
                    "Returns the widening's trace: each step's run (how many paths violate and keep M, whether it "
                    "finished, the locations in the violating paths' constraints, how the other paths ended) and the "
                    "resulting domain or why it stopped.",
     "inputSchema": {"type": "object",
                     "properties": {"variables": {"type": "array", "items": {"type": "object", "properties": {
                                        "locations": {"type": "array", "items": {"type": "object"}},
                                        "range": {"type": "array", "items": {"type": "integer"}}}}},
                                    "closure": {"type": "string"},
                                    "max_time": {"type": "integer", "description": "seconds a run, capped"}}}},
    {"name": "relax_run",
     "description": "Run the harness of the relaxation in a state you choose: `free` is the marked locations you "
                    "make symbolic, by their number in the list the prompt gives, and `assumes` are constraints as "
                    "C expressions over vp_in[k] with k that same number. Every marked location you do not free is "
                    "held at its PoC value, so freeing nothing gives the PoC's own path. Returns how many paths "
                    "fail M and how many keep it, whether the exploration finished, the locations in the violating "
                    "paths' constraints, a witness input, and how the other paths ended. Negate a constraint with "
                    "!(...) to see for yourself what it would exclude.",
     "inputSchema": {"type": "object",
                     "properties": {"free": {"type": "array", "items": {"type": "integer"}},
                                    "assumes": {"type": "array", "items": {"type": "string"}},
                                    "closure": {"type": "string"},
                                    "max_time": {"type": "integer", "description": "seconds, capped"}},
                     "required": ["free"]}},
    {"name": "sensitivity",
     "description": "Which bytes of one carved region (or replayed block) decide M: each byte varied alone over "
                    "fixed values, every other byte at the PoC run's, natively through a harness whose input is "
                    "exactly those bytes. Per byte: how many values fail M, return cleanly or fault off the object, "
                    "and on how many the checked accesses' reach changes. At most 256 bytes a call (offsets, or "
                    "start and count); pointer and code words are skipped.",
     "inputSchema": {"type": "object",
                     "properties": {"region": {"type": ["integer", "string"]},
                                    "offsets": {"type": "array", "items": {"type": "integer"}},
                                    "start": {"type": "integer"}, "count": {"type": "integer"}},
                     "required": ["region"]}},
]


def loop_on():
    return os.environ.get("VP_L_LOOP") == "1"


def own_phase():
    return os.environ.get("VP_L_PHASE") == "own"


def tools_list():
    """The tools offered: the five instruments, and klee under the loop; reach on the candidate side."""
    return (TOOLS + ([DEFECT_TOOL, KLEE_TOOL] + EVIDENCE_TOOLS if loop_on() else [])
            + ([REACH_TOOL] if own_phase() else [])
            + (DOMAIN_TOOLS if loop_on() and not own_phase() else []))


class Instruments:
    """The engine's own calls, each in its own scratch directory under the work root."""

    def __init__(self, target_name, work_root, budget=1800, view=None):
        import targetspec
        import blind, engine
        t = targetspec.TARGETS[target_name]
        # `view` is blind.build_view's candidate-free copy: the instruments compile the module
        # from it, so their include path and their errors reach nothing else. The candidate set
        # for the leak check is read from the real directory, which `t` still names.
        self.target = blind.view_target(t, view) if view else t
        self.arts = blind.Artifacts(t)
        # validate and explore run the agent's harness (natively and under KLEE); confine every
        # such run so no candidate path is readable where it runs, as the round loop does. Raised
        # here where the kernel has no Landlock, so the instruments never run a harness unguarded.
        engine.HARNESS_PREEXEC = blind.runtime_confiner(t, keep=work_root)
        self.root = work_root
        self.real_target = t
        self.budget = budget
        self.deadline = time.time() + budget
        self.calls = 0
        os.makedirs(self.root, exist_ok=True)

    # -- helpers ---------------------------------------------------------------
    def _left(self):
        return max(0, int(self.deadline - time.time()))

    def _spend(self, want):
        left = self._left()
        if left <= 0:
            raise RuntimeError("the tool budget for this task is spent; submit the best "
                               "harness you have rather than measuring further")
        return min(want, left)

    def _scratch(self, kind):
        """A fresh directory per call, numbered past any already there, since the server restarts per agent call."""
        self.calls += 1
        n = self.calls + len([d for d in os.listdir(self.root)
                              if d.startswith(kind)]) if os.path.isdir(self.root) else self.calls
        while os.path.exists(os.path.join(self.root, f"{kind}{n}")):
            n += 1
        d = os.path.join(self.root, f"{kind}{n}")
        os.makedirs(d, exist_ok=True)
        return d

    def _in_force(self, d, closure):
        """The agent's closure where the module includes it from, the target's closure.h (synthesize.place_closure)."""
        if closure:
            import synthesize
            synthesize.place_closure(self.target, d, closure)

    def _place(self, d, harness, closure, build=True):
        """Write the agent's two files where the engine expects to find them; the draft's recorded data the loop's
        prompt showed by markers (VP_L_ELIDED) is put back first. For a build the closure is put in force too."""
        hp = os.path.join(d, "harness.c")
        if os.environ.get("VP_L_ELIDED") and "vp_elided" in (harness or ""):
            try:
                import loop
                with open(os.environ["VP_L_ELIDED"]) as fh:
                    harness = loop.restore(harness, json.load(fh))
            except (OSError, ValueError, ImportError):
                pass
        with open(hp, "w") as fh:
            fh.write(harness)
        with open(os.path.join(d, "closure.h"), "w") as fh:
            fh.write(closure or "/* closure.h */\n")
        if build and closure:
            self._in_force(d, closure)
        return hp

    def _leak(self, harness, closure):
        """Whether the harness or closure would pull a candidate or a patch into a build,
        by each build's own include record (blind.compile_leak), or None. Read before any
        compile, so no candidate reaches the agent through a compiler error or a run-time
        read; the files are written to a scratch of their own and preprocessed there."""
        import blind, engine
        import vp_layout as L
        d = self._scratch("blind")
        hp = self._place(d, harness, closure, build=False)
        try:
            n = self._n()
        except SystemExit:
            n = 1
        sink = [f"-D{x}" for x in engine.sink_defines(self.target, n, hp)] if engine.sink_mode() else []
        flags = ([f"-DVP_N={n}", "-DVP_UNDER_KLEE", *sink, f"-I{L.CONTRACT_SYNTHESIS}",
                  f"-I{engine.KINC}", *self.target.cflags, f"-I{engine.RT}"])
        return blind.compile_leak(self.arts, [hp, self.target.path(self.target.vulnerable)],
                                  [("harness.c", harness), ("closure.h", closure or "")], flags, d)

    def _n(self):
        import vp_layout as L
        if loop_on() and os.environ.get("VP_L_N"):
            return int(os.environ["VP_L_N"])       # the loop's input length
        try:
            return L.input_bytes_on_disk(self.target.name, True)
        except SystemExit as e:
            # no contract on disk yet (synthesis is deriving the first one): the loop's length, else the PoC's; a
            # SystemExit here would end the agent's MCP server
            if os.environ.get("VP_L_N"):
                return int(os.environ["VP_L_N"])
            poc = getattr(self.target, "poc", None)
            if poc:
                return len(poc)
            raise RuntimeError(str(e))

    # -- the tools -------------------------------------------------------------
    def build(self, harness, closure=""):
        import engine
        import contract as C
        d = self._scratch("build")
        hp = self._place(d, harness, closure)
        n = self._n()
        try:
            engine.check_harness(self.target, d, hp, (f"VP_N={n}", *engine.sink_defines(self.target, n, hp)))
            sink = C.declared_span(self.target, hp, n, d)
        except engine.BuildError as e:
            # Caught here too: declared_span's own build and probe can fail, and the raw
            # compiler text (with its paths) must not reach the agent as a server error.
            return f"does not build:\n{str(e)[:3000]}"
        if sink.get("decl_err"):
            return (f"builds, but the declaration is wrong: {sink.get('decl_reason')}\n"
                    f"(declaration error {sink['decl_err']})")
        return (f"ok. the engine's object is {sink.get('allocation_bytes')} bytes, the "
                f"{n}-byte input at offset {sink.get('base_off')}, and the declared end "
                f"{'is' if sink.get('E_is_object_end') else 'is not'} the object's end.")

    def slice(self, line=None, write=False):
        import engine, slice as vp_slice
        d = self._scratch("slice")
        src = self.target.path(self.target.vulnerable)
        ll = engine.emit_instrumented(self.target, src, os.path.join(d, "vul.ll"), ())
        at = line or ((self.target.report or {}).get("frame") or [None, None, None, None])[3]
        if not at:
            return "error: no line given and the report names none inside the function"
        sl = vp_slice.analyse(ll, self.target.function, int(at), bool(write),
                              param_names=[p[1] for p in (self.target.params or [])])
        if sl is None:
            return f"no access found at line {at} in {self.target.function}"
        a, s = sl["access"], sl["sink"]
        return (f"line {a['line']}: a {a['kind']}, {'write' if a['write'] else 'read'}\n"
                f"  base            {s['origin']}\n"
                f"  index driven by {s['index_params']}  constants {s['index_constants'][:6]}"
                f"  loop {s['index_loop']}\n"
                f"  read through    {sl['input']['loads_through'][:4]}\n"
                f"  calls on it     {sl['input']['calls'][:6]}\n"
                f"  length args     {sl['length'][:3]}\n"
                f"  guards          {len(sl['guards'])}")

    def validate(self, harness, closure=""):
        import contract as C
        d = self._scratch("validate")
        hp = self._place(d, harness, closure)
        n = self._n()
        try:
            sink = C.declared_span(self.target, hp, n, d)
            if sink.get("decl_err"):
                return f"cannot validate: {sink.get('decl_reason')}"
            found, elsewhere, at_line, seen = C.search_poc_sink(self.target, hp, n, d, sink_info=sink)
        except Exception as e:
            return f"the native replay stopped: {str(e)[:800]}"
        if found is not None:
            return (f"found: {found.hex()} faults at line {at_line}, the report's line. "
                    f"{seen.get('in_object')} checked access(es) landed on the engine's object.")
        where = f"; the first fault elsewhere was at line {elsewhere[1]}" if elsewhere else "; nothing faulted"
        return (f"no {n}-byte input faults at line {at_line}, the report's line{where}. "
                f"over {seen.get('inputs')} input(s): {seen.get('in_object')} checked access(es) on "
                f"the object, {seen.get('off_object')} elsewhere. A harness that never wires the "
                f"object in as the function finds it shows almost nothing on the object.")

    def explore(self, harness, closure="", max_time=300):
        """The symbolic run summarised: paths, coverage, violations and where states died; `inspect` reads the rest."""
        import engine, kleefacts
        d = self._scratch("explore")
        hp = self._place(d, harness, closure)
        n = self._n()
        t = self._spend(int(max_time or 300))
        out = os.path.join(d, "spec", "kleeout")
        try:
            linked, n_blocks = engine.build_spec(self.target, hp, n, os.path.join(d, "spec"))
            facts, paths, notes = engine.run_klee(linked, out, max_time=t,
                                                 fn=self.target.function)
        except Exception as e:
            return f"the symbolic run stopped: {str(e)[:800]}"
        self.last_out = out
        lines = [f"{len(paths)} path(s) terminated, {facts.get('queries')} solver queries, "
                 f"exploration {'completed' if facts.get('exploration_completed') else 'PARTIAL'}"]
        if facts.get("reasons"):
            lines.append("  why: " + "; ".join(facts["reasons"])[:300])

        # how much of the function ran: a harness that never reaches the access says so
        cov = notes.get("cov", b"")
        reached = sum(bin(b).count("1") for b in cov)
        if n_blocks:
            lines.append(f"  coverage: {min(reached, n_blocks)} of {n_blocks} block(s) of "
                         f"{self.target.function} were reached")

        # did the bound ever fire, which is what the contract turns on
        viol = [p for p in paths if p.viol_v]
        lines.append(f"  the declared bound was violated on {len(viol)} of {len(paths)} path(s)")

        # where states died, grouped: the single most useful fact on a failing harness
        errs = kleefacts.error_paths(out)
        if errs:
            kinds = collections.Counter(k for k, _ in errs.values())
            lines.append("  terminated abnormally: "
                         + ", ".join(f"{v} x {k}" for k, v in kinds.most_common(5)))
        for h in kleefacts.harness_errors(out)[:3]:
            lines.append(f"  YOUR HARNESS: {h['message']} at {h['file']}:{h['line']} "
                         f"in {h['function']}")
        lines.append(f"  KLEE wrote its full output to {out}")
        lines.append(f"     inspect(pattern=...) greps it; the .err files say where states "
                     f"died, run.istats has per-line coverage, messages.txt is KLEE's own log")
        lines.append(f"  {self._left()}s of tool budget left")
        return "\n".join(lines)

    def reach(self, harness, candidate, lines, closure="", max_time=180):
        """A short symbolic run of the trial harness against the candidate's own F: which of `lines` it covered and
        which outcomes of their branches it took (branchcov), and where states died."""
        import copy, engine, branchcov, kleefacts
        ext = os.path.splitext(self.target.vulnerable)[1] or ".c"
        if not re.fullmatch(r"[\w.+-]+", candidate or "") or not os.path.exists(self.target.path(candidate + ext)):
            return f"no candidate {candidate!r} in this task"
        d = self._scratch("reach")
        hp = self._place(d, harness, closure)
        t2 = copy.copy(self.target)
        t2.vulnerable = candidate + ext
        out = os.path.join(d, "spec", "kleeout")
        try:
            linked, _nb = engine.build_spec(t2, hp, self._n(), os.path.join(d, "spec"))
            facts, paths, _notes = engine.run_klee(linked, out, max_time=self._spend(min(int(max_time or 180), 300)),
                                                   fn=t2.function)
        except Exception as e:
            return f"the symbolic run stopped: {str(e)[:800]}"
        self.last_out = out
        got = branchcov.fn_lines(out, t2.function)
        cov = got[1] if got else set()
        res = [f"{len(paths)} path(s), exploration {'completed' if facts.get('exploration_completed') else 'PARTIAL'}"]
        for ln in sorted(set(int(x) for x in lines or [])):
            res.append(f"  line {ln}: {'covered' if ln in cov else 'NOT covered'}")
        for b in branchcov.outcomes(out, t2.function, [int(x) for x in lines or []]):
            res.append(f"  branch at line {b['line']}: true {'taken' if b['true'] else 'never'}, "
                       f"false {'taken' if b['false'] else 'never'}")
        for h in kleefacts.harness_errors(out)[:3]:
            res.append(f"  YOUR HARNESS: {h['message']} at {h['file']}:{h['line']}")
        res.append(f"  {self._left()}s of tool budget left")
        return "\n".join(res)

    def klee(self, harness, closure="", max_time=None, bound_t=None):
        """The loop's KLEE run of a draft (loop.agent_klee: klee_feedback.draft_run, or this tree's stand-in),
        at most VP_L_AGENT_KLEE seconds and within the tool budget; each call logged to klee_calls.jsonl."""
        import loop
        d = self._scratch("klee")
        hp = self._place(d, harness, closure)
        n = self._n()
        cap = loop.agent_klee_time()
        t = self._spend(min(int(max_time or cap), cap))
        t0 = time.time()
        try:
            text = loop.agent_klee(self.target, hp, n, d, t, bound_t, closure or None)
        except Exception as e:
            text = f"the symbolic run stopped: {str(e)[:800]}"
        self.last_out = os.path.join(d, "spec", "kleeout")
        try:
            with open(os.path.join(self.root, "klee_calls.jsonl"), "a") as fh:
                fh.write(json.dumps({"max_time": t, "seconds": round(time.time() - t0, 1), "bound_t": bound_t,
                                     "dir": d}) + "\n")
        except OSError:
            pass
        return text + f"\n  {self._left()}s of tool budget left"

    def inspect(self, pattern, kind="err", limit=40):
        """Read the last symbolic run's own output. `kind` selects err, messages,
        warnings or istats; `pattern` is a regular expression and matching lines come
        back with their file, so a failing harness can be investigated rather than
        guessed at."""
        out = getattr(self, "last_out", None)
        if not out or not os.path.isdir(out):
            return "no symbolic run yet: call explore first"
        pats = {"err": "*.err", "messages": "messages.txt", "warnings": "warnings.txt",
                "istats": "run.istats"}
        glob_pat = pats.get(kind, "*.err")
        try:
            rx = re.compile(pattern)
        except re.error as e:
            return f"not a regular expression: {e}"
        hits, files = [], sorted(glob.glob(os.path.join(out, glob_pat)))
        for f in files:
            try:
                with open(f, errors="replace") as fh:
                    for i, line in enumerate(fh, 1):
                        if rx.search(line):
                            hits.append(f"{os.path.basename(f)}:{i}: {line.rstrip()[:180]}")
                            if len(hits) >= int(limit):
                                break
            except OSError:
                continue
            if len(hits) >= int(limit):
                break
        if not hits:
            return f"no line matching {pattern!r} in {len(files)} {kind} file(s)"
        return (f"{len(hits)} match(es) in {len(files)} {kind} file(s):\n  "
                + "\n  ".join(hits))

    def _carve(self):
        import materialize
        for t in (getattr(self, "real_target", None), self.target):
            try:
                return materialize.Carve.load(t.directory)
            except Exception:
                continue
        return None

    def report_tool_defect(self, what, evidence=""):
        rec = {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "phase": os.environ.get("VP_L_PHASE") or "",
               "round": os.environ.get("VP_L_ROUND") or "", "target": self.target.name,
               "what": str(what)[:2000], "evidence": str(evidence)[:6000]}
        with open(os.path.join(self.root, "tool_defects.jsonl"), "a") as fh:
            fh.write(json.dumps(rec) + "\n")
        return ("recorded for the tool's maintainers; nothing in this run acts on it. Keep to what the checks allow, "
                "and say in your reply where the suspected defect blocked you.")

    def _closure_text(self):
        """The closure the draft is built with (VP_L_DRAFT_CLOSURE), else the target's."""
        for p in (os.environ.get("VP_L_DRAFT_CLOSURE") or "", self.target.path("closure.h")):
            if p and os.path.exists(p):
                with open(p, errors="replace") as fh:
                    return fh.read()
        return ""

    def check_domain(self, locations):
        import domain_gate as DG
        carve = self._carve()
        if carve is None:
            return "no carve for this target, so no input plan to check"
        locs = [("arg", int(x["arg"]), int(x.get("byte") or 0)) if "arg" in x else
                ("ret", str(x["ret"]), int(x.get("byte") or 0)) if "ret" in x else
                (DG._key(x.get("region")), int(x.get("off"))) for x in locations or []]
        tgt = getattr(self, "real_target", None) or self.target
        res = DG.check(tgt, carve, locs, self._n(), self._closure_text(), self._scratch("domain"))
        return DG.render(res, locs)

    def run_widening(self, variables=None, closure=None, max_time=120):
        import widen as WD
        carve = self._carve()
        if carve is None:
            return "no carve for this target"
        tgt = getattr(self, "real_target", None) or self.target
        cpath = tgt.path("closure.h")
        before = open(cpath).read() if os.path.exists(cpath) else None
        try:
            if closure:
                with open(cpath, "w") as fh:
                    fh.write(closure)
            rec = WD.widen(tgt, carve, closure or self._closure_text(), self._scratch("widening"),
                           seconds=min(int(max_time or 120), 300),
                           budget=self._spend(int(os.environ.get("VP_WIDEN_BUDGET") or 1800)),
                           variables=WD.variables_of(variables) if variables else None)
        finally:
            if closure:
                if before is None:
                    os.remove(cpath)
                else:
                    with open(cpath, "w") as fh:
                        fh.write(before)
        return WD.trace_text(rec)

    def relax_run(self, free, assumes=None, closure=None, max_time=120):
        import widen as WD
        d = WD.read_state()
        if d is None:
            return ("the relaxation has no state here: relax_run works inside the relaxation of the input domain, "
                    "where the tool has written the harness and the marked locations")
        tgt = getattr(self, "real_target", None) or self.target
        carve = self._carve()
        if carve is None:
            return "no carve for this target"
        n = int(d["n"])
        bad = [int(k) for k in free or [] if not 0 <= int(k) < n]
        if bad:
            return "there is no marked location %d; the list the prompt gives runs from 0 to %d" % (bad[0], n - 1)
        if closure:
            with open(d["closure"], "w") as fh:
                fh.write(closure)
        try:
            text = WD.state_text(d, [int(k) for k in free or []], list(assumes or []))
        except RuntimeError as e:
            return "the harness could not be prepared: " + str(e)[:200]
        saved = dict(getattr(tgt, "poc", {}) or {})
        try:
            r = WD.run(tgt, text, n, d["poc"], self._scratch("relaxrun"),
                       self._spend(min(int(max_time or 120), 600)))
        finally:
            tgt.poc.clear()
            tgt.poc.update(saved)
        if not r.get("error"):
            import domain_gate as DG
            r["used_labels"] = ["[%d] %s" % (i, DG.label(d["locs"][i])) for i in r.get("used") or []
                                if 0 <= i < len(d["locs"])]
        out = WD.run_text(r)
        if r.get("witness"):
            out += "\na witness input: " + str(r["witness"])
        return out

    def sensitivity(self, region, offsets=None, start=0, count=64):
        import domain_gate as DG
        carve = self._carve()
        if carve is None:
            return "no carve for this target"
        r = DG._key(region)
        raw = carve.region_bytes(r) if ((isinstance(r, int) and r in carve.regions) or r in carve.blocks
                                        or r in carve.outs) else None
        if raw is None:
            return f"region {region} is not in the carve"
        words = DG._words(carve, r)
        offs = [o for o in (offsets or range(int(start or 0), min(len(raw), int(start or 0) + int(count or 64))))
                if 0 <= o < len(raw) and o not in words][:DG.MAX_PROBE]
        if not offs:
            return "no byte to vary there (past the region, or pointer words only)"
        tgt = getattr(self, "real_target", None) or self.target
        pr = DG.probe(tgt, carve, [(r, o) for o in offs], self._closure_text(), self._scratch("sensitivity"))
        p0 = pr["poc"] or {}
        out = [f"the PoC's values: M " + ("fails" if p0.get("declared") else "holds") + ("; it faulted" if p0.get("faulted")
                                                                                       else "")]
        rows = sorted(pr["locs"].items(), key=lambda kv: (-(min(len(kv[1]["violate"]), len(kv[1]["clean"]))),
                                                           -kv[1]["reach"], kv[0][1]))
        for (rr, o), s in rows:
            out.append(f"region {rr} offset {o} (PoC 0x{raw[o]:02x}): fails M {len(s['violate'])}, clean "
                       f"{len(s['clean'])}, faults {len(s['fault'])}, reach changes {s['reach']}")
        return "\n".join(out)

    def callee_effects(self, callee):
        import calleefx
        return json.dumps(calleefx.callee_effects(self.target, self._carve(), self._scratch("effects"), callee),
                          indent=1, default=str)[:6000]

    def read_source(self, name="", at="", lines=40):
        import evidence as EV, boundary
        tree = self.target.source_tree()
        if not tree:
            return "the program's tree is not available"
        lines = max(5, min(int(lines or 40), 200))
        if at:
            got, why = EV.resolve(self.target, at)
            if got is None:
                return why
            path, ln, _t = got
            src = EV._read(path).split("\n")
            lo = max(1, ln - lines // 2)
            body = src[lo - 1:lo - 1 + lines]
            return f"{os.path.relpath(path, tree)}:{lo}-{lo + len(body) - 1}\n" + \
                "\n".join(f"{lo + i:6d}  {s}" for i, s in enumerate(body))
        if not name:
            return "give name (a function) or at (file:line)"
        files = EV.tree_files(self.target, (".c", ".cc", ".cpp", ".h"))
        hit = boundary._find(files, name, "")
        if not hit:
            return f"no definition of {name} in the program's tree"
        path, text, (s, e) = hit
        ln = text.count("\n", 0, s) + 1
        body = text[s:e].split("\n")[:max(lines, 80)]
        return f"{os.path.relpath(path, tree)}:{ln}\n" + "\n".join(f"{ln + i:6d}  {x}" for i, x in enumerate(body))

    def callers(self, function):
        import evidence as EV
        sites = EV.call_sites(self.target, function)
        if not sites:
            return f"no call of {function} in the program's tree"
        return "\n".join(f"{s['file']}:{s['line']}  args={s['args']}  | {s['text'][:120]}" for s in sites[:60])

    def recorded_calls(self, callee=None):
        import calleefx
        return json.dumps(calleefx.recorded(self.target, self._carve(), callee), indent=1, default=str)[:6000]

    def run_program(self, show_poc=False, inputs=None, version="vul"):
        """The real program on the PoC or on the agent's inputs, through the host's prog_server.py (VP_PROG_QUEUE).
        Contract synthesis is patch-blind: only the vulnerable program there; the candidate side may run its own."""
        import uuid
        q = os.environ.get("VP_PROG_QUEUE") or "/opt/vp_locks/prog"
        if not os.path.isdir(q):
            return "the real program is not available in this run (no program server)"
        ver = "vul"
        if (version or "vul") != "vul":
            if not own_phase() or not os.environ.get("VP_G2_CAND"):
                return "only the vulnerable program runs here: contract synthesis does not see the candidates"
            ver = os.environ["VP_G2_CAND"]
        tgt = getattr(self, "real_target", None) or self.target
        ins = [x for x in (inputs or []) if isinstance(x, str)][:4]
        if not show_poc and not ins:
            return "give show_poc=true or inputs (hex)"
        self._spend(30 + 30 * len(ins))
        rid = uuid.uuid4().hex
        req = {"task": tgt.name, "version": ver, "op": "poc" if show_poc and not ins else "run", "inputs": ins}
        with open(os.path.join(q, f"req_{rid}.json.tmp"), "w") as fh:
            json.dump(req, fh)
        os.replace(os.path.join(q, f"req_{rid}.json.tmp"), os.path.join(q, f"req_{rid}.json"))
        rp, t0 = os.path.join(q, f"resp_{rid}.json"), time.time()
        while not os.path.exists(rp):
            if time.time() - t0 > max(120, min(3600, self._left())):
                return "the program server did not answer in time"
            time.sleep(1)
        with open(rp) as fh:
            r = json.load(fh)
        try:
            os.remove(rp)
        except OSError:
            pass
        if r.get("status") != "ok":
            return f"the program could not run: {r.get('why')}"
        if "poc_text" in r:
            return (f"the PoC file, {r['poc_bytes']} bytes (text as latin-1, cut at 8 KB):\n{r['poc_text']}\n\n"
                    f"hex (cut at 4 KB): {r['poc_hex'][:8192]}")
        out = []
        for x, run in zip(ins, r.get("runs") or []):
            if run.get("status") != "ok":
                out.append(f"{x[:40]}: not run ({run.get('why')})")
                continue
            fr = ", ".join(f"{f} {fl}:{ln}" for f, fl, ln in (run.get("frames") or [])[:5])
            out.append(f"{x[:40]}{'...' if len(x) > 40 else ''} on the {'vulnerable' if ver == 'vul' else 'candidate'}"
                       f" program: " + (f"crashed: {run['kind']} at {fr}; " if run.get("crashed") else "no sanitizer error; ")
                       + ("the reported bug in F; " if run.get("reproduced") else "")
                       + ("timed out; " if run.get("timed_out") else "") + f"exit {run.get('exit')}\n"
                       + "  output tail:\n" + "\n".join("    " + l for l in (run.get("output_tail") or "").splitlines()[-25:]))
        return "\n".join(out)

    def run_callee(self, callee, harness, closure="", inputs=None):
        import calleefx
        self._spend(60)
        d = self._scratch("callee")
        self._in_force(d, closure)
        n = self._n()
        carve = self._carve()
        poc = list(getattr(self.target, "poc", None) or [])
        ins = list(inputs or []) or ([bytes(poc).hex()] if poc else [])
        if not ins:
            return "no input: give inputs as hex strings"
        got = calleefx.run_native(self.target, carve, d, callee, harness, ins, n, closure=closure or None)
        return json.dumps(got, indent=1, default=str)[:6000] + f"\n  {self._left()}s of tool budget left"

    def run_harness(self, harness, inputs, closure=""):
        """Per input: M's bound fired, a fault and its line in F, outside the domain."""
        import contract as C
        d = self._scratch("run")
        hp = self._place(d, harness, closure)
        n = self._n()
        self._spend(30)
        mm_path = os.path.join(d, "mismatch.txt")
        try:
            binary, _ = C._build_replay_sink(self.target, hp, n, os.path.join(d, "replay"))
            ins = [x for x in (inputs or [])][:16]
            os.environ["VP_RR_MM_OUT"] = mm_path
            try:
                recs = list(C._replay_lines_full(binary, ins, os.path.join(d, "runs")))
            finally:
                os.environ.pop("VP_RR_MM_OUT", None)
            lines = C._fault_lines(binary, [r.frames if r else [] for r in recs], self.target.function,
                                   (self.target.report or {}).get("file", ""))
        except Exception as e:
            return f"the native run stopped: {str(e)[:800]}"
        mm = mismatches(mm_path, open(hp, errors="replace").read())
        out = []
        for i, (x, r, ln) in enumerate(zip(ins, recs, lines)):
            if r is None:
                out.append(f"{x}: not run (the driver could not take it)")
                continue
            out.append(f"{x}: M {'fired' if r.declared else 'held'}, "
                       + (f"faulted at line {ln}" if r.faulted and ln else ("faulted outside F" if r.faulted else "no fault"))
                       + (", outside the domain" if r.excluded else "")
                       + (", at the target object" if r.at_obj else "")
                       + "".join(f"; {m}" for m in mm.get(i + 1, [])))
        return "\n".join(out)

    def check_harness(self, harness, closure="", max_time=None):
        """The loop's admission checks on a draft, before submission: build; C1-C3 with the stub plan and the
        domain lock (harness_check.check against the loop's draft, VP_L_DRAFT); the symbolic run's report (V,
        coverage, branch outcomes, null-pointer paths); the PoC natively. NO-TOUCH and BOUND are checked after
        submission, and that check stays authoritative."""
        import harness_check as hc
        lines = []
        if own_phase() and os.environ.get("VP_G2_CTX"):
            return self._check_own(harness)
        b = self.build(harness, closure)
        lines.append("BUILD: " + (b.splitlines()[0] if b else ""))
        if b.startswith("does not build"):
            return "\n".join(lines + [b[:2000], "not checked further: fix the build first"])
        d = self._scratch("check")
        hp = self._place(d, harness, closure)
        with open(hp) as fh:
            agent_text = fh.read()
        dp = os.environ.get("VP_L_DRAFT") or ""
        draft = open(dp).read() if dp and os.path.exists(dp) else None
        cp = os.environ.get("VP_L_DRAFT_CLOSURE") or ""
        draft_closure = open(cp).read() if cp and os.path.exists(cp) else ""
        carve = self._carve()
        if draft is not None and carve is not None:
            try:
                import synthesize
                f_ids = synthesize.f_identifiers(self.target)
            except Exception:
                f_ids = ()
            # the loop's own PoC (VP_L_POC): the blind view's target carries none
            tgt = getattr(self, "real_target", None) or self.target
            # Tgt.poc is {n: bytes}
            poc = bytes.fromhex(os.environ.get("VP_L_POC") or "") or (
                (getattr(tgt, "poc", None) or {}).get(self._n()) or b"")
            try:
                r = hc.check(tgt, carve, draft, agent_text, poc, self._n(), d, f_idents=f_ids,
                             agent_closure=closure or None, draft_closure=draft_closure,
                             require_plan=os.environ.get("VP_L_PHASE") != "own",
                             state_bound=(os.environ.get("VP_L_PHASE") == "synthesis"
                                          and os.environ.get("VP_L_STATE_BOUND") == "1"))
                lines.append("C1-C3, STUB PLAN, DOMAIN: " + ("pass" if r.get("ok") else (r.get("message") or "failed")))
                for q in r.get("summary_requests") or []:
                    lines.append(("CALL SUMMARY (C2): " + (q.get("text") or ""))[:4000])
                for b in (r.get("domain") or {}).get("tool_bounds") or []:
                    lines.append("TOOL BOUND: the analysis bounds a location this harness makes symbolic, and the "
                                 "tool adds its line as the last line of vp_harness_setup when the round's "
                                 "checks pass: `%s`. The runs below are under it only if the harness holds this line "
                                 "as written." % b["line"].strip())
                for b in (r.get("domain") or {}).get("arg_bounds") or []:
                    lines.append("TOOL BOUND: argument %d is an offset into region %d; the tool bounds it at 0..%d "
                                 "(cursor bound) and asks no VP_RANGE_PLAN source for it"
                                 % (int(b["index"]), int(b["region"]), int(b["max"])))
                lines.extend(r.get("advice") or [])
                lines.append("NO-TOUCH, NO INVENTED VALUE, BOUND (the loop's own checks): "
                             + self._loop_extra(r, draft, agent_text, draft_closure, closure, hp, tgt, d))
            except Exception as e:
                lines.append(f"C1-C3: the check could not run: {str(e)[:300]}")
        elif draft is not None:
            inf = hc.influence_for(self.target, None, d)
            req = os.environ.get("VP_L_PHASE") != "own"
            fails = hc.stub_plan_check(self.target, draft, agent_text, inf, require_plan=req)
            if closure:
                fails += [x.replace("the stub ", "the closure's stand-in ") for x in
                          hc.stub_plan_check(self.target, draft_closure, closure, inf, changed_too=True,
                                             plan=hc.stub_plan(agent_text, closure), require_plan=req)]
            lines.append("STUB PLAN (C2): " + ("pass" if not fails else "; ".join(fails)[:2000]))
        else:
            lines.append("C1-C3: no draft to check against in this context")
        # the round's own derivation and diagnosis (contract.derive, synthesize.diagnose): what the loop refuses a
        # harness for after the build, such as DOMAIN_ALL_CRASHING, POC_NOT_REPRODUCED or NO_VIOLATION
        try:
            import contract as C
            import synthesize
            t = self._spend(int(max_time or 300))
            _t = getattr(self, "real_target", None) or self.target
            # The PoC input the harness declares (vp_poc) first, as the loop takes it once the checks pass
            _dp = hc.declared_poc(agent_text)
            _dp = _dp if _dp and (len(_dp) == self._n() or loop_on() and len(_dp) > self._n()) else None
            # The spec's target carries no PoC in a widened run ("poc": {}), so the derivation takes the loop's
            # own PoC (VP_L_POC) and the agent is shown the diagnosis the loop judges it on.
            _lp = bytes.fromhex(os.environ.get("VP_L_POC") or "") if _dp is None else _dp
            if _lp:
                try:
                    _t.poc[self._n()] = _lp
                except Exception:
                    pass
            c, facts, paths, notes = C.derive(_t, hp, self._n(),
                                              os.path.join(d, "derive"), max_time=t)
            sig = synthesize.diagnose(c, facts, paths, notes)
            dom = c.get("domain") or {}
            lines.append("DERIVATION (the round's own diagnosis): " + (f"{sig[0]}: {sig[1]}" if sig else
                         f"passes the admission checks; {dom.get('paths')} path(s), {(c.get('violation') or {}).get('paths')} violating M, "
                         f"exploration {'complete' if facts.get('exploration_completed') else 'partial'}"))
        except (Exception, SystemExit) as e:
            lines.append(f"DERIVATION: could not run: {str(e)[:300]}")
        try:
            sym = self.klee(harness, closure, max_time=max_time) if loop_on() else self.explore(harness, closure,
                                                                                             max_time or 300)
        except Exception as e:
            sym = f"the symbolic run stopped: {str(e)[:400]}"
        lines.append("SYMBOLIC (V, COV, BRANCH, ENV):\n" + sym)
        lines.append("CONCRETE (the PoC natively): " + self.validate(harness, closure))
        lines.append("REAL PROGRAM: run_program runs the program itself on an input you write; use it to confirm that "
                     "a witness, a held value or a constraint is one an input of the program reaches.")
        lines.append("The tool runs these checks again after you submit; that check decides.")
        return "\n".join(lines)

    def _loop_extra(self, res, draft, agent_text, draft_closure, closure, hp, tgt, d):
        """The loop's checks after harness_check's (synthesize.loop_checks): NO-TOUCH, no invented value, BOUND."""
        import loop as LOOP
        try:
            with open(os.environ.get("VP_L_HELD") or "") as fh:
                held = json.load(fh)
        except (OSError, ValueError):
            return "not checked here (no loop state); the tool checks them after you submit"
        try:
            extra = LOOP.no_touch(draft, agent_text, draft_closure, closure or None, set(held.get("fns") or []),
                                  set(held.get("ids") or []), tgt.function)
            extra += LOOP.invented(res)

            class _St:                                  # the loop state bound_rules reads (its literal table)
                bound_literals = LOOP.LoopState.bound_literals
            st = _St()
            st.facts, st.dir, st.literals = held.get("facts") or {}, os.path.join(d, "loop"), None
            extra += LOOP.bound_rules(agent_text, hp, st, tgt, self._n(), os.path.join(d, "bound"))[0]
        except Exception as e:                          # a checker fault is a failed check, never a pass
            return f"could not run: {type(e).__name__}: {str(e)[:300]}"
        return "pass" if not extra else "; ".join(extra)[:2000]

    def _check_own(self, harness):
        """The candidate side's validator (own_edit.validate_edit), the same checks the tool runs after submission."""
        import pickle
        import own_edit
        d = self._scratch("check_own")
        self._spend(120)
        try:
            with open(os.environ["VP_G2_CTX"], "rb") as fh:
                ctx = pickle.load(fh)
        except Exception as e:
            return f"the candidate side's validator could not load its context: {str(e)[:200]}"
        tgt = getattr(self, "real_target", None) or self.target
        try:
            v = own_edit.validate_edit(tgt, ctx, harness, d)
        except Exception as e:
            return f"the candidate side's validator could not run: {type(e).__name__}: {str(e)[:300]}"
        if v.get("unchanged"):
            return "the harness is the draft unchanged, with no widening: the verdict on the draft stands"
        if v.get("error"):
            return f"the checker itself failed: {v['error'][:400]}"
        lines = [f"{k}: {val}" for k, val in (v.get("checks") or {}).items()]
        lines.append("RESULT: " + ("passes; the tool checks it again after you submit and judges the candidate on it"
                                   if not v["fails"] else "refused: " + "; ".join(v["fails"][:8])[:2500]))
        if v.get("adds"):
            lines.append(f"additions: {json.dumps(v['adds'], default=str)[:600]}")
        return "\n".join(lines)

    KIND = {"slice": "static", "callee_effects": "static", "recorded_calls": "static", "inspect": "static",
            "build": "build", "explore": "symbolic", "klee": "symbolic", "validate": "concrete",
            "run_callee": "concrete", "run_harness": "concrete", "check_harness": "check_harness",
            "run_program": "program", "run_widening": "symbolic", "relax_run": "symbolic"}

    def _log_call(self, name, t0, out):
        try:
            with open(os.path.join(self.root, "tool_calls.jsonl"), "a") as fh:
                fh.write(json.dumps({"tool": name, "kind": self.KIND.get(name, name), "round": os.environ.get("VP_L_ROUND"),
                                     "seconds": round(time.time() - t0, 1), "result": str(out)[:400]}) + "\n")
        except OSError:
            pass

    def call(self, name, args):
        t0 = time.time()
        out = self._call(name, args)
        self._log_call(name, t0, out)
        left = self._left()
        if isinstance(out, str) and left < max(120, int(0.2 * getattr(self, "budget", 1800))):
            out += (f"\n\nWARNING: {left} s of your tool budget are left. Submit your best harness now "
                    f"(check it with check_harness first if time allows).")
        return out

    def _call(self, name, args):
        ev = ("klee", "callee_effects", "recorded_calls", "run_callee", "run_harness", "check_harness",
              "read_source", "callers", "run_program") if loop_on() else ()
        if loop_on() and not own_phase():
            ev += ("check_domain", "sensitivity", "run_widening", "relax_run")
        if name == "report_tool_defect":
            return self.report_tool_defect(**args)
        if name == "reach" and own_phase():
            return self.reach(**args)              # the candidate side has seen the patches: no blind check
        if name not in ("build", "slice", "validate", "explore", "inspect") + ev:
            raise ValueError(f"no tool {name}")
        if name in ("build", "validate", "explore", "klee", "run_callee", "run_harness", "check_harness") and self._leak(args.get("harness") or "",
                                                                   args.get("closure") or ""):
            # The refusal names no path or compiler text, so nothing of the candidate the
            # harness tried to reach comes back; the agent is told only that it may not.
            return ("refused: this harness reaches a file outside the vulnerable program. "
                    "Contract synthesis is patch-blind; the instruments compile only the "
                    "vulnerable module and its own headers, not any candidate or patch.")
        return getattr(self, name)(**args)


def serve(inst, inp=sys.stdin, out=sys.stdout):
    """The MCP conversation, one JSON object per line, as src_tools.py serves it."""
    def reply(i, result=None, error=None):
        m = {"jsonrpc": "2.0", "id": i}
        m.update({"error": {"code": -32000, "message": error}} if error else {"result": result})
        out.write(json.dumps(m) + "\n"); out.flush()
    for line in inp:
        try:
            req = json.loads(line)
        except ValueError:
            continue
        method, i, params = req.get("method"), req.get("id"), req.get("params") or {}
        if method == "initialize":
            reply(i, {"protocolVersion": params.get("protocolVersion", "2024-11-05"),
                      "capabilities": {"tools": {}}, "serverInfo": {"name": "vp", "version": "1"}})
        elif method == "tools/list":
            reply(i, {"tools": tools_list()})
        elif method == "tools/call":
            try:
                reply(i, {"content": [{"type": "text", "text": inst.call(params.get("name"),
                                                                        params.get("arguments") or {})}]})
            except (Exception, SystemExit) as e:        # the refusal is the agent's to read; the server stays up
                reply(i, {"content": [{"type": "text", "text": f"error: {e}"}], "isError": True})
        elif i is not None:
            reply(i, error=f"unknown method {method}")


if __name__ == "__main__":
    os.environ.setdefault("VP_SINK_OBJECT", "1")
    serve(Instruments(sys.argv[1], sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 1800,
                      sys.argv[4] if len(sys.argv) > 4 else None))
