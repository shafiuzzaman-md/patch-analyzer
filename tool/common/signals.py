"""Feedback signals. HARNESS goes to the agent, ENGINE never does."""
from __future__ import annotations

# Harness signals: agent-visible, raised in contract synthesis and re-checked there.
HARNESS = {
    "CALL_NOT_MADE":
        "On some path of the declared domain the function under test was never "
        "called, or the call ended the program before it returned, so nothing was "
        "measured on those inputs. vp_harness_call must call it on every path and "
        "let it return. An input to leave out belongs in klee_assume, which the "
        "engine counts.",
    "BUILD_FAILED":
        "The harness did not compile or link. Fix the error below.",
    "SYMBOL_UNDEFINED":
        "The module references a name nothing defines, so the engine stopped while "
        "initialising globals and never executed an instruction. No path ran and no "
        "query was issued, which is a consequence of this and not a separate defect: "
        "the input may well be symbolic already. Declare or define the named symbol in "
        "closure.h and nothing else changes.",
    "NO_SYMBOLIC_WORK":
        "The run never asked the solver anything, so nothing in the harness was "
        "actually symbolic. Make the input symbolic with klee_make_symbolic.",
    "EXPLORATION_PARTIAL":
        "The exploration did not finish, so how much of the domain it covered is not "
        "known. This does not refuse a contract on its own: what a contract rests on "
        "is the reported crash reproducing under a guard page and the declared bound "
        "agreeing with the hardware, which are facts about the program rather than "
        "about how far a run of the engine got. How much was covered is recorded and "
        "every later claim is scoped to it. Narrowing the declared input would make "
        "this go away and is almost always the wrong move: what comes later needs a "
        "domain wide enough to exercise the code that changed.",
    "NO_VIOLATION":
        "The vulnerable program never read past the bound this harness declared, "
        "anywhere in this domain, although the reported crashing input is known to "
        "fault. Either the domain does not contain that input, or the bound is on "
        "the wrong object. Widen the domain to include it, or move the bound.",
    "BOUND_TOO_LOOSE":
        "There are inputs on which the program reads past the end of the object "
        "and the declared bound does not notice. The bound is further out than the "
        "real end of the object.",
    "BOUND_TOO_TIGHT":
        "There are inputs on which the declared bound reports a violation although "
        "the read stayed inside the object. The bound is nearer than the real end.",
    "HARNESS_UNSOUND":
        "The pre-state could not be restored between runs. Either the call wrote "
        "memory that existed before it and the harness never registered, in which "
        "case pass every such object to vp_track in setup, or an engine table "
        "reached its capacity, which no harness change can reach.",
    "DOMAIN_ALL_CRASHING":
        "Every input of the domain reads past the bound, so the domain holds no clean "
        "input, nothing is proved equivalent, and every candidate gets the same verdict "
        "whatever it changes. Usually the bound is on a different object from the one "
        "the report names: one source line can hold an access to two objects, and "
        "reproducing the crash at that line does not settle which was overrun.",
    "NARROW_DOMAIN":
        "The domain holds a single input, the crashing one, so no verdict over it "
        "can separate a patch that fixes the bug from one that returns a constant. "
        "This usually means an argument was pinned to a constant; leave such "
        "arguments symbolic, or widen the input.",
    "POC_OUTSIDE_DOMAIN":
        "The reported crashing input is not an input of the declared domain: its "
        "length is not the length the harness declares, or a klee_assume in the "
        "harness is false on it. The domain must contain the input that crashed, or "
        "the specification is about a different program run.",
    "POC_NOT_FOUND":
        "No input of the declared length reads past the end at the reported line when "
        "run through this harness's setup, so the setup does not reach the reported "
        "crash: the object is wired into the pre-state differently from how the "
        "function finds it, or the state the crash needs is not set up. Where an input "
        "faulted elsewhere, that input and its line are named.",
    "POC_NOT_REPRODUCED":
        "The reported crashing input does not access past the end of the object when run through "
        "this harness under a guard page, so the harness's setup or stubs do not "
        "admit the reported crash. Nothing can be verified against a specification "
        "that does not reproduce the bug it is about.",
    "NO_WRITE_SET":
        "Nothing about the call can be observed: no block of the function under test "
        "ran, or it wrote nothing anywhere and returns nothing. Check that the harness "
        "calls the function under test with the arguments it prepared.",
    "INPUT_PINNED":
        "A byte of the declared input [base, E) is concrete at the moment of the "
        "call: the harness stored a value into it after making it symbolic, so the "
        "run explores only that value while the domain is declared to be every "
        "N-byte input. A constraint on the input belongs in klee_assume, which the "
        "engine records and scopes every claim to, never in a store.",
    "DOMAIN_NOT_COUNTED":
        "The number of inputs the harness admits is not known, because the bound was "
        "not validated and so nothing was measured. Every claim is scoped to that "
        "number. A domain too large to run through the harness in full is not this "
        "signal: the counter measures it over the paths.",
    "INPUT_NOT_PREFIX":
        "The harness declares #define VP_INPUT_LAYOUT VP_INPUT_PREFIX, but the declared "
        "input is longer than the object the report names, so it cannot be the object's "
        "first bytes. Declare VP_INPUT_OWN and read the input from vp_input().",
    "SINK_NOT_DECLARED":
        "The harness must obtain the object the function reads from vp_sink_object, "
        "exactly once, wire that pointer into the pre-state as the function expects "
        "to find it, and declare the bound on it with vp_bound_set(p, p + VP_N). "
        "The bound given lies outside that object, or its base is not the object, "
        "or the object was never obtained.",
    "CALL_LEAVES_MODULE":
        "The vulnerable program calls a function that nothing in its own "
        "translation unit defines, so a read or write inside that function cannot "
        "be checked. Only a definition compiled into the module can be, or a "
        "client callback the target names as the harness's, which is instrumented "
        "and checked exactly as the module is. Any other stub defined in the "
        "harness is not accepted.",
    "SINK_NOT_INSTRUMENTED":
        "The reported crashing input faults on the hardware, but no bound check was "
        "placed on the read the report names, because that read does not derive from "
        "the argument the bound is declared on. Declare the bound on the object the "
        "faulting read goes through, and pass that object to the call directly.",
    "PROBE_DISAGREES":
        "The symbolic run and the native replay disagree about whether the bound "
        "fires on a path's own witness input. The pre-state the harness builds is "
        "not the same in both: register every object the call may touch with "
        "vp_track, and do not let setup depend on anything outside the tracked "
        "objects.",
    "SANITIZER_NOT_REPRODUCED":
        "The reported input, run natively through this harness under the sanitizer that "
        "produced the report, does not give the report's error at the report's function "
        "and line. The harness must set up the state the report's run had at the call.",
    "GATE_INCOMPLETE":
        "The hardware and the bound check disagree on some input: an access reached "
        "memory the check does not see. Make sure every object the call reads is "
        "declared and reachable from the arguments, and that the bound covers the "
        "whole object the faulting read goes through.",
    "BOUND_NOT_VALIDATED":
        "The native replay that checks the declared bound against the hardware could "
        "not be built or run, so the bound stands unchecked. Keep setup free of "
        "anything that only exists under the symbolic engine, so the same harness "
        "runs natively.",
    "EXTENT_REJECTED":
        "The object extent your allocator answer gave was refused. The program evaluated "
        "your pointer and size expressions on the crashing run, and the result failed the "
        "condition named below. The pointer must evaluate to exactly the start of the "
        "array the faulting access indexes, and the size to the bytes the program's "
        "allocator records for that object: at least one element, less than the whole "
        "block, and short of the reported fault address.",
    "HARNESS_CHECK_FAILED":
        "Your edit of the analysis's draft harness failed a check the PoC run gives "
        "(harness_check.py): C1 the state at the function's entry must keep every byte "
        "the carve captured, C2 the replayed calls must return what the PoC run's calls "
        "returned and a stub you add must make its outputs symbolic, C3 the function, "
        "its call and the target object are locked, and the domain may be widened but "
        "never narrowed. The failures are named below.",
    # the contract synthesis loop (loop.py)
    "VIOLATION_NOT_AT_ACCESS":
        "The symbolic run found inputs on which M fails, but none at the access the report "
        "names. The contract is about that access: the state the harness builds does not "
        "drive the run to it, or drives it past another access first.",
    "STUB_INCONSISTENT":
        "An input on which M fails through this harness was replayed natively with a stubbed callee's own "
        "definition from the program's tree in place of its stub, and M no longer fails. The stub admits a state "
        "the callee's own code does not: it omits a check or an effect of the callee that decides this path. The "
        "callee, what its own code returned and the input are named below.",
    "REPLAY_NOT_CONFIRMED":
        "An input on which the symbolic run says M fails was replayed natively under the "
        "sanitizer through this harness, and it did not give the report's error at the "
        "report's line. The model the harness builds lets the engine reach a violation the "
        "program does not have: a stub, a symbolic value or a bound admits it. The inputs and "
        "what each gave are named below.",
    "VIOLATION_AT_OTHER_ACCESS":
        "M fails at the reported access and also at another access to the target object, named below with its "
        "witness inputs. Decide from the program's code whether the program can enter the function in the state "
        "those inputs give. If it cannot (a field no caller leaves that way), bound the input location: a "
        "VP_RANGE_PLAN line <field> (input bytes K-L): assume=<expression over vp_in[K]..vp_in[L] and constants>; "
        "source=<file:line>, ... citing the code that establishes the bound, with klee_assume(<the same expression>) "
        "after the input is placed. Where the code relates two locations instead (an offset never past "
        "another), state the relation: <fieldA>, <fieldB> (input bytes K-L, P-Q): assume=<expression over those "
        "bytes and constants>; source=<file:line>, ... in the same block. If it can, the violation is the "
        "vulnerability at another access and stays: "
        "state why in the harness as /* VP_OTHER_ACCESS: <file:line> <why the state is reachable> */. "
        "This is asked once: left unsettled, the violation stays in V (M bounds the object at every dereference) "
        "and the contract records the site.",
    "COVERAGE_REDUCED":
        "The edit makes the symbolic run cover fewer lines of the function under test than an earlier round's best "
        "harness did; the lost lines are named. A harness may not cut exploration short to meet the checks. Lines on "
        "the slice, a patch's changed lines or the PoC's path must stay covered; another line may be given up only "
        "with the reason stated in the harness as /* VP_COVERAGE_REDUCED: <why> */.",
    "BRANCH_OUTCOME_NOT_REACHED":
        "A condition a patch inserts or changes is taken only one way on the harness: the outcome never taken is "
        "named with the patch and its line. Model the environment so both outcomes are reachable; at the last round "
        "the condition is reported as partly exercised.",
    "ENVIRONMENT_INCOMPLETE":
        "On some path the program dies on a null pointer that is not the target object: the environment leaves "
        "a location null where the program would fill it (an operand a call outside the analyzed code pushes, "
        "a pointer such a call returns). The faulting statement, the calls before it and a witness input are "
        "named; model the call that fills the location, a stub or a recorded result, so the path continues.",
    "CALL_PAST_RECORDING":
        "On some path of the run a replayed callee was called more often than the PoC run recorded; past its "
        "recording it returns a stub's zero, which no run of the program gives, so what the path does from there "
        "stands for no input. The callee and the counts are named; summarize it for this vulnerability (its own "
        "code, or a summary stub with constraint=definition, as the CALL SUMMARY block asks) instead of replaying it.",
    "COVERAGE_INCOMPLETE":
        "The symbolic run did not reach every line of the slice of the reported access and "
        "every line the patches change in the function's call tree. A line that no input "
        "reaches can say nothing about a patch that changes it. The missing lines are named "
        "below; make symbolic what decides whether they run.",
}

# Engine facts, raised in either phase; never shown to the agent.
ENGINE = {
    "SINK_ESCAPES_ANALYSIS":
        "The sink pointer leaves what the bound probe can follow in the candidate, "
        "so not every read derived from it was checked. This candidate cannot be "
        "judged by this experiment.",
    "CALL_NOT_OBSERVED":
        "The candidate calls a function this module only declares, and the "
        "vulnerable version does not call it. The postcondition compares the write "
        "set and the return value; a call that leaves the translation unit is not "
        "in either, so its effect cannot be compared and this candidate cannot be "
        "judged by this experiment.",
    "MEASUREMENT_INCONSISTENT":
        "The measurements contradict each other or the contract: the two versions "
        "differ, at the bound or in their effects, on a path where no changed block "
        "ran, or a crash was seen removed that the contract never recorded. The block "
        "diff, the observation capture, or a change the candidate made outside the "
        "diffed function is not what the experiment assumed, so the run cannot be "
        "read as a comparison of the two.",
    "PATHS_UNATTRIBUTED":
        "Paths ended in a way neither version accounts for, so the run cannot be "
        "read as a comparison of the two.",
    "RETURN_NOT_OBSERVED":
        "The two versions return different pointers and at least one points into memory the "
        "run does not know (neither window's block, registered pre-state nor a module global), "
        "so what it denotes is in neither write set and the return values cannot be compared, "
        "not even by their pointees. This candidate cannot be judged by this experiment.",
    "COUNT_INCOMPLETE":
        "Some paths could not be counted: their constraints were not written, or "
        "the counter did not return. The cells therefore do not partition the "
        "domain, and the impact cannot be read as covering it.",
    "COUNT_NOT_FITTED":
        "The contract bounds a size, so each cell was counted at several values of t and "
        "fitted as a polynomial in t, and the fit does not hold: the fit through the fit "
        "points misses the count at the check value, gives a value that is not a count at "
        "the real size, or a count at some t is not exact. The counts at each t stand for "
        "that t only, and no count at the real size is reported.",
    "COUNT_MISMATCH":
        "Every path the counter was given was counted, and the cells still do not sum "
        "to the domain. The classes are meant to partition it, so either paths never "
        "reached the counter, or two cells counted the same inputs, or a count is "
        "wrong. Read the exploration line of the phase before this one first: an "
        "exploration that ended PARTIAL lost paths of its own, and the shortfall is "
        "then those, not a defect in the counting.",
    "VIOLATION_LOST":
        "The contract recorded a path on which the vulnerable version reads past "
        "the bound, and this run did not reproduce it. The vulnerable version is "
        "the same code on the same pre-state whatever the candidate does, so "
        "something interfered with the measurement.",
    "ACCESS_NOT_CHECKABLE":
        "The module holds an access the object-gated check cannot cover: a load or "
        "store of a width the instrumentation does not know, a store the undo log "
        "does not see, an atomic, inline asm, or a function whose instrumentation "
        "is switched off. Nothing about it is measured; it is refused.",
    "CARVE_SHORT":
        "The candidate's change reads, writes or runs into an object the criteria-directed "
        "carve does not hold, so the differential comparison cannot see the change on it. "
        "The carve is widened once with the vulnerability's criteria plus the impact paths of "
        "every candidate (patch-blind: the contract's claim is unchanged) and the two "
        "versions are compared again. This names no defect of the candidate.",
    "CARVE_NO_TARGET":
        "The carve does not name the object the faulting access reads: the sanitizer report "
        "sizes no allocation (a SEGV on a wild address, say) and no criteria rule carved the "
        "access's object. The checker has no object to bound, so no round is run; a "
        "criteria-directed capture names it where the slice reaches it.",
    "DOMAIN_WIDTH":
        "The domain agent's gated plan names another number of deciding bytes than the run's input length; synthesis "
        "runs again at the plan's width. No defect of the harness.",
    "OUT_OF_SCOPE":
        "The report names no object (a segmentation fault on a wild address, say), so M has no object to check. "
        "The task is out of scope; no round is run.",
    "CARVE_EXTENT_TOO_LARGE":
        "The carved target object's size follows the input (a symbolic extent), but its size in "
        "the PoC run is larger than the largest backing the engine can give it, so no harness is "
        "materialized. The size follows; the task is undecided for this cause.",
    "CARVE_UNPLACED":
        "The carve's deciding bytes cannot be placed: the tool's own slice of the faulting "
        "access does not resolve to a location in the carved state (the reason follows). No "
        "harness is materialized and no round is run.",
    "CARVE_NEEDS_EXTENT":
        "allocator.json says the reported block belongs to the program's own allocator and "
        "names expressions for the object inside it that the faulting access indexes, and "
        "the carve has not measured them. The capture must be re-run so its probe evaluates "
        "allocator.json at the function's entry; no further round changes this.",
}

ENGINE["ASSERTION_NOT_FAILED"] = (
    "The sanitizer reproduces the report through the harness, but the assertion M does not "
    "fail on the reported input: the checker misses the access, a fault of the tool.")

ENGINE["POC_CONTRADICTS"] = (
    "The symbolic run says the candidate still crashes, and the harness, replayed natively on "
    "the contract's reported input with the candidate in place, still violates the bound on "
    "it, while the reported PoC run on the candidate in the program's own image does not "
    "reproduce the report. The harness's pre-state is not the program's, so the verdict is "
    "a defect of the harness for this task, not a fact about the candidate.")

ENGINE["LOCAL_OBJECT_RESIZED"] = (
    "The object the contract bounds is a local of the function under test, and the candidate "
    "declares that local with another size. The engine's object, and the assertion M on it, "
    "are the vulnerable module's, so an access the candidate's own larger local admits would "
    "count as a violation, and a smaller one would hide one. The candidate is not judged.")

ENGINE["ENGINE_CAPACITY"] = (
    "A table of the engine itself filled during the run, so the pre-state could not be restored and the "
    "run cannot be read as a comparison of the two versions. The harness cannot reach this: it is the "
    "engine's capacity, not an object the harness failed to register. The detail names the table and the "
    "paths it cost.")

ENGINE["CANDIDATE_NO_BUILD"] = (
    "The program built with the candidate's function does not build, so the candidate has no PoC run and no "
    "harness of its own; a candidate is judged only on its own harness, so it is left undecided.")

ENGINE["CANDIDATE_HARNESS_NOT_ADMITTED"] = (
    "No harness of the candidate's own was admitted: its PoC run's capture could not be put over the "
    "contract's locked parts, or the harness could not be checked against its PoC run. A candidate is "
    "judged only on its own harness (never on the vulnerable version's), so it is left undecided; the "
    "detail names why.")

ENGINE["CANDIDATE_DELTA_NOT_REACHED"] = (
    "The candidate's own harness does not reach every line of the vulnerable version its change touches that "
    "the contract's harness reaches, so the comparison would say nothing about the change; the candidate is "
    "left undecided, never passed. The detail names the lines.")

ENGINE["VIOLATION_NOT_ATTRIBUTABLE"] = (
    "The candidate reads past the declared bound, on no such path did the vulnerable version run, and crashes "
    "were seen removed on other paths. So the fix works where it was measured, nothing measured says the "
    "reported bug survives, and a regression cannot be recorded either, since that is a comparison and the "
    "vulnerable side is missing on every violating path. Neither label is earned and the candidate is left "
    "undecided. Where no crash was seen removed this does not apply and the violation stands as it is.")

ENGINE["REPLAY_WRITE_PAST_RECORD"] = (
    "A call outside the analysis boundary is replayed from its recording, and on some path a write it "
    "recorded would extend past the recorded object it lands in (not the target object, whose writes M "
    "checks). Applying it would write memory the pre-state does not hold, skipping it would drop an effect "
    "of the call, so those paths end with this cause and the candidate is left undecided.")

ENGINE["REPLAY_ARG_MISMATCH"] = (
    "A call outside the analysis boundary is replayed from its recording, and on some path it receives arguments "
    "other than the ones its result was recorded with, so the recorded result answers another call. The "
    "environment cannot continue such a path faithfully: it is unexplored, its inputs are uncounted, and the "
    "other paths decide.")

ENGINE["MODULE_HEADER_INCLUDER_AMBIGUOUS"] = (
    "The function is defined in a header that compiles only inside the unit that includes it, and neither the "
    "crash frame's compile unit (the fuzzer's debug info) nor the build's link set names exactly one includer, "
    "so no module was built (header_module.py); the task is undecided with this cause.")

ALL = {**HARNESS, **ENGINE}

# Operator-facing statuses the drivers print when a budget runs out. Not signals:
# they name no defect of the experiment and never reach the agent.
STATUS = {
    "AGENT_UNAVAILABLE":
        "The agent cannot be called, so no further round is run. The claude CLI is not "
        "installed or not logged in, or an OpenAI-compatible endpoint or its model is not "
        "named, or the endpoint answers with an error.",
    "AGENT_RATE_LIMITED":
        "An agent call met the account's usage cap and the waits for it to lift ran out. Nothing "
        "was decided about the program or the candidate; the run is repeated once the cap lifts.",
    "SYNTHESIS_BUDGET_EXHAUSTED":
        "The agent's round budget ran out before a contract was admitted.",
    "UNDECIDED":
        "The contract synthesis loop ended (its round cap, its cost cap, or a fact no round can "
        "change) and no round met V (a violation of M at the reported access), VAL (every "
        "violating input crashes natively under the sanitizer at the reported line) and C4 "
        "(the PoC reproduces natively at the real size). The cause names the criterion that "
        "failed; every candidate of the task is left without a verdict.",
    "OBJECT_SIZE_FIXED":
        "The reported object is a stack or global object, its size the program's and "
        "not the input's, and the engine has no derivation for this target that would "
        "size the object from the report and give the input memory of its own. A domain "
        "of another size cannot stand for the object, so no round was run.",
    "OBJECT_IS_LOCAL":
        "The reported object is a local of the function under test, which the module's "
        "own reading of the access confirms, and local_rewrite.py cannot rewrite the "
        "vulnerable module so that the engine's object takes the local's place, for the "
        "reason given with the line that stops it. No round was run.",
    "CANDIDATE_VISIBLE":
        "A tree the agent can reach, through its file tools or the call sites the prompt "
        "quotes, holds a copy of a candidate or a patch, the function under test as a "
        "candidate defines it, or a diff with a candidate's or a patch's changed lines; or "
        "an agent-written harness or closure pulls a candidate or a patch into a phase-1 "
        "compile, by an include or a named file. Contract synthesis is patch-blind, so no "
        "round was run.",
    "ANALYSIS_BUDGET_EXHAUSTED":
        "The symbolic exploration stopped at its time or memory limit; the verdict "
        "rests on the paths seen and is marked INCOMPLETE.",
    "PATCH_NOT_EXERCISED":
        "No path of the contract ran the candidate's changed code, so its functionality "
        "counts say nothing about the change. Not a verdict: the counts stand as measured.",
    "UNCHANGED_PROGRAM":
        "The candidate changes no block of the function under test, so it is the vulnerable "
        "program; its counts are reported as they are, with no change to exercise.",
    "IMPACT_NOT_EXTENDED":
        "The contract could not be extended with the bytes this candidate's change decides on, or the "
        "extension was not admitted, so this candidate is judged on C_vul. Each candidate is extended "
        "on its own, so the others are unaffected.",
    "IMPACT_CLAIM_CHANGED":
        "Extending C_vul with the bytes this candidate's change decides on would change its checker or "
        "target object; the extension may only grow the domain, so this candidate is "
        "judged on C_vul.",
    "IMPACT_AGENT_PARTS_NOT_CARRIED":
        "The agent's edits of C_vul's harness could not be applied to the extension's harness, so the "
        "extension is not admitted and this candidate is judged on C_vul.",
    "COUNT_BUDGET_EXHAUSTED":
        "The model counter hit its time limit on some path; the verdict stands and "
        "every cell is a lower bound.",
}

# The agent's whole vocabulary. synthesize.py asserts against it before prompting.
AGENT_VISIBLE = frozenset(HARNESS)

# Sent back to contract synthesis to re-derive; a harness defect only if it reproduces there.
RECHECKABLE = frozenset({"HARNESS_UNSOUND", "NARROW_DOMAIN", "INPUT_PINNED"})


def text(signal: str) -> str:
    return ALL[signal]


def agent_visible(signal: str) -> bool:
    return signal in AGENT_VISIBLE
