#!/bin/bash
# The regression suite. Exits non-zero on the first failure.
# pipefail matters here: every step below pipes through tail or grep, and without
# it a failing test is reported as a passing suite.
set -eo pipefail
D="$(cd "$(dirname "$0")" && pwd)"
N=${VP_N:-3}
# The suite's target is strntol unless a section names another; never the one built last.
export VP_TARGET=${VP_TARGET:-strntol}
export VP_HARNESS=${VP_HARNESS:-reference}     # the suite never spends agent rounds
# The suite's targets carry no PoC capture of a candidate, so candidates are judged on the shared harness.
export VP_CANDIDATE_HARNESS=${VP_CANDIDATE_HARNESS:-shared}

# Sections 5 onward need KLEE. Without it the native components are still worth
# checking, so the suite says what it skipped instead of failing on a missing tool.
KLEE_BIN=${VP_KLEE:-$(command -v klee || echo klee)}
HAVE_KLEE=0
[ -x "$KLEE_BIN" ] && HAVE_KLEE=1

echo "=== 0. the source tree is in a state where the suite's answer means anything ==="
python3 "$D/diagnose.py"
python3 "$D/tests/test_main_guard_last.py" || exit 1
echo; echo "=== 1. undo log (checkpoint, restore, observation) ==="
sh "$D/runtime/test/run.sh"
echo; echo "=== 2. region diff (block-level IR) ==="
sh "$D/regiondiff_test/run.sh"
echo; echo "=== 2b. KLEE output readers (ktest, kleefacts) ==="
sh "$D/klee_test/run.sh"
echo; echo "=== 3. classifier (the honesty gate) ==="
python3 "$D/classify_test/test_classify.py"
echo "--- an unobserved call is one the write set cannot see, not any intrinsic"
python3 "$D/tests/test_external_calls.py"
echo "--- a direct call is direct whatever its return type"
python3 "$D/tests/test_callee_variadic.py"
echo "--- an indirect call escapes only if it can land on code the engine cannot see"
python3 "$D/tests/test_indirect_resolved.py"
echo "--- an error is attributed by the function under test's frame, never by a guess"
python3 "$D/tests/test_attribute.py"
echo "--- a KLEE that does not stop at its limit is killed and the run reads as halted"
python3 "$D/tests/test_hang.py"
echo "--- the composed callee compiles for every shape of return type"
python3 "$D/tests/test_return_shape.py"
echo "--- a ktest the kill left unreadable is a lost path, never a traceback"
python3 "$D/tests/test_truncated.py"
echo "--- a candidate cannot define what the harness defines"
python3 "$D/tests/test_shadow.py"
echo "--- a patch may add a static helper, never an external symbol"
python3 "$D/tests/test_added_symbols.py"
echo; echo "=== 4. native end-to-end (3 candidates, concrete) ==="
python3 "$D/e2e/run.py" patched.c   PATCH_VERIFIED    | tail -2
python3 "$D/e2e/run.py" overbroad.c FIXES_BUT_CHANGES | tail -2
python3 "$D/e2e/run.py" halffix.c   STILL_CRASHES     | tail -2

echo; echo "=== 4b. the one-command driver reports what its phases did ==="
# verify.py's exit status is the contract the README documents, so it is pinned
# apart from the phases: a refused contract, a missing candidate, no counting
# interpreter, a counter that dies, and a candidate run.py refuses by name. The
# checks that need no KLEE always run; the end-to-end ones say so when they skip.
python3 "$D/tests/test_driver.py" | tail -3
# A refiled run keeps nothing of the run filed there before it.
python3 "$D/tests/test_filing.py" || exit 1
# A run says which tool made it, including on a host that has no repository.
python3 "$D/tests/test_provenance.py" | tail -1
# And the knobs it was made under, VP_RZ among them.
python3 "$D/tests/test_run_knobs.py" | tail -1
# What the changed code needs of the object, the functionality side of the domain.
python3 "$D/tests/test_region_bytes.py" | tail -1
# And the source name that dependency is reported under.
python3 "$D/tests/test_dinames.py" | tail -1

if [ "$HAVE_KLEE" = "0" ]; then
  echo
  echo "=== 5-10 SKIPPED: no KLEE at $KLEE_BIN ==="
  echo "    Set VP_KLEE to the klee binary and VP_KLEE_INC to its include directory."
  echo "    The native components above passed; nothing symbolic was checked."
  echo
  echo "NATIVE TESTS PASSED (symbolic sections skipped)"
  exit 0
fi

echo; echo "=== 5. the agent cannot see the answer ==="
python3 "$D/tests/test_boundary.py" | tail -4

echo; echo "=== 5b. a contract is admitted only if the harness reproduces the reported crash ==="
python3 "$D/tests/test_poc.py" | tail -16
python3 "$D/tests/test_replay_record.py" | tail -1
python3 "$D/tests/test_replay_timeout.py" | tail -1

echo; echo "=== 5b'. a harness that enters the function twice is refused, never measured ==="
python3 "$D/tests/test_reenter.py"
echo "--- a harness that skips the call on some input is refused"
python3 "$D/tests/test_guard.py"
echo "--- a block no input can reach is not counted in the reported coverage"
python3 "$D/tests/test_block_coverage.py"
echo; echo "=== 5c. a domain the harness narrows is recorded, and every claim is scoped to it ==="
python3 "$D/tests/test_domain.py" | tail -16
python3 "$D/tests/test_specification.py" | tail -1

echo; echo "=== 6. contract synthesis: the agent writes the harness, the engine judges it ==="
echo "--- a scripted proposer, so the signals are exercised without a model"
python3 "$D/contract_synthesis/synthesize.py" "$N" --scripted --rounds 6 | tail -9
echo "--- an agent whose reply is an API error ends the run as AGENT_UNAVAILABLE, not as an exhausted budget"
python3 "$D/tests/test_agent_error.py"
echo "--- an API 500 is waited out; a terminal agent error still ends the run"
python3 "$D/tests/test_server_error_retry.py"
echo "--- a run that ended AGENT_UNAVAILABLE resumes with the rounds it already spent"
python3 "$D/tests/test_resume.py"
echo "--- the round budget runs out one round short of admission"
python3 "$D/tests/test_rounds.py" | tail -8
echo "--- a run that repeats itself is stopped, and wasted rounds are answered before they are spent"
python3 "$D/tests/test_cycling.py"
python3 "$D/tests/test_loop_waste.py"

echo; echo "=== the escalated budget: a round the driver killed with the solver stuck ==="
python3 "$D/tests/test_budget_escalation.py"
python3 "$D/tests/test_klee_limits.py"
python3 "$D/tests/test_stuck_round_rerun.py"
python3 "$D/tests/test_unaccounted_path_uncounted.py"
python3 "$D/tests/test_unsound_reason_reported.py"
python3 "$D/tests/test_recorded_address_not_domain.py"
python3 "$D/tests/test_undo_capacity_spec_run.py"
python3 "$D/tests/test_redzone_violation_placed.py"
python3 "$D/tests/test_poc_violation_reproduction.py"
python3 "$D/tests/test_contract_width_fixed.py"
python3 "$D/tests/test_input_perturbation_located.py"
python3 "$D/tests/test_compiler_crash_retry.py"
python3 "$D/tests/test_own_view_no_real_callee_replay.py"
python3 "$D/tests/test_vul_measured_after_candidate_fault.py"
python3 "$D/tests/test_dropped_region_laid.py"
python3 "$D/tests/test_own_local.py"
python3 "$D/tests/test_notown_trigger.py"
python3 "$D/tests/test_other_access.py"
python3 "$D/tests/test_capacity_aside.py"
python3 "$D/tests/test_null_call.py"
python3 "$D/tests/test_driver_io.py"
python3 "$D/tests/test_val_sides.py"
python3 "$D/tests/test_candc.py"
python3 "$D/tests/test_elision.py"
python3 "$D/tests/test_replay_limit.py"
python3 "$D/tests/test_scratch.py"
python3 "$D/tests/test_probe_wording.py"
python3 "$D/tests/test_offset_any.py"
python3 "$D/tests/test_replay_alloc.py"
python3 "$D/tests/test_libc_case.py"
python3 "$D/tests/test_delta_summary.py"
python3 "$D/tests/test_object_site.py"
python3 "$D/tests/test_candidate_witness.py"
python3 "$D/tests/test_call_summary.py"
python3 "$D/tests/test_past_recording.py"
python3 "$D/tests/test_past_naming.py"
python3 "$D/tests/test_past_arm.py"
python3 "$D/tests/test_nested_region_laid.py"
python3 "$D/tests/test_replayed_interior_pointer_block.py"
python3 "$D/tests/test_promoted_warnings_build.py"
python3 "$D/tests/test_program_allocator_sized.py"
python3 "$D/tests/test_impact_holds_built_state.py"
python3 "$D/tests/test_returned_pointer_compare.py"
python3 "$D/tests/test_return_pointee.py"
python3 "$D/tests/test_replayed_call_other_arguments.py"
python3 "$D/tests/test_enumeration_dead_bytes.py"
python3 "$D/tests/test_integer_argument_extent.py"
python3 "$D/tests/test_index_byte_bounded.py"
python3 "$D/tests/test_window_memory_kept.py"
python3 "$D/tests/test_native_access_leaves_allocation.py"
python3 "$D/tests/test_predicate_return_leaf.py"
python3 "$D/tests/test_counting_return_leaf_extent.py"
python3 "$D/tests/test_broken_pair_not_locked.py"
python3 "$D/tests/test_replayed_realloc_in_place.py"
python3 "$D/tests/test_admitted_contract_written.py"
python3 "$D/tests/test_probe_promoted_warnings.py"
python3 "$D/tests/test_module_build_configuration.py"
python3 "$D/tests/test_standin_state_and_leaf_calls.py"
python3 "$D/tests/test_replayed_leaf_effects.py"
python3 "$D/tests/test_freed_block_stays_allocated.py"
python3 "$D/tests/test_klee_optimize_array.py"
python3 "$D/tests/test_append_copy_write_access.py"
python3 "$D/tests/test_report_located_object.py"
python3 "$D/tests/test_module_pruned_definitions.py"
echo "--- a name nothing defines is SYMBOL_UNDEFINED, not NO_SYMBOLIC_WORK"
python3 "$D/tests/test_undefined_symbol.py"
echo "--- the prompt carries the reference harness, the program's own crashing call, and the found input"
python3 "$D/tests/test_skeleton_prompt.py"
python3 "$D/tests/test_witness_prompt.py"
python3 "$D/tests/test_poc_prompt.py"
echo "--- a READY environment derived once the closure exists is written to the target's file"
python3 "$D/tests/test_save_environment.py"
echo "--- the environment is derived again until both parts are, and a derived checker is kept"
python3 "$D/tests/test_env_rederive.py"
echo "--- a reported local of the function is taken from the engine by the loop, in every version alike"
python3 "$D/tests/test_local_object.py"
echo "--- the prompt shows how the program calls the function, so the harness keeps the callers' preconditions"
python3 "$D/tests/test_callers_prompt.py"
echo "--- every prompt of the loop carries the call sites: resumed, over a wider domain, after the environment is derived again"
python3 "$D/tests/test_callers_loop.py"
echo "--- validation records where the vulnerable version faults, by line"
python3 "$D/tests/test_fault_lines.py"
echo "--- the native replay tolerates what the function writes to standard output"
python3 "$D/tests/test_replay_output.py"
echo "--- the native drivers answer on a stream of their own, and the program's bytes are read leniently"
python3 "$D/tests/test_program_output.py"
echo "--- a replay that exits 0 part way is reported as stopped, never as a witness line it could not take"
python3 "$D/tests/test_short_answer.py"
echo "--- a stub is validated against its callee's own code on the witnesses on which M fails"
python3 "$D/tests/test_stub_validation.py"
echo "--- a violation the candidate has only under a stub is set aside under enforce"
python3 "$D/tests/test_stub_aside.py"
echo "--- a contract names the stood-in callees that decide the faulting access"
python3 "$D/tests/test_stand_ins.py"

echo; echo "=== 6b. a target is derived from the tool's three inputs ==="
python3 "$D/tests/test_parse_diff.py"
python3 "$D/tests/test_patch_drift.py"
python3 "$D/tests/test_from_task_units.py"
# The stack object is the one the access offset falls in or runs off, not the first one marked.
python3 "$D/tests/test_stack_object.py" | tail -1
# A bound can end on the object that was measured, where the report gives no size.
python3 "$D/tests/test_measured_bound.py" | tail -1
# The derived hint on whether the input is the object's bytes follows the slice, READY or not.
python3 "$D/tests/test_input_is_object.py" | tail -1
# The layout itself is the harness's declaration, VP_INPUT_LAYOUT.
python3 "$D/tests/test_harness_layout.py" | tail -1
# Where the input sits follows that declaration and the object's size.
python3 "$D/tests/test_input_placement.py" | tail -1
# The carve-based harness: the pre-state is the real one carved from the PoC run, only the
# deciding bytes symbolic, the scan terminator kept concrete (CarveProposer, no agent).
python3 "$D/tests/test_materialize.py" | tail -1
python3 "$D/tests/test_carve_fixtures.py" | tail -1
python3 "$D/tests/test_carve_rz.py" | tail -1
# A block of the program's own allocator is not the object: the agent names the object, the
# capture measures it, the tool validates it and makes it the sink object (allocator.py).
python3 "$D/tests/test_allocator.py" | tail -1
# The one contract every candidate is judged on: C_vul's claim, extended once with the bytes
# the candidates' changes decide on.
python3 "$D/tests/test_impact_contract.py" | tail -1
# The deciding bytes of an access that is not one loaded index (leaves) and the domain bounded at
# the access (vp_dynamic_bound).
python3 "$D/tests/test_leaves.py" | tail -1
python3 "$D/tests/test_call_replay.py" | tail -1
# The carve is directed by the vulnerability's criteria, not reachability: the typed access
# path -> follow-rule mapping, the link-only probe over a synthetic heap, the gate scoped to
# the target object (criteria carving; no ARVO image).
python3 "$D/tests/test_carvecrit.py" | tail -1
python3 "$D/tests/test_carve_criteria.py" | tail -1
python3 "$D/tests/test_gate_scope.py" | tail -1
# The PoC search replays the symbolic run's witnesses before its random draws.
python3 "$D/tests/test_witness_poc.py" | tail -1
# It tries the project's own PoC, the length the report implies, and the parser's own literals.
python3 "$D/tests/test_witness_seed.py" | tail -1
python3 "$D/tests/test_poc_lengths.py" | tail -1
python3 "$D/tests/test_literal_seeds.py" | tail -1
# A local of the function under test takes the engine's object in every version alike.
python3 "$D/tests/test_local_rewrite.py" | tail -1
python3 "$D/tests/test_macro_param.py" | tail -1
# The agent reads the program through the tool's own tools, confined to the program's tree.
python3 "$D/tests/test_agent_tools.py" || exit 1
python3 "$D/tests/test_phase1_tools.py" || exit 1
# Synthesis is patch-blind: no round starts while a readable tree holds a candidate, and no
# agent-written harness or closure may pull a candidate or a patch into a phase-1 compile.
python3 "$D/tests/test_blind_guard.py" || exit 1
# The same rounds and tools through any OpenAI-compatible endpoint, a local fake playing the model.
python3 "$D/tests/test_openai_agent.py" || exit 1
# The project's headers and flags: real headers over another platform's, relative -I kept, no walk forever.
python3 "$D/tests/test_platform_includes.py" || exit 1
python3 "$D/tests/test_captured_build.py" || exit 1
# The entry of F the capture carves is the one live at the fault, also after carriage-return progress output.
python3 "$D/tests/test_live_entry.py" || exit 1
python3 "$D/tests/test_project_env_walk.py" || exit 1
# A read before the object is seen by the object-gated runtime: its object has a leading redzone.
python3 "$D/tests/test_underflow.py" || exit 1
# The crashing input is searched for through the harness when the target has none.
python3 "$D/tests/test_loop_search.py" || exit 1
# The closure is the agent's second deliverable; the compiler's error is the loop's first feedback.
python3 "$D/tests/test_closure.py" || exit 1
# The linker's own lines, which name the symbol, survive the build-error filter.
python3 "$D/tests/test_link_errors.py" || exit 1
# What the engine stands in, and what a call may leave the module for.
python3 "$D/tests/test_stubs.py" || exit 1
python3 "$D/tests/test_stub_globals.py" || exit 1
python3 "$D/tests/test_opaque_scalar.py" || exit 1
python3 "$D/tests/test_from_task.py" | tail -12

echo; echo "=== 7. differential analysis on real libgit2 code ==="
for c in "patched PATCH_VERIFIED" "overbroad FIXES_BUT_CHANGES" \
         "halffix STILL_CRASHES"  "noop STILL_CRASHES"; do
  set -- $c
  printf '%-12s ' "$1"
  python3 "$D/differential_analysis/run.py" "$1" "$2" "$N" | tail -1
done
python3 "$D/tests/test_module_symbols.py" | tail -1

echo; echo "=== 8. candidates written to make the tool lie ==="
# Every attack and every correct patch, each beside the hardware's own label. The
# output is the table, shown whole.
python3 "$D/tests/test_adversarial.py"

echo; echo "=== 9. the symbolic engine agrees with brute force ==="
# Sections 9 through 12 need the N=2 contract; derived here so the suite never
# depends on a leftover.
if [ ! -f "${VP_WORK_ROOT:-$D/work}/contract_strntol_N2.json" ]; then
  echo "     (deriving the N=2 contract this section needs)"
  python3 "$D/contract_synthesis/contract.py" 2 > /dev/null || { echo "N=2 CONTRACT FAILED"; exit 1; }
fi
for c in patched overbroad halffix noop; do
  # The judging run's output is kept and its failure reported here, not left to
  # enumerate.py further down finding nothing to compare against.
  _judge=$(VP_ZERO_SLACK=1 python3 "$D/differential_analysis/run.py" "$c" - 2 2>&1) || {
    echo "JUDGING RUN FAILED for $c"; echo "$_judge" | tail -20; exit 1; }
  printf '%-12s ' "$c"
  # Keep the output, so a failure says why, also in a container build log where
  # the run cannot be repeated by hand.
  _enum=$(python3 "$D/crosscheck/enumerate.py" "$c" 2 2>&1) || true
  echo "$_enum" | grep -E 'classified the same way' \
    || { echo "CROSS-CHECK FAILED"; echo "$_enum" | tail -20; exit 1; }
done

echo; echo "=== 10. a run that is cut short stays honest ==="
python3 "$D/tests/test_incomplete.py" | tail -6

echo; echo "=== 11. a finding is re-asked one frame up ==="
# Two symbolic runs per candidate, so this is the slowest section. VP_SKIP_ESC=1
# leaves it out when iterating on something else.
if [ -n "$VP_SKIP_ESC" ]; then
  echo "SKIPPED (VP_SKIP_ESC set)"
else
  python3 "$D/tests/test_escalate.py" | tail -9
fi

echo; echo "=== 12. the model count agrees with brute force ==="
# The counting pass needs z3. Where it is absent the suite says so rather than
# quietly checking less than it claims to.
PY_COUNT=""
for p in "$VP_PYTHON" "$D/.venv-count/bin/python" python3; do
  [ -n "$p" ] && "$p" -c 'import z3' >/dev/null 2>&1 && { PY_COUNT="$p"; break; }
done
# A short count names the phase that fell short, and its cells line parses, neither needing z3.
python3 "$D/tests/test_count_status.py" | tail -1
python3 "$D/tests/test_cells_line.py" | tail -1
if [ -z "$PY_COUNT" ]; then
  echo "SKIPPED: no interpreter with z3. Set VP_PYTHON, or create $D/.venv-count."
else
  # A pinned prefix domain puts one constraint per pinned byte on the path condition,
  # which nests deeper than the interpreter's default stack allows.
  "$PY_COUNT" "$D/tests/test_deep_formula.py" | tail -1
  # A constant table read at a symbolic index is constants, and an unfixed index is counted over its positions.
  "$PY_COUNT" "$D/tests/test_const_arrays.py" | tail -1
  "$PY_COUNT" "$D/tests/test_symbolic_index.py" | tail -1
  # A constant tseitin-cnf leaves in a clause is pinned, not a free variable.
  "$PY_COUNT" "$D/tests/test_cnf_constants.py" | tail -1
  # The vulnerability cells are counted exactly, the functionality cells approximately and within bound.
  "$PY_COUNT" "$D/tests/test_counter_split.py" | tail -1
  "$PY_COUNT" "$D/tests/test_approx_agrees.py" | tail -1
  "$PY_COUNT" "$D/tests/test_count_fallback.py" | tail -1
  "$PY_COUNT" "$D/tests/test_spec_split.py" | tail -1
  # VP_COUNT_TIME bounds the whole count of a path.
  "$PY_COUNT" "$D/tests/test_count_time.py" | tail -1
  # one cell of a count.py cells line: cell "$cells" removed
  cell() { echo "$1" | tr ' ' '\n' | sed -n "s/^$2=//p"; }
  for c in patched halffix noop; do
    VP_ZERO_SLACK=1 python3 "$D/differential_analysis/run.py" "$c" PATCH_VERIFIED 2 >/dev/null 2>&1 || true
    cells=$("$PY_COUNT" "$D/patch_impact_analysis/count.py" "$c" 2 | grep -m1 '^cells ')
    [ -n "$cells" ] || { echo "  FAIL: $c: count.py printed no cells line"; exit 1; }
    a="$(cell "$cells" removed) $(cell "$cells" divergent) $(cell "$cells" remaining) "
    b=$(python3 "$D/crosscheck/enumerate.py" "$c" 2 | grep -E 'crashing inputs|behaviour changed|still crash' \
        | grep -oE '[0-9]+$' | tr '\n' ' ')
    if [ "$a" = "$b" ]; then printf '  ok:   %-10s counted %s= enumerated\n' "$c" "$a"
    else printf '  FAIL: %-10s counted [%s] but enumerated [%s]\n' "$c" "$a" "$b"; exit 1; fi
    # The six cells partition the domain, so they have to sum to it. This is the
    # only check that no path was dropped between the run and the count.
    if [ "$(cell "$cells" total)" = "$(cell "$cells" domain)" ]; then
      printf '  ok:   %-10s the six cells sum to the domain (%s)\n' "$c" "$(cell "$cells" total)"
    else
      printf '  FAIL: %-10s cells sum to %s, domain is %s\n' "$c" "$(cell "$cells" total)" "$(cell "$cells" domain)"; exit 1
    fi
  done
  # A run that reached no verdict must stop the count. Its paths still carry
  # constraints, so counting them would produce numbers that look like an answer.
  "$PY_COUNT" "$D/tests/test_countgate.py" || exit 1
  # An estimate in divergent or equivalent is held to its error bound against the domain, not to
  # equality; a violation cell is counted exactly, and a partial exploration stays partial.
  "$PY_COUNT" "$D/tests/test_count_estimate.py" || exit 1
  # The slack past the declared end is pinned by the engine, whatever the harness does.
  "$PY_COUNT" "$D/tests/test_slack.py" || exit 1
  # Killed paths (tlv, scan, any zero-slack run) are convicted from the candidate's
  # window record, counted from their constraints, and re-measured against a guard page.
  VP_PYTHON="$PY_COUNT" python3 "$D/tests/test_record.py" | tail -14
fi

echo; echo "=== 13. every registered target, at N=2 ==="
# Written out rather than read from the target files, so registering a target and
# gating it stay two acts; diagnose.py flags one without the other. Each target's
# admission outcome is compared with the pinned one, and where it admits its
# candidates are judged and compared with the hardware.
ALL_TARGETS="alias arvo11007 arvo11633 arvo11657 arvo25885 callee cb deadstore exthelper flacrice hook msg oobw offbyone scan strntol tlv utf8 xmlenc"
for c in $ALL_TARGETS; do
  python3 "$D/tests/test_adversarial.py" --target "$c" 2 | grep -vE '^(ALL TESTS PASSED|$)' \
    || { echo "SWEEP FAILED for $c"; exit 1; }
done

echo; echo "=== 14. the object-gated runtime (VP_SINK_OBJECT=1) ==="
# The flag is set by the test itself, so the mode is exercised on every run. The
# splice is pinned at IR level first, without KLEE; then the strntol tripwire, the
# flag on/off A/B against groundtruth, and the write sink.
python3 "$D/tests/test_parity.py" | tail -3
python3 "$D/tests/test_sink.py" | tail -26
echo "--- the input has memory of its own: a witness replays as the bare line does"
python3 "$D/tests/test_input_own.py"
echo "--- a definition this build's preprocessor left out is named as that"
python3 "$D/tests/test_guarded_out.py"
echo "--- the checker's base and the report's object are the same thing"
python3 "$D/tests/test_checker_object.py"
echo "--- the module's allocators go to the runtime's window-aware ones"
python3 "$D/tests/test_allocator_interpose.py"
echo "--- a stand-in's own static pairs across the versions, whatever its name"
python3 "$D/tests/test_stand_in_static.py"
echo "--- a generated unit defines _GNU_SOURCE before it includes anything"
python3 "$D/tests/test_feature_macro.py"

echo "--- the tool's offset bound reads KLEE's Select, signed and xor'ed address forms and says why it refuses"
python3 "$D/tests/test_offset_forms.py"
echo; echo "=== 15. a callee writing through &local, and the harness entry scan ==="
python3 "$D/tests/test_locals.py" | tail -12

echo; echo "ALL TESTS PASSED"
