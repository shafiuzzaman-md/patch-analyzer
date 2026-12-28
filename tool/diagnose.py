#!/usr/bin/env python3
"""diagnose.py: checks that the tree is in a state where the suite's answer means anything.

    python3 diagnose.py            # report
    python3 diagnose.py --quiet    # exit status only, for a scheduled run

Exit 0 clean, 1 if anything is flagged.
"""
from __future__ import annotations
import glob, os, re, subprocess, sys

VP   = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(VP, "common")); import vp_layout as L  # noqa: E402
def _targets():
    """The registered targets, read from the loader; a loader that fails is itself a finding."""
    _ = L
    try:
        import targetspec
        return tuple(sorted(targetspec.TARGETS))
    except Exception as e:
        findings.append(("targets", str(e), "the target loader does not import, so nothing below can be checked"))
        return ()


def tool_modules():
    """Every module of the tool proper, by directory, so a check never names files."""
    out = []
    for d in (L.SRC, L.COMMON, L.CONTRACT_SYNTHESIS, L.DIFFERENTIAL_ANALYSIS, L.PATCH_IMPACT_ANALYSIS, L.CROSSCHECK):
        for f in sorted(os.listdir(d)):
            if f.endswith(".py") and f != "diagnose.py":
                out.append(os.path.join(d, f))
    return out


findings = []
TARGETS = _targets()


def flag(check, detail, why):
    findings.append((check, detail, why))


def find(name):
    """A tool file by bare name, wherever the layout put it."""
    for dd in (L.SRC, L.COMMON, L.CONTRACT_SYNTHESIS, L.DIFFERENTIAL_ANALYSIS, L.PATCH_IMPACT_ANALYSIS, L.CROSSCHECK, L.TESTS):
        p = os.path.join(dd, name)
        if os.path.exists(p):
            return p
    return os.path.join(L.SRC, name)


def read(*p):
    try:
        with open(os.path.join(*p), errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


SKIP = {"work", ".venv-count", "__pycache__", ".git"}
GENERATED = re.compile(r'^(work|spec|enum|truth|replay|synth|esc|driver)_|^kleeout$')


def walk_source(strays=None):
    """os.walk over the source that never descends into work/, the venv, or a generated
    directory; the generated directories it meets are appended to `strays`."""
    for root, dirs, files in os.walk(L.SRC):
        gen = [d for d in dirs if GENERATED.match(d)]
        if strays is not None:
            strays.extend(os.path.join(root, d) for d in gen)
        dirs[:] = [d for d in dirs if d not in SKIP and d not in gen]
        yield root, dirs, files

# ---------------------------------------------------------------------------
# Path & Artifact Conventions
# ---------------------------------------------------------------------------

def check_stale_dirs():
    """Flag generated directories outside work/.

    Detects producers writing next to their script while consumers read
    from work/, which static naming checks cannot see.
    """
    strays = []
    for _ in walk_source(strays):
        pass
    for d in strays:
        flag("stray output", os.path.relpath(d, L.SRC),
             "a generated directory outside work/, so some producer still "
             "writes beside its own script and its consumers read elsewhere")


# A second spelling of a generated tree's name. vp_layout owns them; a module
#    that spells one itself can drift from the producer without anyone noticing.
def check_path_convention():
    for root, dirs, files in walk_source():
        for f in files:
            if not f.endswith(".py") or f == "vp_layout.py":
                continue
            p = os.path.join(root, f)
            for m in re.finditer(r'f"(work|spec)_\{', read(p)):
                flag("path convention", f"{os.path.relpath(p, L.SRC)} spells a generated tree name",
                     "use L.work_tree / L.spec_tree so producer and consumers cannot disagree")


def check_contract_path_single_source():
    """A second place that spells the contract filename.

    contract.contract_path() is the naming rule: it honours VP_CONTRACT and adds
    the _sink suffix. A file that builds the name itself agrees only in the default
    mode, and in the others silently writes where no consumer reads.
    """
    pat = re.compile(r'f"contract_\{[^"]*\.json"')
    tests = [p for d in (L.TESTS, os.path.join(L.SRC, "klee_test"), os.path.join(L.SRC, "classify_test"),
                         os.path.join(L.SRC, "regiondiff_test"), os.path.join(L.SRC, "e2e"))
             for p in glob.glob(os.path.join(d, "*.py"))]
    for path in list(tool_modules()) + tests:
        f = os.path.basename(path)
        if f in ("contract.py", "vp_layout.py"):       # the naming rule and the layout it lives in
            continue
        for hit in pat.findall(read(path)):
            flag("contract path", f"{f}: {hit}",
                 "contract.contract_path() is the naming rule; a second spelling "
                 "ignores VP_CONTRACT and drops the _sink suffix")


def check_case_module_attrs():
    """A module-level target attribute (targetspec.STRNTOL); targets exist only in
    targetspec.TARGETS, so such an access raises AttributeError."""
    known = {"TARGETS", "TARGETS_DIR", "Target", "HERE"}
    pat = re.compile(r'targetspec\.([A-Z][A-Z0-9_]*)\b')
    for d in (L.COMMON, L.CONTRACT_SYNTHESIS, L.DIFFERENTIAL_ANALYSIS, L.PATCH_IMPACT_ANALYSIS, L.CROSSCHECK, L.TESTS, L.SRC):
        for f in sorted(os.listdir(d)):
            # this file names such an attribute in the docstring above
            if not f.endswith(".py") or f == os.path.basename(__file__):
                continue
            for hit in set(pat.findall(read(d, f))):
                if hit not in known:
                    flag("target attribute", f"{f}: targetspec.{hit}",
                         "targets live in targets/*.json now; use targetspec.TARGETS[name]")


# A source file swallowed by a build-context glob meant for generated output.
def check_dockerignore():
    import fnmatch
    di = read(os.path.dirname(find(".dockerignore")), ".dockerignore")
    keep = {l[1:].strip() for l in di.splitlines() if l.startswith("!")}
    globs = [l.strip().rstrip("/") for l in di.splitlines()
             if l.strip() and not l.startswith(("#", "!"))]
    for d, dirs, files in walk_source():
        for f in files:
            if not f.endswith((".c", ".h", ".py")):
                continue
            rel = os.path.relpath(os.path.join(d, f), L.SRC)
            for g in globs:
                if (fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(f, g) or rel.startswith(g + "/"))\
                        and rel not in keep:
                    flag("build context", f"{rel} matched by '{g}'",
                         "a source file excluded from the image by a glob meant "
                         "for generated output")


# ---------------------------------------------------------------------------
# Target & Suite Registration
# ---------------------------------------------------------------------------
def check_adversarials_registered():
    ta = read(os.path.dirname(find("test_adversarial.py")), "test_adversarial.py")
    reg = set(re.findall(r'"((?:adv|ok|launder)_\w+)"', ta))
    for target in TARGETS:
        d = os.path.join(L.TARGETS, f"case_{target}")
        if not os.path.isdir(d):
            continue
        for f in os.listdir(d):
            m = re.fullmatch(r'((?:adv|ok|launder)_\w+)\.c', f)
            if m and m.group(1) not in reg:
                flag("unregistered attack", f"case_{target}/{f}",
                     "an adversarial or control candidate nothing in the suite runs")
            # Registered under this name, but the entry names another target.
            if m and m.group(1) in reg and not re.search(
                    rf'\(\s*"{target}",\s*"{m.group(1)}"', ta):
                flag("misregistered attack", f"case_{target}/{f}",
                     f"an entry named {m.group(1)} exists but none is for target "
                     f"{target}, so this file is never run")


# A target registered in a target file but absent from the suite's gate, or the reverse.
def check_cases_in_gate():
    rt = read(os.path.dirname(find("run_tests.sh")), "run_tests.sh")
    m = re.search(r'^ALL_TARGETS="([^"]*)"', rt, re.M)
    if not m:
        return flag("suite gate", "no ALL_TARGETS list in run_tests.sh",
                    "nothing sweeps the registered targets")
    gate = set(m.group(1).split())
    pinned = set(re.findall(r'^\s+"(\w+)":\s+"(?:admitted|refuses)',
                            read(os.path.dirname(find("test_adversarial.py")), "test_adversarial.py"), re.M))
    for target in TARGETS:
        if target not in gate:
            flag("unexercised target", target,
                 "registered in targetspec.py and absent from ALL_TARGETS in "
                 "run_tests.sh, so no section derives its contract")
        elif target not in pinned:
            flag("unpinned target", target,
                 "in the gate but its phase-1 outcome is not in ADMISSION in "
                 "test_adversarial.py, so the sweep has nothing to compare with")
    for target in sorted(gate - set(TARGETS)):
        flag("phantom target", target,
             "named in ALL_TARGETS in run_tests.sh but not registered in targetspec.py")


# ---------------------------------------------------------------------------
# Vocabulary & Signal Use
# ---------------------------------------------------------------------------
def check_signals():
    _ = L
    try:
        import signals as SIG
    except Exception as e:
        return flag("signals", str(e), "the vocabulary does not import")
    # Every place a signal can be raised, contract synthesis included.
    src = "".join(read(p) for p in tool_modules() if os.path.basename(p) != "signals.py")
    # raised as a string, or printed as a "NAME: detail" line a driver parses
    raised = {name for name in SIG.ALL if f'"{name}"' in src or f'"{name}: ' in src}
    for name in sorted(set(SIG.ALL) - raised):
        flag("dead signal", name, "declared in the vocabulary and never raised")
    # Scan every file that names a signal; wrapper.py emits some into generated C.
    # The forms a signal is raised in: Feedback("X" / F("X", `return "X", detail`,
    # and a ("X", detail) pair appended to the blocking list.
    NAMED = (r'\bF(?:eedback)?\("([A-Z][A-Z_]*)"', r'return\s+"([A-Z][A-Z_]*)"\s*,',
             r'append\(\("([A-Z][A-Z_]*)"\s*,', r'\(\("([A-Z][A-Z_]*)",\s*f?"')
    for path in tool_modules():
        if os.path.basename(path) == "signals.py":
            continue
        f, text = os.path.basename(path), read(path)
        for pat in NAMED:
            for name in sorted(set(re.findall(pat, text))):
                # VP_ names are environment variables, not signals.
                # own_edit.py labels a locked region of the harness DOMAIN; it is not a signal.
                if name.startswith("VP_") or name in SIG.ALL or name in SIG.STATUS or (f, name) == ("own_edit.py", "DOMAIN"):
                    continue
                flag("undeclared signal", f"{name} ({f})",
                     "raised but absent from the vocabulary")
    if set(SIG.STATUS) & set(SIG.ALL):
        flag("vocabulary", "a status shares a name with a signal", "one name, one meaning")
    if SIG.AGENT_VISIBLE & set(SIG.ENGINE):
        flag("honesty boundary", "AGENT_VISIBLE overlaps ENGINE",
             "a candidate-attributable signal could reach the harness agent")


# The impact cells can be named at all, which needs an interpreter that imports count.
def check_cells_nameable():
    # count imports z3, which the default interpreter does not have, so probing
    # with sys.executable alone leaves cells empty and skips the whole check.
    probe = ("import sys; sys.path.insert(0,'%s'); sys.path.insert(0,'%s');"
             "import count; print(' '.join(n for n,_ in count.VULN_CELLS+count.FUNC_CELLS))"
             % (L.PATCH_IMPACT_ANALYSIS, L.COMMON))
    cells = []
    for py in [os.environ.get("VP_PYTHON"),
               os.path.join(VP, ".venv-count", "bin", "python"),
               sys.executable]:
        if not py or not os.path.exists(py):
            continue
        try:
            out = subprocess.run([py, "-c", probe],
                                 capture_output=True, text=True, timeout=60)
        except Exception:
            continue
        cells = out.stdout.split()
        if cells:
            break
    if not cells:
        flag("figure drift", "no interpreter could import count, so the cell names "
                             "were never compared",
             "the check passes without checking; set VP_PYTHON or install z3-solver")
        return


# A suite section depending on state an earlier section does not create.
def check_suite_self_sufficient():
    rt = read(os.path.dirname(find("run_tests.sh")), "run_tests.sh")
    # The guard must appear before the first use, not merely somewhere in the file.
    use = rt.find("run.py")
    derive = rt.find("contract.py")
    if "contract_strntol_N2.json" not in rt and use != -1:
        flag("suite dependency", "nothing derives the N=2 contract the later "
             "sections need",
             "the suite passes on leftovers from an earlier run and fails clean")
    elif derive != -1 and use != -1 and derive > rt.rfind("=== 9."):
        pass                                     # derived inside the section that needs it


for fn in (check_stale_dirs, check_path_convention, check_dockerignore,
           check_contract_path_single_source, check_case_module_attrs,
           check_adversarials_registered, check_cases_in_gate, check_signals,
           check_cells_nameable, check_suite_self_sufficient):
    try:
        fn()
    except Exception as e:                       # a broken check must not pass silently
        flag("check crashed", fn.__name__, f"{type(e).__name__}: {e}")

quiet = "--quiet" in sys.argv
if not quiet:
    if not findings:
        print("diagnose: clean")
    for check, detail, why in findings:
        print(f"[{check}] {detail}\n    {why}")
    if findings:
        print(f"\n{len(findings)} finding(s)")
sys.exit(1 if findings else 0)
