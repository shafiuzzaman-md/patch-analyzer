#!/usr/bin/env python3
"""test_g2_names.py: every module-level name g2_try reads is bound before the OWN_HARNESS_NOT_LAID call in
run.py (where _PPOC would otherwise be unbound), and the later sites read the same values."""
import ast, os, sys

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:300]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


def module_bindings(tree):
    """Line numbers of the module-level statements that bind each name (assignments inside if/try/for/with count)."""
    out = {}
    for n in tree.body:
        names = []
        if isinstance(n, (ast.Import, ast.ImportFrom)):
            names = [(a.asname or a.name).split(".")[0] for a in n.names]
        elif isinstance(n, (ast.FunctionDef, ast.ClassDef)):
            names = [n.name]
        else:
            for m in ast.walk(n):
                if isinstance(m, ast.Assign):
                    names += [t.id for t in m.targets if isinstance(t, ast.Name)]
                elif isinstance(m, (ast.AugAssign, ast.AnnAssign)) and isinstance(m.target, ast.Name):
                    names.append(m.target.id)
        for t in names:
            out.setdefault(t, []).append(n.lineno)
    return out


with open(os.path.join(SRC, "differential_analysis", "run.py")) as fh:
    src = fh.read()
tree = ast.parse(src)
g2 = next((n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "g2_try"), None)
check("run.py defines g2_try at module level", g2 is not None)
calls = [n.lineno for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
         and n.func.id == "g2_try" and n.args and isinstance(n.args[0], ast.Attribute)
         and n.args[0].attr == "OWN_HARNESS_NOT_LAID"]
check("the OWN_HARNESS_NOT_LAID call is at module level", bool(calls), calls)
first_call = min(calls) if calls else 0
local = ({a.arg for a in g2.args.args} | {n.id for n in ast.walk(g2) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
         | {(a.asname or a.name).split(".")[0] for n in ast.walk(g2) if isinstance(n, (ast.Import, ast.ImportFrom))
            for a in n.names}) if g2 else set()
loads = sorted({n.id for n in ast.walk(g2) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)} - local) if g2 else []
bound = module_bindings(tree)
builtins = set(dir(__builtins__))
read_names = [nm for nm in loads if nm in bound]
check("g2_try reads module-level names (CAND_C and _PPOC among them)", {"CAND_C", "_PPOC"} <= set(read_names), read_names)
for nm in read_names:
    check(f"{nm} is bound before the OWN_HARNESS_NOT_LAID call", min(bound[nm]) < first_call,
          f"bound at {bound[nm]}, call at {first_call}")
unknown = [nm for nm in loads if nm not in bound and nm not in builtins]
check("every other name g2_try reads is a builtin", not unknown, unknown)
# the later sites still read the same _PPOC: one binding block, no second assignment with another source
ppoc_sites = bound.get("_PPOC", [])
check("_PPOC is bound in one try block only", len(set(ppoc_sites)) == 1, ppoc_sites)
check("the own-harness check still reads _PPOC", "own_harness.check(_PPOC, _ow)" in src)
check("the build's candidate_c still refines CAND_C", "CAND_C = info.get(\"candidate_c\") or CAND_C" in src)
print()
print("ALL TESTS PASSED" if not fails else f"{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
