"""test_main_guard_last.py -- a module's __main__ block is its last top-level statement.

Run as a script, a module executes top to bottom, so a function defined below its __main__ block does
not exist yet when main() runs.
Ends with ALL TESTS PASSED."""
import ast, os, sys, warnings

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
warnings.simplefilter("ignore", SyntaxWarning)
fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


print("[nothing is defined below a module's __main__ block]")
guarded, late = 0, []
for root, dirs, files in os.walk(SRC):
    dirs[:] = [d for d in dirs if d not in ("work", "_build", "__pycache__")]
    for fn in sorted(files):
        if not fn.endswith(".py"):
            continue
        p = os.path.join(root, fn)
        try:
            body = ast.parse(open(p, encoding="utf-8", errors="surrogateescape").read()).body
        except SyntaxError:
            continue
        for i, node in enumerate(body):
            if isinstance(node, ast.If) and isinstance(node.test, ast.Compare) \
                    and getattr(node.test.left, "id", "") == "__name__":
                guarded += 1
                names = [m.name for m in body[i + 1:]
                         if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
                if names:
                    late.append(f"{os.path.relpath(p, SRC)}: {', '.join(names[:4])}")
check("the scan finds the modules that have a __main__ block", guarded > 10, guarded)
check("every __main__ block comes after the module's definitions", not late, "; ".join(late))

if fails:
    print(f"\n{len(fails)} CHECK(S) FAILED")
    sys.exit(1)
print("\nALL TESTS PASSED")
