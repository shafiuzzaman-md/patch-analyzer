#!/usr/bin/env python3
"""The escape analysis (probes.module_escapes) and the indirect-call dispatcher: the dispatcher calls the
replay the harness defines (vp_program_function, vp_rr_left, vp_rr_out, vp_rr_ret) and publishes its cut with
klee_print_expr (stubs.redirect_indirect); those calls are the engine's, not the program leaving the module, so
none is an escape (no CALL_LEAVES_MODULE for them). A program function calling klee_print_expr itself still
is one. Host clang.
Ends with ALL TESTS PASSED."""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis")]
import probes, stubs                                                    # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name)
    if not ok:
        fails.append(f"{name}: {str(detail)[:600]}")


if not shutil.which("clang-14"):
    print("SKIPPED: no clang-14"); sys.exit(0)
F = """struct rd { int (*get)(struct rd *, int, short *); int pos; };
void klee_print_expr(const char *, ...);
int G(int n) { klee_print_expr("n", n); return n; }
int F(struct rd *r, int n) {
    short side = 0;
    return r->get(r, n, &side) + side + G(n);
}
"""
tmp = tempfile.mkdtemp(prefix="vp_test_dispatcher_escapes_", dir=os.environ.get("TMPDIR"))
open(os.path.join(tmp, "f.c"), "w").write(F)
ll = subprocess.run(["clang-14", "-S", "-emit-llvm", "-g", "-O0", os.path.join(tmp, "f.c"), "-o", "-"],
                    capture_output=True, text=True).stdout
ms = {m["site"]: m for m in stubs.indirect_sites(ll, "F")}
check("F's call through r->get is a site", len(ms) == 1, str(sorted(ms)))
sites = {s: {"line": m["line"], "col": m["col"], "slot": m["slot"], "ftype": m["ftype"], "calls": 1,
             "targets": {"get_a": 1}, "unnamed": 0} for s, m in ms.items()}
for what, names in (("no record replayed (the cut only)", []),
                    ("the recorded target replayed", [s + ":get_a" for s in ms])):
    rll, n = stubs.redirect_indirect(ll, "F", sites, names)
    body = rll.split("define internal", 1)[-1]
    check(f"{what}: the site goes through a dispatcher that publishes its cut",
          n == 1 and "@klee_print_expr" in body and "@vp_program_function" in body, rll[-1500:])
    if names:
        check(f"{what}: the dispatcher replays it (vp_rr_left, vp_rr_out, vp_rr_ret)",
              "@vp_rr_left" in body and "@vp_rr_out" in body and "@vp_rr_ret" in body, body[:1500])
    esc, _ = probes.module_escapes(rll)
    # the dispatcher's call through the pointer is the program's own indirect call, an escape as it is in F
    # (engine.build_spec drops it where it resolves); its calls into the engine are none
    disp = [e for e in esc if e[1].startswith("vpic.") and e[0] != "indirect call"]
    own = [e for e in esc if e[0] == "call klee_print_expr" and e[1].startswith("G:")]
    check(f"{what}: no call the dispatcher makes into the engine is an escape", not disp, disp)
    check(f"{what}: a program function's own klee_print_expr still is one", len(own) == 1, esc)
shutil.rmtree(tmp, ignore_errors=True)
print("\nALL TESTS PASSED" if not fails else "\nFAILURES:\n" + "\n".join(fails))
sys.exit(1 if fails else 0)
