#!/usr/bin/env python3
"""The native replay driver allocates with libc's malloc and free, never with a macro the
program's closure makes of them (where closure.h defines malloc(n) as a callee the harness
replays, the macro would make the driver's target object a recorded result, possibly null).
A parenthesised name is not expanded by a function-like macro."""
import os, re, shutil, subprocess, sys, tempfile, types
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
sys.path.insert(0, L.CONTRACT_SYNTHESIS); import replaygen                         # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

t = types.SimpleNamespace(headers=[], ret="int", function="f", decl_params="const char *p, size_t n",
                          replay_call="f_vul((const char *)VPBUF, VPLEN);", call_args="p, n")
src = replaygen.generate_sink(t)
code = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
bare = [m.group(0) for m in re.finditer(r"(?<![\w)(])(malloc|calloc|realloc|free)\s*\(", code)]
check("the sink driver calls no allocator by its bare name", not bare, str(bare))
check("the sanitizer's object is libc's", "return (malloc)(size);" in src)
if shutil.which("clang-14"):
    d = tempfile.mkdtemp(prefix="vp_drv_")
    p = os.path.join(d, "m.c")
    # a closure's allocator macro, then the driver's way of calling malloc: libc's runs
    open(p, "w").write("#include <stdlib.h>\n#define malloc(n) bad_alloc(n)\n#define free(p) bad_free(p)\n"
                       "int main(void) { char *q = (malloc)(4); (free)(q); return q == 0; }\n")
    r = subprocess.run(["clang-14", "-w", p, "-o", os.path.join(d, "m")], capture_output=True, text=True)
    check("a parenthesised call reaches libc past the closure's macro", r.returncode == 0
          and subprocess.run([os.path.join(d, "m")]).returncode == 0, r.stderr[:300])
    shutil.rmtree(d, ignore_errors=True)
print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
