"""test_replay_report.py -- the replay's klee_report_error prints the runtime's reason before it aborts, so a replay
that stops names it instead of reading as a heap check."""
import os, sys, re, subprocess, tempfile, shutil
here = os.path.dirname(os.path.abspath(__file__))
src = open(os.path.join(here, "..", "contract_synthesis", "replaygen.py")).read()
shims = re.findall(r'void klee_report_error\(const char \*f, int l, const char \*m, const char \*s\)\n(\{\{.*?\}\})', src)
assert len(shims) == 2, shims
for s in shims:
    assert 'fprintf(stderr, "klee_report_error %s:%d: %s\\n"' in s and "abort()" in s, s
# the shim as it renders (the template's braces doubled), compiled and run
body = shims[0].replace("{{", "{").replace("}}", "}")
cc = shutil.which("clang") or shutil.which("cc") or shutil.which("gcc")
if cc:
    d = tempfile.mkdtemp()
    c = os.path.join(d, "t.c")
    open(c, "w").write('#include <stdio.h>\n#include <stdlib.h>\nvoid klee_report_error(const char *f, int l, const char *m, const char *s)\n'
                       + body + '\nint main(void){ klee_report_error("vp_undolog.c", 772, "not explored: more blocks", "x"); return 0; }\n')
    subprocess.run([cc, c, "-o", os.path.join(d, "t")], check=True)
    r = subprocess.run([os.path.join(d, "t")], capture_output=True, text=True)
    assert r.returncode < 0 and "klee_report_error vp_undolog.c:772: not explored: more blocks" in r.stderr, (r.returncode, r.stderr)
    shutil.rmtree(d, ignore_errors=True)
print("OK test_replay_report")
