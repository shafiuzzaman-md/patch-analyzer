#!/usr/bin/env python3
"""A replayed write leaves the bytes the harness put the input into as they are.

  What a callee writes over the deciding bytes is the input's: the replay writes the recorded bytes around
  them, not over them (window plans and leaves plans alike), so the inputs do not all read the recorded
  bytes. A recorded write ending in NUL (a string, fgets's) keeps its terminator, so the input cannot make
  the string run off the buffer. Without input bytes in a region, the replay is the plain memcpy.

clang-14 for the native part (skipped without it). Ends with ALL TESTS PASSED.
"""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
import materialize                                                     # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name)
    if not ok:
        fails.append(f"{name}: {detail}")


cv = materialize.Carve({"format": "carve/v1", "target": "t", "function": "f", "target_region": 0,
                        "pointer_bytes": 8, "crash": {}, "args": [],
                        "regions": [{"id": 0, "size": 16, "base_addr": "4096", "role": "target",
                                     "bytes_inline": "be" * 16}],
                        "calls": {"records": {"fgets": [{"seq": 0, "line": 1, "ret": "",
                                                         "writes": [{"arg": 0, "off": 0, "hex": "000007"},
                                                                    {"arg": 1, "off": 0, "hex": "0000"}]}]}}},
                       "/nonexistent")
window = {"n": 2, "decide_region": 0, "decide_off": 0, "decide_len": 2}
leaves = {"n": 2, "parts": [{"kind": "region", "region": 0, "off": 1, "byte": 0}]}
check("input_bytes: the window, the leaves' bytes",
      materialize.input_bytes(cv, window) == [(0, 0, 2)] and materialize.input_bytes(cv, leaves) == [(0, 1, 1)])
txt = "\n".join(materialize.replay_runtime(cv, keep=materialize.input_bytes(cv, window))[0])
check("the recorded write goes through vp_rr_put", "vp_rr_put((char *)p + 0, w, 3);" in txt, txt[-700:])
plain = "\n".join(materialize.replay_runtime(cv)[0])
check("no input bytes: the plain memcpy", "memcpy((char *)p + 0, w, 3);" in plain and "vp_rr_put" not in plain)

if shutil.which("clang-14"):
    d = tempfile.mkdtemp(prefix="vp_keep_")
    main = ("#include <stdio.h>\n#include <string.h>\n#include <stdlib.h>\n"
            + txt + "\nint main(void) {\n  static unsigned char buf[16];\n"
            "  memset(buf, 0xbe, sizeof buf); buf[0] = 'A'; buf[1] = 'B';\n"
            "  vp_rr_reg[0] = buf;\n  vp_rr_out(0, 0, buf);\n"
            "  printf(\"%c %c %d %d\\n\", buf[0], buf[1], buf[2], buf[3]);\n"
            "  buf[0] = 'A'; buf[1] = 'B'; vp_rr_out(0, 1, buf);\n"
            "  printf(\"%c %d\\n\", buf[0], buf[1]);\n  return 0;\n}\n")
    open(f"{d}/m.c", "w").write(main)
    b = subprocess.run(["clang-14", "-w", "-O0", f"{d}/m.c", "-o", f"{d}/a"], capture_output=True, text=True)
    run = subprocess.run([f"{d}/a"], capture_output=True, text=True) if b.returncode == 0 else None
    check("natively the input bytes stay, the byte past them takes the recorded write",
          run is not None and run.stdout.split()[:4] == ["A", "B", "7", "190"],
          (b.stderr[-500:], run and run.stdout))
    check("a string write keeps its NUL past the input byte before it",
          run is not None and run.stdout.split()[4:] == ["A", "0"], run and run.stdout)
else:
    print("  skip: no clang-14")

print("\nALL TESTS PASSED" if not fails else "\nFAILURES:\n" + "\n".join(fails))
sys.exit(1 if fails else 0)
