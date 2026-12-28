"""Validation records where the vulnerable version faults, by line of the function under
test, so a harness whose faults land away from the reported access can be told apart."""
import os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, ".."), os.path.join(HERE, "..", "common"),
                os.path.join(HERE, "..", "contract_synthesis")]
import contract

fails = 0
def check(what, ok):
    global fails
    print(("  ok:   " if ok else "  FAIL: ") + what)
    fails += not ok

class T:
    function = "mrb_format_float"
    report = {"frame": [0, "mrb_format_float", "fmt_fp.c", 200], "file": "src/fmt_fp.c"}

class R:
    def __init__(self, fr): self.frames = fr

real_full, real_lines = contract._replay_lines_full, contract._fault_lines
try:
    contract._replay_lines_full = lambda binary, lines, work: [R([i]) for i, _ in enumerate(lines)]
    at = [200, 200, 362, 287, 362, None, -1]
    contract._fault_lines = lambda binary, frames, fn, filename: at[:len(frames)]
    got = contract.fault_line_census(T(), "bin", [bytes([i]) for i in range(7)], tempfile.mkdtemp())
    check("faults are counted by line", got["fault_lines"] == {"200": 2, "362": 2, "287": 1})
    check("those away from the reported line are counted", got["faults_elsewhere"] == 3)
    check("the reported line and the sample size are recorded",
          got["report_line"] == 200 and got["fault_line_sample"] == 7)

    contract._replay_lines_full = lambda *a: (_ for _ in ()).throw(RuntimeError("no replay"))
    got = contract.fault_line_census(T(), "bin", [b"\\0"], tempfile.mkdtemp())
    check("a failed replay is recorded, not raised", "fault_lines_error" in got and got["faults_elsewhere"] == 0)
finally:
    contract._replay_lines_full, contract._fault_lines = real_full, real_lines

got = contract.fault_line_census(T(), "bin", [], tempfile.mkdtemp())
check("no fired input gives an empty census", got["fault_lines"] == {} and got["fault_line_sample"] == 0)

print("\n%s (%d failures)" % ("FAILURES" if fails else "ALL TESTS PASSED", fails))
sys.exit(1 if fails else 0)
