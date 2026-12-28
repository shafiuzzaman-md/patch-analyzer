#!/usr/bin/env python3
"""Three wasted synthesis rounds are answered before they are spent.

A declaration the engine already made and the agent cannot see, a crash whose input does
not fit the declared domain, and two signals that alternate.
Runs that are making progress are not stopped.
"""
import os, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
for p in ("..", "../common", "../contract_synthesis"):
    sys.path.insert(0, os.path.join(HERE, p))
import synthesize  # noqa: E402

OPAQUE = """/* types a stood-in header used to declare, opaque */
#ifndef VP_OPAQUE_H
#define VP_OPAQUE_H
typedef struct vp_opaque_TIFF TIFF;
typedef struct vp_opaque_tsize_t tsize_t;
typedef struct vp_opaque_thandle_t thandle_t;
#endif
"""
SHIM = """#ifndef SHIM_H
#define SHIM_H
static int shim_atoi(const char *s) { return 0; }
static size_t shim_strlen(const char *s) { return 0; }
#endif
"""


class FakeTarget:
    def __init__(self, d):
        self.directory, self.source = d, "vul.c"

    def path(self, f):
        return os.path.join(self.directory, f)


def check(label, got, want, fails):
    ok = got == want
    print("  %-5s %s" % ("ok:" if ok else "FAIL:", label))
    if not ok:
        fails.append("%s: got %r, wanted %r" % (label, got, want))


def main():
    fails = []

    print("[what the engine already declared reaches the prompt]")
    with tempfile.TemporaryDirectory() as d:
        os.makedirs(os.path.join(d, "stubs"))
        open(os.path.join(d, "stubs", "vp_opaque.h"), "w").write(OPAQUE)
        open(os.path.join(d, "shim.h"), "w").write(SHIM)
        text = synthesize.already_declared(FakeTarget(d))
        for name in ("TIFF", "tsize_t", "thandle_t", "shim_atoi", "shim_strlen"):
            if name not in text:
                fails.append("%s is declared by the engine but absent from the prompt" % name)
        print("  %-5s names the five stand-ins" % ("ok:" if not fails else "FAIL:"))
        # the point is not the list but what to do about it
        check("says a redeclaration fails to build", "redefinition" in text, True, fails)
        check("says how to get the real fields", "WITHOUT its typedef" in text, True, fails)
        # an integer stand-in the agent was not told of, redefined as the struct
        open(os.path.join(d, "stubs", "vp_opaque.h"), "w").write(
            OPAQUE.replace("#endif", "typedef long uip_ipaddr_t;\n#endif"))
        text = synthesize.already_declared(FakeTarget(d))
        check("names an integer stand-in too", "uip_ipaddr_t" in text and "typedef long" in text, True, fails)
        # a prebuilt target's unguarded shim.h is guarded once, so a closure including it back compiles
        open(os.path.join(d, "shim.h"), "w").write("static int shim_atoi(const char *s) { return *s; }\n"
                                                   '#include "closure.h"\n')
        open(os.path.join(d, "closure.h"), "w").write('#include "shim.h"\n')
        open(os.path.join(d, "vul.c"), "w").write('#include "shim.h"\nint k(void) { return shim_atoi("1"); }\n')
        cc = lambda: subprocess.run(["clang-14", "-fsyntax-only", f"-I{d}", os.path.join(d, "vul.c")],
                                    capture_output=True, text=True).returncode
        check("an unguarded shim.h included back fails", cc() != 0, True, fails)
        synthesize.guard_shim(FakeTarget(d))
        once = open(os.path.join(d, "shim.h")).read()
        check("guarded, it compiles", cc(), 0, fails)
        synthesize.guard_shim(FakeTarget(d))
        check("and guarding again changes nothing", open(os.path.join(d, "shim.h")).read(), once, fails)

    with tempfile.TemporaryDirectory() as d:
        check("silent where the engine stood in for nothing",
              synthesize.already_declared(FakeTarget(d)), "", fails)

    print("\n[a domain too narrow for the recorded crash says so]")
    c = {"domain": {"input_bytes": 4}}
    note = synthesize.domain_width_note(c, {"supplied_lengths": [120, 288]})
    check("names the domain and the recorded lengths",
          all(x in note for x in ("4 byte(s)", "120", "288")), True, fails)
    check("tells the agent to change VP_N, not the setup", "declare VP_N" in note, True, fails)
    check("silent when the recorded input fits",
          synthesize.domain_width_note({"domain": {"input_bytes": 120}},
                                       {"supplied_lengths": [120]}), "", fails)
    check("silent when only shorter inputs were recorded",
          synthesize.domain_width_note({"domain": {"input_bytes": 120}},
                                       {"supplied_lengths": [4]}), "", fails)
    check("silent when nothing was recorded",
          synthesize.domain_width_note(c, {}), "", fails)

    print("\n[a loop that has started repeating is ended]")
    def h(*pairs):
        return [{"round": i + 1, "signal": s, "detail": d} for i, (s, d) in enumerate(pairs)]

    # two signals that alternate, rounds 1 to 4
    alt = h(("POC_NOT_REPRODUCED", "x"), ("GATE_INCOMPLETE", "y"),
            ("POC_NOT_REPRODUCED", "x"), ("GATE_INCOMPLETE", "y"))
    got = synthesize.cycling(alt)
    check("catches two signals alternating", bool(got and "alternating" in got), True, fails)

    # a crash whose input does not fit the declared domain, rounds 2 to 4
    same = h(("BUILD_FAILED", "a"), ("POC_NOT_FOUND", "z"),
             ("POC_NOT_FOUND", "z"), ("POC_NOT_FOUND", "z"))
    got = synthesize.cycling(same)
    check("catches one signal three times", bool(got and "three times" in got), True, fails)

    # the shapes that must NOT be stopped
    check("lets a run that keeps changing signal continue",
          synthesize.cycling(h(("BUILD_FAILED", "a"), ("BUILD_FAILED", "b"),
                               ("NO_VIOLATION", "c"), ("GATE_INCOMPLETE", "d"))), None, fails)
    check("lets the same signal with a new detail continue",
          synthesize.cycling(h(("BUILD_FAILED", "a"), ("BUILD_FAILED", "b"),
                               ("BUILD_FAILED", "c"), ("BUILD_FAILED", "d"))), None, fails)
    check("does not fire before there is a cycle to see",
          synthesize.cycling(h(("POC_NOT_FOUND", "z"), ("POC_NOT_FOUND", "z"))), None, fails)
    check("does not fire on an admitted round", synthesize.cycling(h((None, ""), (None, ""),
                                                                    (None, ""), (None, ""))),
          None, fails)

    print()
    if fails:
        for f in fails:
            print("FAILED: %s" % f)
        return 1
    print("ALL TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
