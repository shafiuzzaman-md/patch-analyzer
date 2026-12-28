"""A direct call is direct whatever its return type.

A variadic call is printed with its function type, `call RET (PARAMS, ...) @f(ARGS)`.
When RET is a named or pointer type it starts with `%` like an SSA value, and the call
must still be classified as a direct call to @f.
"""
import os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common"))
import probes                                                              # noqa: E402

CASES = [
    ("variadic, struct pointer return",
     "  %124 = call %struct._proto_node* (%struct._proto_node*, i32, ...) @proto_tree_add_protocol_format(%struct._proto_node* %1, i32 7)",
     ("direct", "proto_tree_add_protocol_format")),
    ("variadic, named struct by value",
     "  %3 = call %struct.pair (i8*, ...) @mk(i8* %p)", ("direct", "mk")),
    ("plain direct, pointer return",
     "  %5 = call %struct.x* @f(i32 %a)", ("direct", "f")),
    ("variadic, scalar return", "  %6 = call i32 (i8*, ...) @printf(i8* %s)", ("direct", "printf")),
    ("indirect through an SSA value", "  %7 = call i32 %fp(i32 %a)", ("indirect", "%fp")),
    ("indirect variadic with a struct pointer return",
     "  %8 = call %struct.x* (i8*, ...) %fp(i8* %s)", ("indirect", "%fp")),
    ("indirect through a numbered value", "  call void %12(i8* %p)", ("indirect", "%12")),
]


def main():
    fails = []
    for name, line, want in CASES:
        got = probes._callee(line)
        print(("  ok:   " if got == want else "  FAIL: ") + name)
        if got != want:
            fails.append(f"{name}: got {got!r}, wanted {want!r}")
    print("FAILURES" if fails else "ALL TESTS PASSED")
    for f in fails:
        print(" -", f)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
