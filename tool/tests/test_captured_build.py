"""capture_flags keeps the project's relative `-I` flags, resolved against the compile directory.

ndpi, for example, compiles from /src/ndpi/src/lib with `-I../include`.
"""
import json, os, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
for sub in ("contract_synthesis", "common"):
    sys.path.insert(0, os.path.join(os.path.dirname(HERE), sub))
import from_task                                                           # noqa: E402


def check(name, got, want, fails):
    if got != want:
        fails.append(f"{name}: got {got!r}, wanted {want!r}")
    print(("  ok:   " if got == want else "  FAIL: ") + name)


def main():
    fails = []
    with tempfile.TemporaryDirectory() as root:
        tdir = os.path.join(root, "arvo21000")
        os.makedirs(tdir)
        for d in ("src-vul/ndpi/src/include", "src-vul/ndpi/src/lib/third_party/include"):
            os.makedirs(os.path.join(root, d))

        def captured(payload):
            with open(os.path.join(tdir, "build_flags.json"), "w") as fh:
                json.dump(payload, fh)
            return from_task.captured_build(tdir, root)

        dirs, defs = captured({
            "cwd": "/src/ndpi/src/lib",
            "includes": ["../include", "third_party/include",
                         "/src/ndpi/src/include", "/src/ndpi/not-extracted"],
            "defines": ["NDPI_LIB_COMPILATION", "PIC", "NDPI_LIB_COMPILATION"]})
        check("a relative -I resolves against the directory the compiler ran in",
              "src-vul/ndpi/src/include" in dirs, True, fails)
        check("and so does one with no leading ../",
              "src-vul/ndpi/src/lib/third_party/include" in dirs, True, fails)
        check("an absolute -I still works", dirs.count("src-vul/ndpi/src/include"), 1, fails)
        check("a directory the extraction does not have is dropped",
              any("not-extracted" in d for d in dirs), False, fails)
        check("a -D the build repeats is passed once",
              defs, ["NDPI_LIB_COMPILATION", "PIC"], fails)

        dirs, defs = captured({"includes": ["../include"], "defines": []})
        check("without a recorded cwd nothing is invented", dirs, [], fails)

        check("no capture is not an error",
              from_task.captured_build(os.path.join(root, "absent"), root), ([], []), fails)

        with open(os.path.join(tdir, "build_flags.json"), "w") as fh:
            fh.write("{not json")
        check("a damaged capture is not an error either",
              from_task.captured_build(tdir, root), ([], []), fails)

    print("FAILURES" if fails else "ALL TESTS PASSED")
    for f in fails:
        print(" -", f)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
