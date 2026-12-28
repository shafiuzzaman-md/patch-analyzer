#!/usr/bin/env python3
"""resolve_includes takes the project's real header over a shorter-path copy for another platform.

net-snmp keeps win32/net-snmp/net-snmp-config.h beside include/net-snmp/net-snmp-config.h,
and the win32 copy is the shorter path.
"""
import os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "contract_synthesis"))
import from_task  # noqa: E402

ROOT = "/tree"


def pick(names):
    """The choice resolve_includes makes, by the key it sorts on."""
    return sorted(names, key=lambda f: (bool(from_task.OTHER_PLATFORM.search(
        os.path.relpath(f, ROOT))), len(f)))[0]


def check(label, got, want, fails):
    ok = got == want
    print("  %-5s %s" % ("ok:" if ok else "FAIL:", label))
    if not ok:
        fails.append("%s: got %r, wanted %r" % (label, got, want))


def main():
    fails = []

    print("[the real include tree wins over another platform's]")
    check("net-snmp's config header",
          pick(["/tree/net-snmp/win32/net-snmp/net-snmp-config.h",
                "/tree/net-snmp/include/net-snmp/net-snmp-config.h"]),
          "/tree/net-snmp/include/net-snmp/net-snmp-config.h", fails)
    check("even when the platform path is much shorter",
          pick(["/tree/win32/x.h", "/tree/deeply/nested/place/include/x.h"]),
          "/tree/deeply/nested/place/include/x.h", fails)

    print("\n[shortest still decides among equals]")
    check("two ordinary paths", pick(["/tree/a/b/c/x.h", "/tree/a/x.h"]), "/tree/a/x.h", fails)

    print("\n[a platform header is still taken when it is the only one]")
    check("nothing else provides it",
          pick(["/tree/net-snmp/win32/only.h"]), "/tree/net-snmp/win32/only.h", fails)

    print("\n[platforms other than Windows count too]")
    check("libssh2 keeps an os400 tree beside its own include",
          pick(["/tree/libssh2/platform_includes/libssh2_config.h",
                "/tree/libssh2/include/libssh2_config.h"]),
          "/tree/libssh2/include/libssh2_config.h", fails)

    print("\n[the pattern matches a directory, not a substring]")
    check("a file merely named for it is not a platform tree",
          bool(from_task.OTHER_PLATFORM.search("src/win32_compat.c")), False, fails)
    check("but a directory is",
          bool(from_task.OTHER_PLATFORM.search("src/win32/compat.h")), True, fails)

    print()
    if fails:
        for f in fails:
            print("FAILED: %s" % f)
        return 1
    print("ALL TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
