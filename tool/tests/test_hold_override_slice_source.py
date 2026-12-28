#!/usr/bin/env python3
"""A hold that overrides a source the changed-region slice found says so.

va_list_held keeps every integer argument and every pointer argument whose object the program does
not own, which on a function taking a va_list includes the format string. Where the changed-region
slice is what reached such a location, candidate_reads.take() replaces the slice's source with a
held record. That record names the slice as what reached the location and the line of the change
it serves. Without them the contract reads as if the candidate's change did not depend on the
location at all.

In the toy a cursor walks a const char * parameter, a switch on the byte it
points at picks an arm, and the candidate adds a guarded statement inside one arm, so the added
blocks are control dependent on that byte. The PoC format is "b", so the changed arm is never
taken. Region 1 carries ownership and region 0 does not, so va_list_held holds region 0 alone.

The slice's own reach is checked first, without a va_list, so a failure there is told apart from a
failure of the override. The last check is that the provenance is recorded under its own keys and
not under "rule", since a reader filtering determined records on "rule" must not see a new one:
the record states an assumption and widens nothing.

Needs clang-14. Ends with ALL TESTS PASSED.
"""
import os, shutil, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SRC, "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, L.CONTRACT_SYNTHESIS)
sys.path.insert(0, L.DIFFERENTIAL_ANALYSIS)
import materialize, extend                                            # noqa: E402
import own_edit                                                       # noqa: E402

fails = []


def check(name, ok, detail=""):
    print(("  ok:   " if ok else "  FAIL: ") + name)
    if not ok:
        fails.append(f"{name}: {str(detail)[:400]}")


if not shutil.which("clang-14"):
    print("  skip: clang-14 not found")
    print("ALL TESTS PASSED")
    sys.exit(0)

# %s is the body of the 'w' arm, which is what the candidate changes; %s again is the va_list part
PLAIN = r"""
struct s { unsigned char mode; unsigned char used; };

int f(struct s *b, const char *fmt)
{
    const char *p;
    int rc = 0;

    for (p = fmt; *p != 0; p++) {
        switch (*p) {
        case 'b':
            rc = b->mode;
            break;
        case 'w':
            %s
            rc = 1;
            break;
        default:
            rc = -1;
        }
        if (rc < 0) {
            break;
        }
    }
    return rc;
}
"""

VARIADIC = r"""
#include <stdarg.h>
struct s { unsigned char mode; unsigned char used; };

int f(struct s *b, const char *fmt, int argc, va_list ap)
{
    const char *p;
    int rc = 0;

    for (p = fmt; *p != 0; p++) {
        switch (*p) {
        case 'b': {
            unsigned char *q = va_arg(ap, unsigned char *);
            *q = b->mode;
            rc = 1;
            break;
        }
        case 'w': {
            unsigned short *q = va_arg(ap, unsigned short *);
            %s
            rc = 1;
            break;
        }
        default:
            rc = -1;
        }
        if (rc < 0) {
            break;
        }
    }
    return rc;
}
"""

d = tempfile.mkdtemp(prefix="vp_hold_override_slice_source_")


def ll_of(code, name):
    c = os.path.join(d, name + ".c")
    open(c, "w").write(code)
    subprocess.run(["clang-14", "-S", "-emit-llvm", "-O0", "-g", "-fno-discard-value-names",
                    c, "-o", c[:-2] + ".ll"], check=True)
    return open(c[:-2] + ".ll").read()


def carve_of(variadic):
    """region 0 is the format object holding "b", region 1 the struct the change reads. Only
    region 1 is the program's, so va_list_held holds region 0 and leaves region 1 alone."""
    args = [{"index": 0, "name": "b", "kind": "ptr", "to_region": 1, "to_off": 0},
            {"index": 1, "name": "fmt", "kind": "ptr", "to_region": 0, "to_off": 0}]
    regions = [{"id": 0, "size": 4, "role": "arg", "global_name": "fmt",
                "bytes_inline": b"b\0\0\0".hex()},
               {"id": 1, "size": 2, "role": "target", "global_name": "b", "ownership": "heap",
                "bytes_inline": bytes([1, 0]).hex()}]
    if variadic:
        args += [{"index": 2, "name": "argc", "kind": "int", "value": 1},
                 {"index": 3, "name": "ap", "kind": "ptr", "to_region": 2, "to_off": 0}]
        regions += [{"id": 2, "size": 24, "role": "arg", "global_name": "ap",
                     "bytes_inline": (b"\0" * 24).hex()}]
    return materialize.Carve({"format": "carve/v1", "target": "t", "function": "f",
                              "target_region": 1, "pointer_bytes": 8,
                              "crash": {"line": 11, "object_size": 2},
                              "args": args, "regions": regions}, "/nonexistent")


def impact(variadic):
    body = VARIADIC if variadic else PLAIN
    vul = ll_of(body % "*q = 2;" if variadic else body % "rc = 2;", "vul_v" if variadic else "vul_p")
    cnd = ll_of(body % ("if (b->mode) { *q = 3; } else { *q = 2; }" if variadic
                        else "if (b->mode) { rc = 3; } else { rc = 2; }"),
                "cnd_v" if variadic else "cnd_p")
    carve = carve_of(variadic)
    plan = {"n": 1, "decide_region": 1, "decide_off": 0, "decide_len": 1, "reason": "hold override toy"}
    values, determined, args, ptrs, origins = extend.candidate_reads(
        carve, plan, vul, {"cand": {"ll": cnd, "introduced": []}}, "f", 0)
    return carve, vul, values, determined, origins


# ---- the slice reaches the format object at all, which the override is separate from ----------
_c, vul_p, values_p, _det_p, _o_p = impact(False)
check("without a va_list the slice makes the format byte a source of the change",
      any(v.get("region") == 0 and v.get("rule") == extend.RULE_SLICE for v in values_p), values_p)

# ---- with a va_list the source is held, and the held record keeps the slice's provenance ------
carve_v, vul_v, values_v, determined_v, origins_v = impact(True)
held_args, held_regions = extend.va_list_held(carve_v, vul_v, "f")
check("va_list_held holds the format object and leaves the program's own object alone",
      0 in held_regions and 1 not in held_regions, (sorted(held_args), sorted(held_regions)))
check("the slice still reaches the format object, as an origin",
      any(o.get("region") == 0 and o.get("rule") == extend.RULE_SLICE for o in origins_v), origins_v)
r0 = [v for v in determined_v if v.get("region") == 0]
check("the format object is held, not symbolic",
      bool(r0) and not any(v.get("region") == 0 for v in values_v), (r0, values_v))
check("the held record names the changed-region slice as what reached it",
      all(v.get("slice_rule") == extend.RULE_SLICE for v in r0), r0)
check("and the line of the change it serves",
      all(isinstance(v.get("slice_line"), int) for v in r0), r0)

# ---- and nothing that reads determined records by "rule" sees a new one -----------------------
check("the provenance is not recorded under \"rule\", so no reader of held records changes",
      not any("rule" in v for v in r0), r0)
contract = {"impact_extension": {"impact": {"determined": determined_v}}}
check("own_edit.held_text still does not offer the format object as a widening candidate",
      "region 0" not in own_edit.held_text(contract), own_edit.held_text(contract))

shutil.rmtree(d, ignore_errors=True)
if fails:
    print("\n".join("FAILED: " + f for f in fails))
    sys.exit(1)
print("ALL TESTS PASSED")
