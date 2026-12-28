"""The contract states its claim in the program's terms, not the harness's.

The specification names the object by the parameter it arrives through, with its size,
predicate, access and domain, and names no harness object such as `g_ubuf` or `VP_N`.
"""
import os, sys, types

HERE = os.path.dirname(os.path.abspath(__file__))
for sub in ("contract_synthesis", "common"):
    sys.path.insert(0, os.path.join(os.path.dirname(HERE), sub))
import contract as contract_mod                                            # noqa: E402

READY = {
    "checker": {"status": "READY", "size": 99,
                "base": {"kind": "param", "index": 2, "name": "trailer"},
                "predicate": "0 <= off && off + 4 <= 99",
                "reads": "the bound is on argument 2 (trailer), 99 bytes, as the report has it",
                "class": "heap-buffer-overflow", "line": 1366},
    "domain": {"n": 99, "rule": "the object the report sizes", "reason": "read off the report"},
}


def check(name, got, want, fails):
    if got != want:
        fails.append(f"{name}: got {got!r}, wanted {want!r}")
    print(("  ok:   " if got == want else "  FAIL: ") + name)


def main():
    fails = []
    t = types.SimpleNamespace(function="get_vlmeta_from_trailer", environment=READY)
    spec = contract_mod.specification(t)

    check("the claim is ready when the checker is", spec["status"], "READY", fails)
    check("it names the object by the parameter it arrives through",
          spec["bound"]["object"], READY["checker"]["base"], fails)
    check("and its size", spec["bound"]["size"], 99, fails)
    check("it carries the predicate, not the harness's call",
          spec["bound"]["predicate"], "0 <= off && off + 4 <= 99", fails)
    check("it says where the access is", spec["access"],
          {"class": "heap-buffer-overflow", "line": 1366}, fails)
    check("and over what domain", spec["domain"]["input_bytes"], 99, fails)
    check("nothing in it names a harness object",
          any("g_ubuf" in str(v) or "VP_N" in str(v) for v in spec.values()), False, fails)

    # a carve's object extent is the object, the same size VP_S takes
    te = types.SimpleNamespace(function="f", environment=READY, object_extent={"object_size": 40})
    se = contract_mod.specification(te)
    check("an object extent gives the size", se["bound"]["size"], 40, fails)
    check("and keeps the reported one beside it", se["bound"].get("size_reported"), 99, fails)
    check("without an extent there is no reported size apart",
          "size_reported" in spec["bound"], False, fails)

    import engine
    seen = {}
    def _rb(vl, cl, fn, arg, size):
        seen["size"] = size
        return {"bytes": 1}
    _orig, engine.vp_slice.region_bytes = engine.vp_slice.region_bytes, _rb
    try:
        engine.changed_region_bytes(types.SimpleNamespace(
            function="f", sink_arg=0, object_extent={"object_size": 40},
            environment={"sink": {"size": 65584}}), "", "", 8)
        check("changed_region_bytes takes the extent's size", seen.get("size"), 40, fails)
        engine.changed_region_bytes(types.SimpleNamespace(
            function="f", sink_arg=0, object_extent={},
            environment={"sink": {"size": 65584}}), "", "", 8)
        check("and the derived size without one", seen.get("size"), 65584, fails)
    finally:
        engine.vp_slice.region_bytes = _orig

    # a target whose checker was not derived says so rather than inventing a claim
    t2 = types.SimpleNamespace(function="f", environment={
        "checker": {"status": "UNKNOWN", "reason": "no sink object"}})
    check("an underived checker gives no claim",
          contract_mod.specification(t2)["status"], "UNKNOWN", fails)
    check("and says why", "no sink object" in contract_mod.specification(t2)["reason"],
          True, fails)
    check("a target with no environment at all is not an error",
          contract_mod.specification(types.SimpleNamespace(function="f"))["status"],
          "UNKNOWN", fails)

    src = open(os.path.join(os.path.dirname(HERE), "contract_synthesis", "contract.py")).read()
    check("the contract carries both, the claim and the harness's text for it",
          '"specification": specification(target),' in src
          and '"bound_expression": bound_expression(harness_c),' in src, True, fails)

    print("FAILURES" if fails else "ALL TESTS PASSED")
    for f in fails:
        print(" -", f)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
