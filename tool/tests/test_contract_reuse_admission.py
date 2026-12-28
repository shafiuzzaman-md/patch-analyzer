"""test_contract_reuse_admission.py -- phase 1 reuses a contract only if phase 2 would admit it.

A reused contract that phase 2 refuses (an object extent of 2040 where the target has none) would leave
every cell with no verdict and no signal.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
for d in (SRC, os.path.join(SRC, "contract_synthesis"), os.path.join(SRC, "common")):
    if d not in sys.path:
        sys.path.insert(0, d)

fails = []


def check(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name + ("" if ok else "\n        " + str(detail)[:400]))
    if not ok:
        fails.append(name)


import contract as C                                                     # noqa: E402


class T:
    """Only what retry_reasons reads of a target."""
    def __init__(self, ext=None):
        self.object_extent = {"object_size": ext} if ext is not None else None
        self.spec_file = ""
        # retry_reasons also looks for the harness under the target's directory; point it at one
        # that does not exist, so that check finds nothing and the extent check is what is tested
        self.directory = os.path.join(HERE, "__absent__")

    def path(self, f):
        return os.path.join(HERE, "__absent__", f)


def reasons(contract, target):
    return C.retry_reasons(target, contract)


print("\n[1.] the extent is now a reason to derive again")

check("2040 against a target with none is a reason",
      any("object extent" in w for w in reasons({"object_extent": {"object_size": 2040}}, T(None))),
      reasons({"object_extent": {"object_size": 2040}}, T(None)))
check("and the message names both sides",
      any("none" in w and "2040" in w for w in reasons({"object_extent": {"object_size": 2040}}, T(None))),
      reasons({"object_extent": {"object_size": 2040}}, T(None)))
check("none against a target with 2040 is also a reason",
      any("object extent" in w for w in reasons({}, T(2040))), reasons({}, T(2040)))
check("equal extents are NOT a reason",
      not any("object extent" in w for w in reasons({"object_extent": {"object_size": 2040}}, T(2040))),
      reasons({"object_extent": {"object_size": 2040}}, T(2040)))
check("both absent is NOT a reason",
      not any("object extent" in w for w in reasons({}, T(None))), reasons({}, T(None)))

print("\n[2.] it reads the same places phase 2 does")

run = open(os.path.join(SRC, "differential_analysis", "run.py")).read()
check("phase 2 still reads contract['object_extent']['object_size']",
      '(contract.get("object_extent") or {}).get("object_size")' in run)
check("phase 2 still reads target.object_extent['object_size']",
      '(target.object_extent or {}).get("object_size")' in run)
src = open(os.path.join(SRC, "contract_synthesis", "contract.py")).read()
check("retry_reasons reads the same pair, guarded against a non-mapping",
      'c.get("object_extent")' in src and 'getattr(target, "object_extent", None)' in src
      and src.count('isinstance(_ew, dict)') == 1 and src.count('isinstance(_en, dict)') == 1,
      "contract.py")

print("\n[3.] an admitted contract is now checked before it is reused")

v = open(os.path.join(SRC, "verify.py")).read()
i_adm = v.find('contract already admitted, reusing')
i_chk = v.find('why = contract_mod.retry_reasons(target, c)\n                    if why:')
check("the admitted branch exists", i_adm > 0)
check("it now consults retry_reasons", i_chk > 0, i_chk)
check("the check comes BEFORE the reuse message", 0 < i_chk < i_adm, (i_chk, i_adm))
check("a stale admission supersedes the file", 'supersede(cpath, "stale admission")' in v)
check("and sets derive", v[i_chk:i_chk + 600].count("derive = True") == 1, v[i_chk:i_chk + 400])
check("the refusal path still uses its own reason", 'supersede(cpath, "stale refusal")' in v)

print("\n[4.] nothing else about reuse changed")

check("a missing contract still derives", "derive = not os.path.exists(cpath)" in v)
check("an unreadable contract still supersedes", 'supersede(cpath, "unreadable")' in v)
check("a refused contract with no reasons is still refused",
      'return refused(c, f"the contract on disk, {cname}, was refused")' in v)

print("\n[5.] retry_reasons survives the shapes it will meet")

for name, c, t in (("empty contract", {}, T(None)),
                   ("extent not a dict", {"object_extent": 7}, T(None)),
                   # a target that carries no object_extent at all, which is the real shape;
                   # a bare object() has no .directory either, and retry_reasons reads that
                   ("target with no extent", {"object_extent": {"object_size": 8}}, T(None)),
                   ("object_size absent", {"object_extent": {}}, T(None))):
    try:
        r = C.retry_reasons(t, c)
        ok, detail = isinstance(r, list), r
    except Exception as e:
        ok, detail = False, "%s: %s" % (type(e).__name__, e)
    check("retry_reasons survives: " + name, ok, detail)

print()
if fails:
    print("%d FAILURE(S): %s" % (len(fails), ", ".join(fails)))
    sys.exit(1)
print("ALL TESTS PASSED")
