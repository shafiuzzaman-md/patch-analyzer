#!/usr/bin/env python3
"""The cursor bound applies where the access reaches its base through a dynamic index too (materialize.
cursor_rule_applies), as in str_val = js + tokens[*index].start, whose plan reason is "%16 is reached
through a dynamic index (%14)".
No image needed. Ends with ALL TESTS PASSED."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import materialize                                                          # noqa: E402

fails = []


def check(name, cond):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}")
    if not cond:
        fails.append(name)


check("A task's reason admits it", materialize.cursor_rule_applies("the faulting access has 0 dynamic indices"))
check("A task's reason admits it", materialize.cursor_rule_applies("%16 is reached through a dynamic index (%14)"))
check("an unrelated reason does not", not materialize.cursor_rule_applies("the access has 2 dynamic indices"))
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
