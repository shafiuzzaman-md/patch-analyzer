"""test_local_size_with_neighbour.py -- F's local keeps its own size where the carve also located a neighbouring block.

A plan that carries extent {object_size: 32856, neighbour: True} beside sink_local must not make VP_S the
neighbour's 32856 bytes for a char[64] local, where M could not fire on a one-byte overflow.
"""
import os
import re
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


import materialize as M                                                  # noqa: E402

print("\n[1.] a neighbour extent beside a local sink is dropped")

NEIGHBOUR = {"object_size": 32856, "neighbour": True, "object_size_reported": 64}
p = M.local_extent({"sink_local": True, "local_size": 64, "extent": dict(NEIGHBOUR)})
check("A task's plan has no extent", "extent" not in p, p)
check("and keeps the local's size", p.get("local_size") == 64 and p.get("sink_local") is True, p)

print("\n[2.] every other extent is kept")

p = M.local_extent({"extent": dict(NEIGHBOUR)})
check("a neighbour extent with no local sink stays", p.get("extent") == NEIGHBOUR, p)
ALLOC = {"object_size": 48, "alloc_site": "f.c:10"}
p = M.local_extent({"sink_local": True, "extent": dict(ALLOC)})
check("an extent that is not a neighbour stays beside a local sink", p.get("extent") == ALLOC, p)
p = M.local_extent({"sink_local": True})
check("a plan with no extent is returned as it is", p == {"sink_local": True}, p)
p = M.local_extent({"sink_local": True, "extent": None})
check("an empty extent does not raise", p.get("extent") is None, p)

print("\n[3.] _analyse applies it after it reads the local's size")

src = open(os.path.join(SRC, "contract_synthesis", "materialize.py")).read()
a = src.index('plan["sink_local"] = True')
b = src.index('plan["local_size"] = int(ls_)', a)
c = src.index("local_extent(plan)", b)
check("local_extent(plan) follows local_size inside the sink_local branch", 0 < c - b < 120, c - b)
check("and precedes reported_object()", c < src.index("def reported_object():", a))

print("\n[4.] the size the engine then builds with is the local's")

import targetspec as T                                                   # noqa: E402

cls = next(v for v in vars(T).values() if isinstance(v, type) and hasattr(v, "sink_bytes"))
t = cls.__new__(cls)
t.environment = {"sink": {"size": 64}}
t.report = {"object": {"size": 64}}
t.object_extent = dict(NEIGHBOUR)
check("with the neighbour extent VP_S was the neighbour's", t.sink_bytes(2) == 32856, t.sink_bytes(2))
t.object_extent = {}
check("without it VP_S is the local's 64 bytes", t.sink_bytes(2) == 64, t.sink_bytes(2))
t.environment = {"sink": {"size": 16, "field": "path.value", "local_size": 64}}
check("and the field's 16 where the module takes a field", t.sink_bytes(2) == 16, t.sink_bytes(2))

print()
if fails:
    print("%d FAILURE(S): %s" % (len(fails), ", ".join(fails)))
    sys.exit(1)
print("ALL TESTS PASSED")
