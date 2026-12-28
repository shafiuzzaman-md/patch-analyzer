#!/usr/bin/env python3
"""Carving criteria for pointer words F only compares or subtracts, and for a callee's reads of its parameter's own
object (pdf_ps_stack_count subtracts s->stack from s->cur and never dereferences s->stack;
pdf_ps_obj_has_type(&s->cur[-1]) reads 16 bytes below s->cur). Host only. Ends with ALL TESTS PASSED."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import carvecrit as CC                                                         # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:700]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


IR = """%struct.obj = type { i32, i32, i64 }
%struct.ctx = type { i8*, %struct.obj*, %struct.obj*, %struct.obj* }

define dso_local i32 @F(%struct.ctx* noundef %0) #0 {
  %2 = alloca %struct.ctx*, align 8
  store %struct.ctx* %0, %struct.ctx** %2, align 8
  %3 = load %struct.ctx*, %struct.ctx** %2, align 8
  %4 = call i32 @count(%struct.ctx* noundef %3)
  %5 = load %struct.ctx*, %struct.ctx** %2, align 8
  %6 = getelementptr inbounds %struct.ctx, %struct.ctx* %5, i32 0, i32 1
  %7 = load %struct.obj*, %struct.obj** %6, align 8
  %8 = getelementptr inbounds %struct.obj, %struct.obj* %7, i64 -1
  %9 = call i32 @has_type(%struct.obj* noundef %8, i32 noundef 4)
  ret i32 %9
}

define internal i32 @count(%struct.ctx* noundef %0) #0 {
  %2 = alloca %struct.ctx*, align 8
  store %struct.ctx* %0, %struct.ctx** %2, align 8
  %3 = load %struct.ctx*, %struct.ctx** %2, align 8
  %4 = getelementptr inbounds %struct.ctx, %struct.ctx* %3, i32 0, i32 1
  %5 = load %struct.obj*, %struct.obj** %4, align 8
  %6 = load %struct.ctx*, %struct.ctx** %2, align 8
  %7 = getelementptr inbounds %struct.ctx, %struct.ctx* %6, i32 0, i32 3
  %8 = load %struct.obj*, %struct.obj** %7, align 8
  %9 = getelementptr inbounds %struct.obj, %struct.obj* %8, i64 1
  %10 = ptrtoint %struct.obj* %5 to i64
  %11 = ptrtoint %struct.obj* %9 to i64
  %12 = sub i64 %10, %11
  %13 = trunc i64 %12 to i32
  ret i32 %13
}

define internal i32 @has_type(%struct.obj* noundef %0, i32 noundef %1) #0 {
  %3 = alloca %struct.obj*, align 8
  store %struct.obj* %0, %struct.obj** %3, align 8
  %4 = load %struct.obj*, %struct.obj** %3, align 8
  %5 = getelementptr inbounds %struct.obj, %struct.obj* %4, i32 0, i32 0
  %6 = load i32, i32* %5, align 8
  %7 = icmp eq i32 %6, %1
  %8 = zext i1 %7 to i32
  ret i32 %8
}
"""
rs = CC.callee_criteria(IR, "F")
hops = {tuple((h["off"], h["size"]) for h in r["hops"]): r["object"] for r in rs if r["root"].get("param") == 0}
check("the stack base F's callee only subtracts is carved whole (its allocation)",
      (24, 32) in {k[0] for k in hops if len(k) == 1} and hops[((24, 32),)]["enclosing"], hops)
check("so is the cursor it is subtracted from", ((8, 16),) in hops and hops[((8, 16),)]["enclosing"], hops)
low = [o for k, o in hops.items() if k and k[0][0] == 8 and len(k) == 1 and o.get("lo") == -16]
check("the callee's read of its parameter's own object, below s->cur, is carved from 16 bytes below", low, hops)
check("no rule without a hop reaches F (its own argument is carved as such)", all(r["hops"] for r in rs), rs)
cmp = CC._compared_ptrs(["%5 = load %struct.obj*, %struct.obj** %4, align 8",
                         "%6 = icmp eq %struct.obj* %5, null"])
check("a comparison with null alone is not a compared pointer", cmp == {}, cmp)
cmp = CC._compared_ptrs(["%5 = load %struct.obj*, %struct.obj** %4, align 8",
                         "%6 = load %struct.obj*, %struct.obj** %7, align 8",
                         "%8 = icmp ult %struct.obj* %5, %6"])
check("a comparison of two loaded pointers makes both compared", set(cmp) == {"%5", "%6"}, cmp)
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
