"""test_input_perturbation_located.py -- the candidate's harness locates its input with perturbations its domain admits.

native_inputs reads where H writes the input by running H's setup natively on the PoC and on perturbed
inputs. A perturbation H's own domain excludes misses F by design: where H assumes argument 1 in [1, 51], a PoC
value of 4 becomes 161 (xor 0xa5) and 65 (+0x3d). Each byte moved by one is tried too, and the runs that reach F
locate the input. Ends with ALL TESTS PASSED."""
import os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"),
                os.path.join(SRC, "differential_analysis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import harness_check as hc                                                        # noqa: E402
import own_harness                                                                # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


N = 4
POC = bytes([4, 9, 0, 200])


def fake_native(admit):
    """A harness that copies the input into region 0 at entry, and whose domain admits `admit(input)`."""
    def run(target, text, n, inputs, work, carve, module=None):
        return [{"regs": {0: (0x1000, bytes(x[:n]))}, "front": {}, "args": {}, "rets": [], "outs": []}
                if admit(x) else None for x in inputs]
    return run


def locate(admit, poc=POC):
    hc.run_native = fake_native(admit)
    try:
        return own_harness.native_inputs(None, "", N, None, poc, tempfile.mkdtemp(prefix="vp_input_perturbation_located_"))
    except own_harness.NotOwn as e:
        return e


out = locate(lambda x: 1 <= x[0] <= 51)
check("a domain that excludes the whole-input perturbations no longer refuses", isinstance(out, dict), out)
check("and every input byte is located", isinstance(out, dict) and out["regions"].get(0) == set(range(N)),
      out if isinstance(out, dict) else out)
check("the record says how many runs reached F",
      isinstance(out, dict) and out["native_runs"]["reached"] < out["native_runs"]["tried"], out)

out = locate(lambda x: True)
check("an unconstrained domain locates the same bytes", isinstance(out, dict) and out["regions"].get(0) == set(range(N)),
      out)

out = locate(lambda x: x[:N] == POC)
check("a domain admitting only the PoC still refuses", isinstance(out, own_harness.NotOwn), out)

out = locate(lambda x: x[:N] != POC)
check("a PoC run that misses F still refuses", isinstance(out, own_harness.NotOwn), out)

print()
if fails:
    print(f"{len(fails)} FAILURE(S): {', '.join(fails)}")
    sys.exit(1)
print("ALL TESTS PASSED")
