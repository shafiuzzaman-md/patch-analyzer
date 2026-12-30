"""Runs every script of this folder and compares each value it computes with the value the paper reports
(expected.json). Prints one line per value and a summary; exits with status 1 if any value differs."""
import json, os, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = ["rq1.py", "validity.py", "rq2.py", "rq2_table.py", "ranking_baselines.py", "rq3.py", "rounds.py", "edit_kinds.py",
           "approx.py", "cases.py", "rq4.py", "synthesis.py", "timing.py", "rq4_patch_agent.py", "stub_validation.py", "symradar.py"]
norm = lambda v: str(v).replace("{,}", "").replace(",", "").strip()


def main():
    expected = json.load(open(os.path.join(HERE, "expected.json")))
    got, origin, skipped = {}, {}, {}
    for s in SCRIPTS:
        t0 = time.time()
        r = subprocess.run([sys.executable, os.path.join(HERE, s)], capture_output=True, text=True, cwd=HERE)
        if r.returncode:
            print(f"{s}: failed\n{r.stderr[-2000:]}"); sys.exit(2)
        out = json.loads(r.stdout)
        if "skipped" in out:
            skipped[s] = out["skipped"]
        for k, v in out.items():
            if k != "skipped":
                got[k], origin[k] = v, s
        print(f"# {s}: {len(out)} values, {time.time() - t0:.0f}s", file=sys.stderr)
    same = diff = skip = 0
    print(f"{'value':28} {'paper':>14} {'computed':>14}  status   script")
    for k in sorted(expected):
        if k not in got:
            skip += 1
            print(f"{k:28} {norm(expected[k]):>14} {'-':>14}  SKIPPED  {next((s for s in skipped), '')}")
            continue
        ok = norm(expected[k]) == norm(got[k])
        same += ok; diff += not ok
        print(f"{k:28} {norm(expected[k]):>14} {norm(got[k]):>14}  {'ok' if ok else 'DIFFERS'}  {origin[k]}")
    print(f"\n{same} values reproduced, {diff} differ, {skip} skipped" + "".join(f"\nskipped: {s}: {why}" for s, why in skipped.items()))
    sys.exit(1 if diff else 0)


if __name__ == "__main__":
    main()
