#!/usr/bin/env python3
"""Fitted counts at the real size against direct ones, end to end in the image: toy programs
whose buffer of n bytes is a carved size, bounded with one scalar t (n(t) = 256 t, t_real = 64, so the
real buffer is 16,384 bytes). Each toy is derived and judged twice: once bounded (the contract at each
planned t, every candidate judged at the same t values, the cells fitted at the real size) and once
directly at the real size (feasible here: one access at a symbolic offset). The fitted cells must equal
the direct ones; a single ratio must not, for the off-by-one cell and for the linear one.

  offbyone  `if (i > n) return -1; return p[i];`   candidates fix (i >= n), noop, hard (i >= 16384)
  linear    `return p[i];`                         candidates fix (i >= n), noop
  quad      i, j < n <= 255, p[i] + p[j]           candidate fix and +1 (divergent n^2, degree 2)
  cap       `if (n < 3000) return -1;` first      B1 raises the lowest t above 3000 (a plan below it
                                                    would lose the violation)

Needs the image (clang-14, KLEE, ganak). Ends with ALL TESTS PASSED. `--keep` keeps the trees.
"""
import json, os, re, shutil, subprocess, sys, tempfile
# The per-candidate harness, the havoc stubs and native enumeration are the defaults; this test checks
# its mechanism without them (toys have no own PoC run): the shared harness, zero stubs, KLEE
os.environ.setdefault("VP_CANDIDATE_HARNESS", "shared")
os.environ.setdefault("VP_STUB_MODE", "off")
os.environ.setdefault("VP_ENUM_NATIVE", "0")

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
KEEP = "--keep" in sys.argv
ONLY = [a for a in sys.argv[1:] if not a.startswith("--")]
TMP = tempfile.mkdtemp(prefix="vp_test_fit_toys_")
FAILS = []


def check(name, got, want):
    ok = got == want
    if not ok:
        FAILS.append(f"{name}: got {got!r}, wanted {want!r}")
    print(("  ok:   " if ok else "  FAIL: ") + name + ("" if ok else f"   got {got!r}, wanted {want!r}"))


SHIM = """#ifndef TOY_SHIM_H
#define TOY_SHIM_H
#include <stddef.h>
#include <stdint.h>
struct B { unsigned char *p; unsigned n; };
#endif
"""

# Each toy: F's body lines, the access line (1-based in vul.c), candidates, the input decoding and
# the map. `{N}` in the harness is the bounded or the real size.
TOYS = {
    "offbyone": {
        "vul": ["int get(struct B *b, unsigned i)", "{", "    if (i > b->n)", "        return -1;",
                "    return b->p[i];", "}"],
        "line": 7,
        "cands": {"fix": ("    if (i > b->n)", "    if (i >= b->n)"),
                  "hard": ("    if (i > b->n)", "    if (i >= 16384)"),
                  "noop": None},
        "args": "unsigned i", "call": "get(&vp_b, (unsigned)in[0] | ((unsigned)in[1] << 8))",
        "real": 16384, "per_t": 256, "t_real": 64, "poc": "0040",
    },
    "linear": {
        "vul": ["int get(struct B *b, unsigned i)", "{", "    return b->p[i];", "}"],
        "line": 5,
        "cands": {"fix": ("    return b->p[i];", "    if (i >= b->n) return -1;\n    return b->p[i];"),
                  "noop": None},
        "args": "unsigned i", "call": "get(&vp_b, (unsigned)in[0] | ((unsigned)in[1] << 8))",
        "real": 16384, "per_t": 256, "t_real": 64, "poc": "0040",
    },
    "quad": {
        "vul": ["int get(struct B *b, unsigned i, unsigned j)", "{", "    if (i > b->n || j > b->n)",
                "        return 0;", "    return b->p[i] + b->p[j];", "}"],
        "line": 7,
        "cands": {"fix1": ("    if (i > b->n || j > b->n)\n        return 0;\n    return b->p[i] + b->p[j];",
                           "    if (i >= b->n || j >= b->n)\n        return 0;\n    return b->p[i] + b->p[j] + 1;")},
        "args": "unsigned i, unsigned j", "call": "get(&vp_b, in[0], in[1])",
        "real": 200, "per_t": 8, "t_real": 25, "poc": "c800",
    },
    "cap": {
        "vul": ["int get(struct B *b, unsigned i)", "{", "    if (b->n < 3000)", "        return -1;",
                "    if (i > b->n)", "        return -1;", "    return b->p[i];", "}"],
        "line": 9,
        "cands": {"noop": None},
        "args": "unsigned i", "call": "get(&vp_b, (unsigned)in[0] | ((unsigned)in[1] << 8))",
        "real": 16384, "per_t": 256, "t_real": 64, "poc": "0040",
    },
}

HARNESS = """#include "vp_harness.h"
#include "shim.h"
int get(struct B *b, {args});
#ifndef VP_N
#define VP_N 2
#endif
#define VP_INPUT_LAYOUT VP_INPUT_OWN
{bound_real}
static struct B vp_b;
static unsigned char *in;
void vp_harness_setup(void)
{{
    unsigned char *obj = (unsigned char *)vp_sink_object();
    in = (unsigned char *)vp_input();
    vp_b.p = obj;
    vp_b.n = (unsigned)({size});
    vp_track(&vp_b, sizeof vp_b);
}}
int vp_harness_call(void)
{{
    return {call};
}}
"""


def make(td, name, toy, bounded):
    """One toy target under td: vul.c, the candidates, the harness, the target JSON."""
    tname = name + ("" if bounded else "_real")
    d = os.path.join(td, tname)
    os.makedirs(d, exist_ok=True)
    open(os.path.join(d, "shim.h"), "w").write(SHIM)
    vul = '#include "shim.h"\n\n' + "\n".join(toy["vul"]) + "\n"
    open(os.path.join(d, "vul.c"), "w").write(vul)
    for c, sub in toy["cands"].items():
        open(os.path.join(d, c + ".c"), "w").write(vul if sub is None else vul.replace(sub[0], sub[1]))
    size = (f'vp_bounded("target", {toy["real"]}, {toy["per_t"]})' if bounded else str(toy["real"]))
    h = HARNESS.format(args=toy["args"], call=toy["call"], size=size,
                       bound_real=f"#define VP_BOUND_REAL {toy['t_real']}" if bounded else "")
    open(os.path.join(d, "harness_reference.c"), "w").write(h)
    report = {"kind": "heap-buffer-overflow", "access": "READ of size 1", "file": "vul.c",
              "lines": [3, len(toy["vul"]) + 2], "frame": [0, "get", "vul.c", toy["line"]],
              "object": {"kind": "heap", "size": toy["real"], "name": None, "line": None, "frame": None,
                         "at": {"bytes": 0, "side": "right"}}}
    spec = {"name": tname, "function": "get", "ret": "int",
            "params": [["struct B *", "a_b"]] + [["unsigned", f"a_{x.split()[-1]}"] for x in toy["args"].split(", ")],
            "sink_arg": 0, "dir": tname, "headers": ["shim.h"], "vulnerable": "vul.c", "runtime": "object-gated",
            "replay_call": "{ vp_obs = 0; }", "truth_call": "{ vp_obs = 0; }",
            "expect": {}, "poc": {"2": toy["poc"]}, "report": report}
    json.dump(spec, open(os.path.join(td, tname + ".json"), "w"), indent=1)
    return tname


def cells_of(text, line_re=r"^cells (.+)$"):
    m = None
    for m in re.finditer(line_re, text, re.M):
        pass
    if not m:
        return None
    out = {}
    for kv in m.group(1).split():
        k, _, v = kv.partition("=")
        out[k] = int(v) if v.lstrip("-").isdigit() else v
    return out


def run(cmd, env, log):
    p = subprocess.run(cmd, cwd=SRC, env=env, capture_output=True, text=True)
    with open(log, "w") as fh:
        fh.write(p.stdout + "\n[stderr]\n" + p.stderr)
    return p


def judge(td, tname, cand, work_root, n=2):
    env = dict(os.environ, VP_TARGETS=td, VP_TARGET=tname, VP_SINK_OBJECT="1", VP_RZ="8", VP_HARNESS="reference",
               VP_WORK_ROOT=work_root, VP_SPLIT_PTR="0", VP_MAX_TIME="300", VP_COUNT_TIME="120")
    env.pop("VP_BOUND_T", None)
    log = os.path.join(TMP, f"{tname}_{cand}.log")
    p = run([sys.executable, "verify.py", "--target", tname, "--candidate", cand, "--n", str(n), "--count",
             "--reference", "--max-time", "300", "--count-time", "120"], env, log)
    return p, log


def main():
    if not shutil.which("klee") and not os.path.exists("/opt/klee_build/bin/klee"):
        print("SKIPPED: no KLEE")
        return 0
    td = os.path.join(TMP, "targets")
    os.makedirs(td)
    for name, toy in TOYS.items():
        if ONLY and name not in ONLY:
            continue
        print(f"\n[{name}]")
        tb, tr = make(td, name, toy, True), make(td, name, toy, False)
        wb, wr = os.path.join(TMP, "work_" + tb), os.path.join(TMP, "work_" + tr)
        os.makedirs(wb); os.makedirs(wr)
        for cand in toy["cands"]:
            pb, lb = judge(td, tb, cand, wb)
            pr, lr = judge(td, tr, cand, wr)
            fitted = cells_of(pb.stdout)
            direct = cells_of(pr.stdout)
            bline = re.search(r"^BOUNDED: (.+)$", pb.stdout, re.M)
            if name == "offbyone" and cand == "hard":
                check(f"{cand}: a fix hard-coding the real size is not fitted (B1, literal in the swept range)",
                      ("NO IMPACT: COUNT_NOT_FITTED" in pb.stdout or "not fitted" in (bline.group(1) if bline else "")),
                      True)
                continue
            if not fitted or not direct:
                check(f"{cand}: both runs counted (logs {lb}, {lr})", (bool(fitted), bool(direct)), (True, True))
                continue
            check(f"{cand}: the fitted line says counting=fitted", fitted.get("counting"), "fitted")
            for c in ("removed", "remaining", "introduced", "divergent", "equivalent", "domain"):
                check(f"{cand}: {c} fitted = direct ({direct.get(c)})", fitted.get(c), direct.get(c))
            per_t = {}
            for m in re.finditer(r"cells_at_t t=(\d+) (.+)$", pb.stdout, re.M):
                per_t[int(m.group(1))] = {k: int(v) for k, v in (kv.partition("=")[::2] for kv in m.group(2).split())
                                         if v.lstrip("-").isdigit()}
            if per_t and name in ("offbyone", "linear"):
                t_c = max(per_t)
                cell = "removed" if cand == "fix" else "remaining"
                ratio = per_t[t_c][cell] * toy["real"] // (toy["per_t"] * t_c - (toy["per_t"] * toy["t_real"] - toy["real"]))
                check(f"{cand}: a single ratio from t={t_c} would not give the {cell} cell", ratio != direct[cell], True)
            check(f"{cand}: the BOUNDED line is printed", bool(bline), True)
            vb = re.search(r"^VERDICT: (.+?)\s+\[", pb.stdout, re.M)
            vr = re.search(r"^VERDICT: (.+?)\s+\[", pr.stdout, re.M)
            check(f"{cand}: the verdict at the real size is the direct run's",
                  vb.group(1) if vb else None, vr.group(1) if vr else None)
        if name == "cap":
            rec = os.path.join(wb, f"bounds_{tb}_N2", "bounds.json")
            plan = json.load(open(rec))["plan"] if os.path.exists(rec) else {}
            check("cap: B1 raised the lowest fit point above the literal 3000 (n(t) > 3000)",
                  bool(plan) and min(plan["fit"]) * toy["per_t"] - (toy["per_t"] * toy["t_real"] - toy["real"]) > 3000,
                  True)
    print()
    if not KEEP:
        shutil.rmtree(TMP, ignore_errors=True)
    else:
        print(f"kept {TMP}")
    if FAILS:
        print(f"{len(FAILS)} FAILED:\n  " + "\n  ".join(FAILS))
        return 1
    print("ALL TESTS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
