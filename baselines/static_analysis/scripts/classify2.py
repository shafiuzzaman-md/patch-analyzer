#!/usr/bin/env python3
"""Classify every (task, version, analyzer, setting): does the analyzer flag the reported
access, another out-of-bounds access in the function under test, or nothing; write the CSV."""
import csv, glob, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
W = os.environ.get("STATIC_ROOT") or os.path.dirname(HERE)
CSA_OOB = {"alpha.security.ArrayBoundV2", "alpha.security.ArrayBound", "alpha.security.ReturnPtrRange",
           "alpha.unix.cstring.OutOfBounds", "unix.cstring.OutOfBounds"}
CQ_OOB = {"cpp/overflow-buffer", "cpp/static-buffer-overflow", "cpp/overrunning-write",
          "cpp/very-likely-overrunning-write", "cpp/unbounded-write", "cpp/overflow-destination",
          "cpp/invalid-pointer-deref", "cpp/overrun-write", "cpp/badly-bounded-write",
          "cpp/overrunning-write-with-float", "cpp/no-space-for-terminator", "cpp/unsafe-strncat",
          "cpp/overflowing-snprintf", "cpp/offset-use-before-range-check", "cpp/allocation-too-small",
          "cpp/suspicious-allocation-size", "cpp/unsafe-strcat", "cpp/unsafe-strncat"}


HARNESS_FILES = {"sb_harness.c", "sb_harness_own.c", "sb_harness_orig.c", "sb_pf.h", "vp_model.h", "vp_harness.h",
                 "sb_unit_h.c", "sb_unit_h2.c"}


IKOS_KIND = {12: "NullPointerDereference", 17: "InvalidPointerDereference", 18: "UnknownMemoryAccess", 21: "BufferOverflowGets",
             22: "BufferOverflow", 36: "UnknownFunctionCallPointer"}
IKOS_OOB = {"InvalidPointerDereference", "UnknownMemoryAccess", "BufferOverflowGets", "BufferOverflow"}


def rule_name(analyzer, f):
    if analyzer == "ikos":
        k = int(f["rule"].split(":")[1])
        return "ikos:" + IKOS_KIND.get(k, str(k))
    return f["rule"]


def is_oob(analyzer, f):
    if analyzer == "csa":
        return f["rule"] in CSA_OOB
    if analyzer == "ikos":
        return f["rule"][5:] in IKOS_OOB          # named by rule_name already
    return f["rule"] in CQ_OOB


def attribute(analyzer, f, fr, fn):
    """(line in the function under test, via a callee) or None."""
    inside = lambda file, line: file == "sb_module.c" and line is not None and fr[0] <= line <= fr[1]
    if f["file"] in HARNESS_FILES:
        return None                      # the harness's own code, a stand-in the function calls
    if inside(f["file"], f["line"]):
        return f["line"], False
    if analyzer == "csa":
        hit = None
        for file, line in f.get("path", []):
            if inside(file, line):
                hit = line
        return (hit, True) if hit is not None else None
    if analyzer == "ikos":
        for func, file, line in f.get("context", []):
            if func == fn and inside(file, line):
                return line, True
    return None


def tid(task):
    """arvo10486 -> arvo:10486"""
    for p in ("arvo", "ossfuzz"):
        if task.startswith(p) and ":" not in task:
            return p + ":" + task[len(p):]
    return task


def main():
    rows = []
    for mp in sorted(glob.glob(os.path.join(W, "units", "*", "*", "meta.json"))):
        u = os.path.dirname(mp)
        meta = json.load(open(mp))
        for analyzer in ("csa", "ikos", "codeql"):
            for setting in (("h", "hd", "mod") if analyzer == "csa" else ("h", "mod")):
                p = os.path.join(u, "out", f"{analyzer}_{setting}.json")
                row = {"task": tid(meta["task"]), "target": meta["target"], "version": meta["version"],
                       "candidate": meta["candidate"],
                       "pf_null": len(meta.get("pf_null") or []), "blob_missing": len(meta.get("blob_missing") or []),
                       "analyzer": analyzer,
                       "setting": {"h": "with_harness", "hd": "with_harness_deep_inlining", "mod": "module_alone"}[setting],
                       "function": meta["function"], "report_line": meta["report_line"],
                       "reported_lines": " ".join(map(str, meta["reported_lines"])),
                       "sink_request": int(bool(meta.get("sink_request")))}
                if not os.path.exists(p):
                    row.update({"status": "not_run", "class": "failed"})
                    rows.append(row); continue
                r = json.load(open(p))
                fr = r.get("fnrange")
                row.update({"status": r["status"], "seconds": r["seconds"], "harness_unit": r.get("hmode", ""),
                            "reached": "" if r.get("reached") is None else int(bool(r.get("reached"))),
                            "function_lines": f"{fr[0]}-{fr[1]}" if fr else "",
                            "error": (r.get("error") or "")[:200]})
                if r["status"] not in ("ok",) or not fr:
                    # a finding written before a timeout is not a result
                    row["class"] = "failed"
                    if not fr:
                        row["error"] = row["error"] or "function under test not found"
                    rows.append(row); continue
                oob, other, definite = [], [], 0
                rep = set(meta["reported_lines"])
                for f in r["findings"]:
                    f["rule"] = rule_name(analyzer, f)
                    a = attribute(analyzer, f, fr, meta["function"])
                    if a is None:
                        continue
                    line, via = a
                    if is_oob(analyzer, f):
                        oob.append((line, via, f))
                        if analyzer == "ikos" and f.get("status") == "error":
                            definite += 1
                    else:
                        other.append((line, f))
                hit = sorted({l for l, _, _ in oob if l in rep})
                cls = "reported" if hit else ("other_oob" if oob else "none")
                row.update({"class": cls,
                            "oob_findings": len(oob),
                            "oob_lines": " ".join(map(str, sorted({l for l, _, _ in oob}))),
                            "reported_hit_lines": " ".join(map(str, hit)),
                            "reported_hit_definite": int(any(f.get("status") == "error" for l, _, f in oob if l in rep)),
                            "via_callee": int(any(v for l, v, _ in oob if l in rep)),
                            "reported_hit_rules": " ".join(sorted({f["rule"] for l, _, f in oob if l in rep})),
                            "ikos_definite": definite,
                            "rules": " ".join(sorted({f["rule"] for _, _, f in oob})),
                            "other_findings": len(other),
                            "other_rules": " ".join(sorted({f["rule"] for _, f in other}))})
                rows.append(row)
    cols = ["task", "target", "version", "candidate", "analyzer", "setting",
            "status", "seconds", "class", "harness_unit", "reached", "function", "function_lines", "report_line", "reported_lines",
            "reported_hit_lines", "reported_hit_rules", "reported_hit_definite", "via_callee", "oob_findings", "oob_lines",
            "ikos_definite", "rules", "other_findings", "other_rules", "sink_request", "pf_null",
            "blob_missing", "error"]
    out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(W, "static_analyzers.csv")
    with open(out, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in cols})
    print(len(rows), "rows ->", out)


main()
