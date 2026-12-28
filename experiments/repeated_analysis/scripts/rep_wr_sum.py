#!/usr/bin/env python3
"""rep_wr_sum.py DIR...: one line per replayed Incomplete fix verdict (the WRJSON line of wr_in_allwit.py)."""
import json, sys, os
for d in sys.argv[1:]:
    l = next((x for x in open(os.path.join(d, "run.out"), errors="replace") if x.startswith("WRJSON ")), None)
    if not l: print(os.path.basename(d), "no WRJSON"); continue
    j = json.loads(l[7:]); R = j["rows"]
    def n(tag, key="violates"): return sum(1 for r in R if (r.get(tag) or {}).get(key))
    print(os.path.basename(d), "N", j["N"], "classes", j["classes"], "convicting", j["convicting_paths"], "distinct", j["distinct_inputs"], "bin", j["cand_binary"], "vul_bin", j["vul_binary"],
          "| cand violates on domain bytes", n("cand"), "ran", n("cand", "ran"), "| on whole witness", n("cand_w"), "| vul violates on domain bytes", n("vul"), "whole", n("vul_w"),
          "| excluded", n("cand", "excluded"), "errors", j.get("errors"))
