"""Records what SPatch's split.py decided for the current commit (added by the baseline harness)."""
import json, os, shutil
CUR = {"events": [], "dse": []}
def start(cand):
    CUR["cand"] = cand; CUR["events"] = []; CUR["dse"] = []
def ev(kind, **kw):
    kw["kind"] = kind
    CUR["events"].append(kw)
def dse(**kw):
    d = "/w/dse/%s/%d" % (CUR["cand"], len(CUR["dse"]))
    os.makedirs(d, exist_ok=True)
    shutil.copyfile(kw["orig"], d + "/orig.c")
    shutil.copyfile(kw["minified"], d + "/minified.c")
    kw["dir"] = d
    kw["func_range"] = list(kw["func_range"])
    CUR["dse"].append(kw)
    ev("dse_input_saved", file=kw["file"], func=kw["func"], dir=d)
def finish(extra):
    out = dict(CUR); out.update(extra)
    os.makedirs("/w/events", exist_ok=True)
    json.dump(out, open("/w/events/%s.json" % CUR["cand"], "w"), indent=1)
