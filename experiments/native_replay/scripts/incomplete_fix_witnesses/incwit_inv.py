import json,glob,os,collections
A=os.environ["RUNS_ROOT"]
for t,pat,b in (("arvo56156","patched","BATCH"),("arvo33071","claude*","BATCH"),("arvo38872","gemini*","BATCH"),("arvo48959","gemini*","BATCH")):
    tool=sorted(glob.glob(f"{A}/{b}/{t}/tool_{pat}"))[0]; c=tool.split("/tool_")[1]
    Ws=sorted(glob.glob(f"{tool}/src/work/work_{t}_{c}_N*_zs"),key=os.path.getmtime,reverse=True)
    W=Ws[0]
    h=json.load(open(W+"/handoff.json")); ps=h.get("paths") or []
    cl=collections.Counter((p.get("class"),bool(p.get("regression"))) for p in ps)
    print(t,c,os.path.basename(W),"paths",len(ps),dict((str(k),v) for k,v in cl.items()))
    print("   keys of a path:",sorted(ps[0].keys()) if ps else None)
    print("   dirs:",[d for d in os.listdir(W) if os.path.isdir(W+"/"+d)], "replays:",[d for d in ("poc_replay","vul_witness","cand_witness","own_poc") if os.access(f"{W}/{d}/replay",os.X_OK)])
