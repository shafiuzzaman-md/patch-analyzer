#!/usr/bin/env python3
"""Runs SPatch's split() on base->candidate commits, the way fetchCommit.process() does for parent->child pairs.
usage: driver.py <project dir> <program name> <cand>..."""
import sys, os, time, signal, traceback
os.chdir("/w/main"); sys.path.insert(0, "/w/main")
import git
import spatch_hook as H
from split.split import split
from fetchCommit import writeCompile

P, program, cands = sys.argv[1].rstrip("/") + "/", sys.argv[2], sys.argv[3:]
LIMIT = int(os.environ.get("SPATCH_TIMEOUT", "1800"))
makelogs = writeCompile("/w/makelog")
repo = git.Repo(P)
class Timeout(Exception): pass
def alarm(*_): raise Timeout()
signal.signal(signal.SIGALRM, alarm)
for c in cands:
    H.start(c)
    t0 = time.time(); status = "done"; err = ""
    try:
        prt = repo.commit("spatch_base").hexsha
        cld = repo.commit("spatch_" + c).hexsha
        repo.git.checkout(prt, force=True)
        diff = repo.git.diff(prt, cld, "-U0")
        signal.alarm(LIMIT)
        split(prt, cld, diff, P, program, makelogs)
    except Timeout:
        status = "timeout"
    except Exception as e:
        status = "exception"; err = traceback.format_exc()[-3000:]
    finally:
        signal.alarm(0)
    H.finish({"status": status, "error": err, "seconds": round(time.time() - t0, 1), "makelog_lines": len(makelogs)})
    print("CAND", c, status, round(time.time() - t0, 1), flush=True)
