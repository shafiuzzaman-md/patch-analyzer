#!/usr/bin/env python3
"""Replay crash artifacts that have no sanitizer report, then re-summarize their trials."""
import glob, json, os, shutil, sys
BASE = os.path.join(os.environ.get('BASELINES_ROOT', '.'), 'fuzz')
sys.path.insert(0, BASE + '/bin')
import fz

cpu = sys.argv[1] if len(sys.argv) > 1 else '0'
os.environ['FZ_CPU'] = cpu
todo = 0
for rf in sorted(glob.glob(BASE + '/work/*/*/fuzz/*/result.json')):
    r = json.load(open(rf))
    T = os.path.dirname(rf)
    miss = [a for a in r.get('artifacts', []) if a['kind'] == 'crash' and not (a.get('report') or {}).get('top')]
    if not miss:
        continue
    # one replay per distinct content, at most 40 per trial
    seen, pick = set(), []
    for a in miss:
        p = T + '/art/' + a['name']
        if not os.path.exists(p):
            continue
        h = open(p, 'rb').read()
        if h in seen:
            continue
        seen.add(h); pick.append(a['name'])
        if len(pick) >= 40:
            break
    if not pick:
        continue
    todo += 1
    tmp = T + '/retriage_in'
    shutil.rmtree(tmp, ignore_errors=True); os.makedirs(tmp)
    for n in pick:
        shutil.copy(T + '/art/' + n, tmp + '/' + n)
    out = fz.replay(r['task'], r['cand'], tmp, T + '/retriage')
    os.makedirs(T + '/triage', exist_ok=True)
    for n in pick:
        src = T + '/retriage/res/' + n + '.txt'
        if os.path.exists(src):
            shutil.copy(src, T + '/triage/' + n + '.txt')
            shutil.copy(T + '/retriage/res/' + n + '.rc', T + '/triage/' + n + '.txt.rc')
    shutil.rmtree(tmp, ignore_errors=True)
    s = fz.summarize(r['task'], r['cand'], r['trial'], r['dur'], r.get('docker_rc'))
    print(r['task'], r['cand'], r['trial'], 'replayed', len(pick), 'found', s['found'], s.get('match_sigs'))
print('trials re-triaged:', todo)
