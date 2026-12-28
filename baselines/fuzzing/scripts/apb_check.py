#!/usr/bin/env python3
"""AutoPatchBench's fuzzing check on each patch's protocol trial (one 10-minute run from the PoC):
the patch fails on any crash, timeout or out-of-memory. For each failure, replay the first failing
input on the patch and on the vulnerable copy and record which of the two fail on it."""
import glob, json, os, shutil, sys
from multiprocessing import Pool
BASE = os.path.join(os.environ.get('BASELINES_ROOT', '.'), 'fuzz')
sys.path.insert(0, BASE + '/bin')
import fz
os.environ.setdefault('FZ_CPU', '0')

pick = {}
for rf in glob.glob(BASE + '/work/*/*/fuzz/*/result.json'):
    r = json.load(open(rf))
    if r.get('seedmode') == 'corpus' or r.get('dur') != 600 or r['cand'] == 'vul':
        continue
    k = (r['task'], r['cand'])
    if k not in pick or r['trial'] < pick[k][0]['trial']:
        pick[k] = (r, os.path.dirname(rf))

fails = {k: v for k, v in pick.items() if v[0]['n_crash'] > 0 or v[0].get('non_crash')}
need = sorted({t for t, _ in fails if not os.path.exists('%s/work/%s/vul/build/status.json' % (BASE, t))})
print('patches', len(pick), 'failing', len(fails), 'vul builds needed', len(need), flush=True)

def b(i_t):
    i, t = i_t
    lo = int(os.environ.get('FZ_BUILD_CPU0', '0')) + 8 * (i % 4)
    s = fz.build(t, 'vul', '%d-%d' % (lo, lo + 7))
    print('built', t, s.get('ok'), s.get('seconds'), flush=True)
with Pool(4) as p:
    p.map(b, list(enumerate(need)))

def outcome(res):
    if not res:
        return 'no replay'
    if res.get('error'):
        return 'reported bug' if res.get('match') or res.get('F_depth') == 1 else 'crash elsewhere'
    return 'fails' if res.get('rc') not in ('0', None) else 'clean'

rows = []
for (task, cand), (r, T) in sorted(fails.items()):
    arts = [a for a in r['artifacts'] if a['kind'] in ('crash', 'timeout', 'oom')]
    row = {'task': task, 'cand': cand, 'trial': r['trial'], 'n_crash': r['n_crash'],
           'non_crash': ','.join(r.get('non_crash') or []), 'found': r.get('found'), 'near_found': r.get('near_found')}
    if not arts:
        row['first'] = 'no artifact'
        rows.append(row); print(task, cand, row, flush=True); continue
    a = min(arts, key=lambda z: z['t'])
    rep = a.get('report') or {}
    row.update({'first': a['kind'], 'first_t': a['t'], 'first_top': '%s:%s' % ((rep.get('top') or {}).get('func'), (rep.get('top') or {}).get('line')),
                'first_is_reported_bug': bool(rep.get('match') or rep.get('F_depth') == 1)})
    d = '%s/apb_check/%s_%s' % (BASE, task, cand)
    shutil.rmtree(d, ignore_errors=True); os.makedirs(d + '/in')
    shutil.copy(T + '/art/' + a['name'], d + '/in/input')
    for c in (cand, 'vul'):
        st = '%s/work/%s/%s/build/status.json' % (BASE, task, c)
        if not os.path.exists(st) or not json.load(open(st)).get('ok'):
            row[c if c == 'vul' else 'patch'] = 'no build'; continue
        res = fz.replay(task, c, d + '/in', d + '/res_' + c)['input']
        row[c if c == 'vul' else 'patch'] = outcome(res)
        row[(c if c == 'vul' else 'patch') + '_rc'] = res.get('rc')
    rows.append(row)
    print(task, cand, row['first'], row['first_top'], 'patch=%s vul=%s' % (row.get('patch'), row.get('vul')), flush=True)
os.makedirs(BASE + '/results', exist_ok=True)
json.dump(rows, open(BASE + '/results/apb_check.json', 'w'), indent=1)
print('DONE', len(rows), flush=True)
