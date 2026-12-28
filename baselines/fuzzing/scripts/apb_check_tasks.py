#!/usr/bin/env python3
"""apb_check.py restricted to the tasks named in APB_TASKS (trial m10), with one row per patch whether it
passes or fails; writes results/apb_check_<APB_NAME>.json."""
import json, os, shutil, sys
BASE = os.path.join(os.environ.get('BASELINES_ROOT', '.'), 'fuzz')
sys.path.insert(0, BASE + '/bin')
import fz
os.environ.setdefault('FZ_CPU', '0')
TASKS = os.environ['APB_TASKS'].split()


def outcome(res):
    if not res:
        return 'no replay'
    if res.get('error'):
        return 'reported bug' if res.get('match') or res.get('F_depth') == 1 else 'crash elsewhere'
    return 'fails' if res.get('rc') not in ('0', None) else 'clean'


rows = []
for task in TASKS:
    for cand in ('dev', 'claude', 'gemini', 'gpt'):
        T = '%s/fuzz/m10' % fz.wdir(task, cand)
        row = {'task': task, 'cand': cand}
        if not os.path.exists(T + '/result.json'):
            row['verdict'] = 'no trial'; rows.append(row); continue
        r = json.load(open(T + '/result.json'))
        row.update({'seedmode': r.get('seedmode'), 'restarts': r['restarts'], 'n_crash': r['n_crash'],
                    'non_crash': ','.join(r.get('non_crash') or []), 'found': r.get('found'), 'near_found': r.get('near_found')})
        arts = [a for a in r['artifacts'] if a['kind'] in ('crash', 'timeout', 'oom')]
        fail = r['n_crash'] > 0 or bool(r.get('non_crash'))
        row['verdict'] = 'fail' if fail else 'pass'
        if not fail:
            rows.append(row); print(task, cand, 'pass', flush=True); continue
        if not arts:
            row['first'] = 'no artifact'; rows.append(row); continue
        a = min(arts, key=lambda z: z['t'])
        rep = a.get('report') or {}
        top = rep.get('top') or {}
        row.update({'first': a['kind'], 'first_name': a['name'], 'first_t': a['t'], 'first_summary': rep.get('summary') or rep.get('error'),
                    'first_top': '%s %s:%s' % (top.get('func'), top.get('file'), top.get('line')),
                    'first_is_reported_bug': bool(rep.get('match') or rep.get('F_depth') == 1),
                    'first_in_F': rep.get('in_F'), 'first_at_line': rep.get('at_reported_line')})
        d = '%s/apb_check/%s_%s' % (BASE, task, cand)
        shutil.rmtree(d, ignore_errors=True); os.makedirs(d + '/in')
        shutil.copy(T + '/art/' + a['name'], d + '/in/input')
        for c in (cand, 'vul'):
            k = 'vul' if c == 'vul' else 'patch'
            st = '%s/build/status.json' % fz.wdir(task, c)
            if not os.path.exists(st) or not json.load(open(st)).get('ok'):
                row[k] = 'no build'; continue
            res = fz.replay(task, c, d + '/in', d + '/res_' + c)['input']
            row[k] = outcome(res); row[k + '_rc'] = res.get('rc')
            row[k + '_top'] = '%s %s:%s' % ((res.get('top') or {}).get('func'), (res.get('top') or {}).get('file'), (res.get('top') or {}).get('line'))
            row[k + '_summary'] = res.get('summary') or res.get('error')
        rows.append(row)
        print(task, cand, row['first'], row['first_top'], 'patch=%s vul=%s' % (row.get('patch'), row.get('vul')), flush=True)
os.makedirs(BASE + '/results', exist_ok=True)
json.dump(rows, open(BASE + '/results/apb_check_%s.json' % os.environ.get('APB_NAME', 'tasks'), 'w'), indent=1)
print('DONE', len(rows), flush=True)
