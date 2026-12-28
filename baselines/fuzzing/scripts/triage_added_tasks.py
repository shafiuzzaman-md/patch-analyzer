#!/usr/bin/env python3
"""Triage of the 24-hour fuzzing runs listed in the job files of TRIAGE_JOBS. It is triage.py on these runs,
with F kept as the top frame where F is the fuzzer's entry point.

Writes only under TRIAGE_OUT. Reads work/<task>/<cand>/fuzz/h24 and the builds in work/.
Vulnerable builds that work/ lacks are built here, under builds/<task>/vul, with build_in.sh.
Every docker container is pinned to one CPU of TRIAGE_CPUS.

  triage_added_tasks.py builds   build the missing vulnerable versions (4 at a time, 8 CPUs each)
  triage_added_tasks.py stageA  replay crash artifacts that have no symbolized report, on the patched build
  triage_added_tasks.py stageB  replay the first input of every crash signature on patch, vul and dev
"""
import glob, json, os, queue, re, shutil, subprocess, sys, threading, time
from concurrent.futures import ThreadPoolExecutor

BASE = os.path.join(os.environ.get('BASELINES_ROOT', '.'), 'fuzz')
OUT = os.environ.get('TRIAGE_OUT') or BASE + '/triage_added_tasks'
BIN = BASE + '/bin'
sys.path.insert(0, BIN)
import fz  # classify, parse_report, task_meta (meta.json exists for every task, so it only reads), image

HOSTUID = '%d:%d' % (os.getuid(), os.getgid())
ENV = dict(os.environ)
_c = os.environ.get('TRIAGE_CPUS', '0-%d' % ((os.cpu_count() or 1) - 1)).split('-')
CPUS = list(range(int(_c[0]), int(_c[-1]) + 1))
ENV.pop('DOCKER_API_VERSION', None)
_lk = threading.Lock()


def log(*a):
    with _lk, open(OUT + '/tri.log', 'a') as f:
        f.write(time.strftime('%Y-%m-%dT%H:%M:%S ') + ' '.join(map(str, a)) + '\n')


def fresh_dir(d):
    """Return d, or d.N if d exists (nothing is ever deleted)."""
    if not os.path.exists(d):
        os.makedirs(d)
        return d
    n = 1
    while os.path.exists('%s.%d' % (d, n)):
        n += 1
    os.makedirs('%s.%d' % (d, n))
    return '%s.%d' % (d, n)


# ---------------------------------------------------------------- builds

def bdir(task, cand):
    cands = ['%s/work/%s/%s/build' % (BASE, task, cand)]
    if cand == 'vul':
        cands.append('%s/builds/%s/vul' % (OUT, task))
    for d in cands:
        st = d + '/status.json'
        if os.path.exists(st) and json.load(open(st)).get('ok'):
            return d
    return None


def build_vul(task, cpus):
    W = '%s/builds/%s/vul' % (OUT, task)
    st = W + '/status.json'
    if os.path.exists(st):
        return json.load(open(st))
    os.makedirs(W)
    t0 = time.time()
    log('build start', task, cpus)
    r = subprocess.run(['docker', 'run', '--rm', '--name', 'tri24f_build_%s_vul' % task, '--cpuset-cpus', cpus, '-m', '24g',
                        '-e', 'HOSTUID=' + HOSTUID, '-v', W + ':/w', '-v', BIN + ':/fzbin:ro', fz.image(task),
                        'bash', '/fzbin/build_in.sh'], env=ENV, capture_output=True, timeout=3 * 3600)
    rd = lambda f: open(W + '/' + f).read().strip() if os.path.exists(W + '/' + f) else None
    s = {'task': task, 'cand': 'vul', 'rc': r.returncode, 'seconds': round(time.time() - t0), 'fuzzer': rd('fuzzer'),
         'apply': rd('apply_status'), 'compile_rc': rd('compile_rc'), 'sha_before': rd('sha_before'),
         'sha_after': rd('sha_after'), 'poc_rc': rd('poc_rc'), 'engine': rd('engine') or 'libf', 'patch_source': 'none (vulnerable)'}
    s['rebuilt'] = s['sha_before'] != s['sha_after']
    if os.path.exists(W + '/poc_replay.txt'):
        s['poc'] = fz.classify(open(W + '/poc_replay.txt', errors='replace').read(), fz.task_meta(task))
    s['ok'] = r.returncode == 0 and s['compile_rc'] == '0' and os.path.exists('%s/out/%s' % (W, s['fuzzer']))
    json.dump(s, open(st, 'w'), indent=1)
    log('build end', task, s['ok'], s['seconds'], 'poc_rc', s['poc_rc'])
    return s


# ---------------------------------------------------------------- replay

KIND = re.compile(r'(AddressSanitizer|UndefinedBehaviorSanitizer|LeakSanitizer|libFuzzer|MemorySanitizer): ([\w-]+(?: [\w-]+)?)')


def outcome(c, rc, secs):
    e = (c.get('error') or '') + ' ' + (c.get('summary') or '')
    if 'libFuzzer: timeout' in e:
        return 'timeout'
    if 'out-of-memory' in e or 'allocation-size-too-big' in e or 'requested allocation size' in e:
        return 'oom'
    if c.get('error'):
        return 'crash'
    if rc == '137':
        return 'killed_120s' if secs is not None and secs >= 115 else 'killed_early'
    if rc == '0':
        return 'clean'
    return 'rc%s' % rc


def sigof(c):
    top = c.get('top') or {}
    s = c.get('summary') or c.get('error') or ''
    m = KIND.search(s)
    kind = m.group(2) if m else (s.strip()[:40] or '?')
    if not top:
        return 'noframe ' + kind
    return '%s %s:%s %s' % (top.get('func'), top.get('file'), top.get('line'), kind)


def classify_entry(text, meta):
    """fz.classify; when F is the fuzz entry, which the runtime filter drops, F is kept as the top frame."""
    c = fz.classify(text, meta)
    F = meta['F']
    if c.get('top') is None and fz.RUNTIME_FUNC.match(F):
        for func, loc in fz.parse_report(text)['frames']:
            if fz.norm(func) != F or 'llvm-project' in loc or 'compiler-rt' in loc:
                continue
            fl = loc.split(':')
            c['top'] = {'func': F, 'file': os.path.basename(fl[0]) if fl else '',
                        'line': int(fl[1]) if len(fl) > 1 and fl[1].isdigit() else None}
            c.update({'F_depth': 0, 'in_F': True, 'at_reported_line': False, 'in_reported_func': False, 'match': True})
            c.pop('why', None)
            break
    return c


def replay(task, cand, inputs, R, cpu, extra_asan=None, mem='12g'):
    """inputs: list of (name, src). R: output dir (made fresh). Returns {name: result} or None if no build."""
    B = bdir(task, cand)
    if B is None:
        return None
    b = json.load(open(B + '/status.json'))
    R = fresh_dir(R)
    os.makedirs(R + '/in')
    for name, src in inputs:
        shutil.copy(src, R + '/in/' + name)
    cmd = ['docker', 'run', '--rm', '--cpuset-cpus', str(cpu), '-m', mem, '-e', 'HOSTUID=' + HOSTUID]
    if extra_asan:
        cmd += ['-e', 'EXTRA_ASAN=' + extra_asan]
    cmd += ['-v', B + '/out:/out:ro', '-v', R + ':/r', '-v', BIN + ':/tribin:ro', fz.image(task),
            'bash', '/tribin/replay2.sh', b['fuzzer'], b.get('engine', 'libf')]
    t0 = time.time()
    try:
        r = subprocess.run(cmd, env=ENV, capture_output=True, timeout=len(inputs) * 135 + 600)
        drc = r.returncode
    except subprocess.TimeoutExpired:
        drc = 'timeout'
    meta = fz.task_meta(task)
    out = {}
    for name, src in inputs:
        tf = '%s/res/%s' % (R, name)
        if not os.path.exists(tf + '.txt'):
            out[name] = {'outcome': 'missing'}
            continue
        c = classify_entry(open(tf + '.txt', errors='replace').read(), meta)
        c['rc'] = open(tf + '.rc').read().strip() if os.path.exists(tf + '.rc') else None
        secs = None
        if os.path.exists(tf + '.time'):
            a, z = open(tf + '.time').read().split()
            secs = round(float(z) - float(a), 1)
        c['secs'] = secs
        c['outcome'] = outcome(c, c['rc'], secs)
        c['sig'] = sigof(c)
        c['src'] = src
        out[name] = c
    res = {'task': task, 'cand': cand, 'build': B, 'docker_rc': drc, 'seconds': round(time.time() - t0, 1),
           'extra_asan': extra_asan, 'results': out}
    json.dump(res, open(R + '/replay.json', 'w'), indent=1)
    return res


class Pool:
    """Run jobs, each holding one CPU from a fixed set, at most one container per CPU."""

    def __init__(self, cpus):
        self.q = queue.Queue()
        for c in cpus:
            self.q.put(c)
        self.ex = ThreadPoolExecutor(len(cpus))

    def submit(self, fn, *a, **kw):
        def run():
            cpu = self.q.get()
            try:
                return fn(*a, cpu=cpu, **kw)
            except Exception as e:  # keep going, record the failure
                log('job failed', fn.__name__, a[:2], repr(e))
                return {'error': repr(e)}
            finally:
                self.q.put(cpu)
        return self.ex.submit(run)


# ---------------------------------------------------------------- runs

def runs():
    out = []
    for jf in os.environ['TRIAGE_JOBS'].split():
        for l in open(jf):
            f = l.split()
            if len(f) < 4 or f[0] != 'fuzz':
                continue
            task, cand = f[1], f[2]
            d = '%s/work/%s/%s/fuzz/h24' % (BASE, task, cand)
            r = json.load(open(d + '/result.json'))
            out.append((task, cand, d, r))
    return sorted(out)


def readable_art(task, cand, d, cpu=CPUS[-1]):
    """The run's art dir, or a copy made here by a root container when the run left root-owned files."""
    src = d + '/art'
    names = os.listdir(src)
    if all(os.access(src + '/' + n, os.R_OK) for n in names):
        return src
    dst = '%s/artcopy/%s_%s_%s' % (OUT, task, cand, os.path.basename(d))
    if os.path.exists(dst + '/.done'):
        return dst
    os.makedirs(dst, exist_ok=True)
    r = subprocess.run(['docker', 'run', '--rm', '--cpuset-cpus', str(cpu), '-w', '/', '-v', src + ':/tri_src:ro',
                        '-v', dst + ':/tri_dst', fz.image(task), 'bash', '-c',
                        'cp -p /tri_src/* /tri_dst/ && chown -R %s /tri_dst' % HOSTUID],
                       env=ENV, capture_output=True, timeout=1800)
    if r.returncode != 0:
        raise RuntimeError('art copy failed %s %s: %s' % (task, cand, r.stderr[-300:]))
    open(dst + '/.done', 'w').write('copied from %s\n' % src)
    log('artcopy', task, cand, len(names), 'files')
    return dst


def crashes(r):
    return sorted([a for a in r['artifacts'] if a['kind'] == 'crash'], key=lambda a: (a['t'], a['name']))


def has_frame(a):
    rep = a.get('report') or {}
    return bool(rep.get('top'))


def stageA():
    pool = Pool(CPUS)
    futs = []
    plan = {}
    for task, cand, d, r in runs():
        miss = [a for a in crashes(r) if not has_frame(a)]
        if not miss:
            continue
        key = '%s_%s' % (task, cand)
        names = [('a%04d' % i, d + '/art/' + a['name'], a['name']) for i, a in enumerate(miss)]
        plan[key] = names
        for j in range(0, len(names), 20):
            chunk = names[j:j + 20]
            futs.append((key, pool.submit(replay, task, cand, [(n, s) for n, s, _ in chunk],
                                          '%s/stageA/%s/c%03d' % (OUT, key, j // 20))))
    json.dump(plan, open(OUT + '/stageA_plan.json', 'w'), indent=1)
    log('stageA', len(plan), 'runs', sum(len(v) for v in plan.values()), 'inputs', len(futs), 'containers')
    res = {}
    for key, f in futs:
        x = f.result()
        if x and 'results' in x:
            res.setdefault(key, {}).update(x['results'])
    json.dump(res, open(OUT + '/stageA.json', 'w'), indent=1)
    log('stageA done')


def stageA2():
    """Stage A for runs whose files are root-owned (a container killed before its final chown leaves them so)."""
    plan0 = json.load(open(OUT + '/stageA_plan.json'))
    A0 = json.load(open(OUT + '/stageA.json'))
    pool = Pool(CPUS)
    futs, plan = [], {}
    for task, cand, d, r in runs():
        key = '%s_%s' % (task, cand)
        if key not in plan0:
            continue
        miss_names = [n for n, s, o in plan0[key] if n not in A0.get(key, {})]
        if not miss_names:
            continue
        art = readable_art(task, cand, d)
        names = [(n, art + '/' + o, o) for n, s, o in plan0[key] if n in miss_names]
        plan[key] = names
        for j in range(0, len(names), 20):
            chunk = names[j:j + 20]
            futs.append((key, pool.submit(replay, task, cand, [(n, s) for n, s, _ in chunk],
                                          '%s/stageA2/%s/c%03d' % (OUT, key, j // 20))))
    json.dump(plan, open(OUT + '/stageA2_plan.json', 'w'), indent=1)
    log('stageA2', len(plan), 'runs', sum(len(v) for v in plan.values()), 'inputs', len(futs), 'containers')
    res = {}
    for key, f in futs:
        x = f.result()
        if x and 'results' in x:
            res.setdefault(key, {}).update(x['results'])
    json.dump(res, open(OUT + '/stageA2.json', 'w'), indent=1)
    log('stageA2 done')


def signatures():
    """Per crashing run: every crash artifact with its signature (report, else stage-A replay)."""
    A = json.load(open(OUT + '/stageA.json')) if os.path.exists(OUT + '/stageA.json') else {}
    plan = json.load(open(OUT + '/stageA_plan.json')) if os.path.exists(OUT + '/stageA_plan.json') else {}
    if os.path.exists(OUT + '/stageA2.json'):
        for k, v in json.load(open(OUT + '/stageA2.json')).items():
            A.setdefault(k, {}).update(v)
    out = {}
    for task, cand, d, r in runs():
        cr = crashes(r)
        if not cr:
            continue
        key = '%s_%s' % (task, cand)
        byname = {orig: A.get(key, {}).get(n) for n, s, orig in plan.get(key, [])}
        arts = []
        for a in cr:
            if has_frame(a):
                c = a['report']
                arts.append({'name': a['name'], 't': a['t'], 'sig': sigof(c), 'sig_from': 'fuzz report',
                             'match': c.get('match'), 'F_depth': c.get('F_depth')})
            else:
                x = byname.get(a['name'])
                if x and x.get('outcome') in ('crash', 'timeout', 'oom') and x.get('top'):
                    arts.append({'name': a['name'], 't': a['t'], 'sig': x['sig'], 'sig_from': 'stage A replay',
                                 'match': x.get('match'), 'F_depth': x.get('F_depth')})
                else:
                    o = (x or {}).get('outcome', 'not replayed')
                    arts.append({'name': a['name'], 't': a['t'], 'sig': 'no repro (%s)' % o, 'sig_from': 'stage A replay',
                                 'match': None, 'F_depth': None})
        out[key] = {'task': task, 'cand': cand, 'dir': d, 'artifacts': arts}
    return out


def stageB():
    S = signatures()
    json.dump(S, open(OUT + '/signatures.json', 'w'), indent=1)
    pool = Pool(CPUS)
    futs = []
    plan = {}
    for key, s in sorted(S.items()):
        task, cand, d = s['task'], s['cand'], s['dir']
        first = {}
        for a in s['artifacts']:  # sorted by t
            first.setdefault(a['sig'], a)
        sel = {s['artifacts'][0]['name']: s['artifacts'][0]}
        for a in first.values():
            sel[a['name']] = a
        sel = sorted(sel.values(), key=lambda a: (a['t'], a['name']))
        art = readable_art(task, cand, d)
        names = [('i%03d' % i, art + '/' + a['name'], a['name']) for i, a in enumerate(sel)]
        plan[key] = names
        for b in (cand, 'vul', 'dev'):
            if b == 'dev' and cand == 'dev':
                continue
            for j in range(0, len(names), 10):
                chunk = names[j:j + 10]
                futs.append((key, b, pool.submit(replay, task, b, [(n, src) for n, src, _ in chunk],
                                                 '%s/stageB/%s/%s_c%02d' % (OUT, key, b, j // 10))))
    json.dump(plan, open(OUT + '/stageB_plan.json', 'w'), indent=1)
    log('stageB', len(plan), 'runs', sum(len(v) for v in plan.values()), 'inputs', len(futs), 'containers')
    res = {}
    for key, b, f in futs:
        x = f.result()
        if x is None:
            res.setdefault(key, {}).setdefault(b, None)
            continue
        if 'results' in x:
            res.setdefault(key, {}).setdefault(b, {}).update(x['results'])
    json.dump(res, open(OUT + '/stageB.json', 'w'), indent=1)
    log('stageB done')


def apb_outcome(res):
    """Outcome labels of apb_check.py."""
    if not res:
        return 'no replay'
    if res.get('error'):
        return 'reported bug' if res.get('match') or res.get('F_depth') == 1 else 'crash elsewhere'
    return 'fails' if res.get('rc') not in ('0', None) else 'clean'


def apb16():
    """apb_check_tasks.py for the OSS-Fuzz tasks, writing here: first failing input of each failing 10-minute OSS-Fuzz trial,
    replayed on the patch, the vulnerable build and the developer patch. A trial whose only artifacts are
    slow units is replayed on its first slow unit."""
    TASKS = ['ossfuzz42537014', 'ossfuzz42537168', 'ossfuzz42537171', 'ossfuzz42537670']
    pool = Pool(CPUS)
    jobs = []
    rows = []
    for task in TASKS:
        for cand in ('dev', 'claude', 'gemini', 'gpt'):
            T = '%s/fuzz/m10' % fz.wdir(task, cand)
            r = json.load(open(T + '/result.json'))
            row = {'task': task, 'cand': cand, 'trial': 'm10', 'seedmode': r.get('seedmode'), 'restarts': r['restarts'],
                   'n_crash': r['n_crash'], 'non_crash': ','.join(r.get('non_crash') or []), 'found': r.get('found'),
                   'near_found': r.get('near_found')}
            rows.append(row)
            fail = r['n_crash'] > 0 or bool(r.get('non_crash'))
            row['fails_any_artifact'] = fail
            arts = [a for a in r['artifacts'] if a['kind'] in ('crash', 'timeout', 'oom')]
            row['fails_crash_timeout_oom'] = bool(arts)
            if not fail:
                continue
            pool_arts = arts or [a for a in r['artifacts']]
            a = min(pool_arts, key=lambda z: (z['t'], z['name']))
            rep = a.get('report') or {}
            top = rep.get('top') or {}
            row.update({'first': a['kind'], 'first_name': a['name'], 'first_t': a['t'],
                        'first_summary': rep.get('summary') or rep.get('error'),
                        'first_top': '%s %s:%s' % (top.get('func'), top.get('file'), top.get('line')),
                        'first_is_reported_bug': bool(rep.get('match') or rep.get('F_depth') == 1)})
            art = readable_art(task, cand, T)
            for b in (cand, 'vul', 'dev'):
                if b == 'dev' and cand == 'dev':
                    continue
                jobs.append((row, b, pool.submit(replay, task, b, [('input', art + '/' + a['name'])],
                                                 '%s/apb16/%s_%s/%s' % (OUT, task, cand, b))))
    for row, b, f in jobs:
        x = f.result()
        k = 'patch' if b == row['cand'] else b
        if not x or 'results' not in x:
            row[k] = 'no build'
            continue
        res = x['results']['input']
        row[k] = apb_outcome(res)
        row[k + '_outcome'] = res.get('outcome')
        row[k + '_rc'] = res.get('rc')
        row[k + '_secs'] = res.get('secs')
        row[k + '_sig'] = res.get('sig')
    json.dump(rows, open(OUT + '/apb_check_ossfuzz.json', 'w'), indent=1)
    log('apb16 done', len(rows))


def stageBdev():
    """Stage B does not replay the runs of the developer patch on the patched build (the build is 'dev');
    replay those inputs on the dev build and write stageB_dev.json."""
    plan = json.load(open(OUT + '/stageB_plan.json'))
    pool = Pool(CPUS)
    futs = []
    for key, names in sorted(plan.items()):
        task, cand = key.rsplit('_', 1)
        if cand != 'dev':
            continue
        for j in range(0, len(names), 10):
            chunk = names[j:j + 10]
            futs.append((key, pool.submit(replay, task, 'dev', [(n, src) for n, src, _ in chunk],
                                          '%s/stageB/%s/dev_c%02d' % (OUT, key, j // 10))))
    log('stageBdev', len(futs), 'containers')
    res = {}
    for key, f in futs:
        x = f.result()
        if x and 'results' in x:
            res.setdefault(key, {}).setdefault('dev', {}).update(x['results'])
    json.dump(res, open(OUT + '/stageB_dev.json', 'w'), indent=1)
    log('stageBdev done')


def apb16dev():
    """The patched-build replay of the developer patches, which apb16 does not do."""
    rows = json.load(open(OUT + '/apb_check_ossfuzz.json'))
    pool = Pool(CPUS)
    jobs = []
    for row in rows:
        if row['cand'] != 'dev' or not row.get('first_name'):
            continue
        task = row['task']
        T = '%s/fuzz/m10' % fz.wdir(task, 'dev')
        art = readable_art(task, 'dev', T)
        jobs.append((row, pool.submit(replay, task, 'dev', [('input', art + '/' + row['first_name'])],
                                      '%s/apb16/%s_dev/dev' % (OUT, task))))
    out = []
    for row, f in jobs:
        x = f.result()
        r2 = {'task': row['task'], 'cand': 'dev'}
        if not x or 'results' not in x:
            r2['patch'] = 'no build'
        else:
            res = x['results']['input']
            r2.update({'patch': apb_outcome(res), 'patch_outcome': res.get('outcome'), 'patch_rc': res.get('rc'),
                       'patch_secs': res.get('secs'), 'patch_sig': res.get('sig')})
        out.append(r2)
    json.dump(out, open(OUT + '/apb_check_ossfuzz_dev.json', 'w'), indent=1)
    log('apb16dev done', len(out))


def xbuild(keys):
    """Replay every stage-B input of the given runs on all five builds of the task (second, independent replay)."""
    plan = json.load(open(OUT + '/stageB_plan.json'))
    pool = Pool(CPUS)
    futs = []
    for key in keys:
        task, cand = key.rsplit('_', 1)
        names = plan[key]
        for b in ('vul', 'dev', 'claude', 'gemini', 'gpt'):
            if bdir(task, b) is None:
                continue
            futs.append((key, b, pool.submit(replay, task, b, [(n, src) for n, src, _ in names],
                                             '%s/xbuild/%s/%s' % (OUT, key, b))))
    log('xbuild', len(keys), 'runs', len(futs), 'containers')
    res = {}
    for key, b, f in futs:
        x = f.result()
        if x and 'results' in x:
            res.setdefault(key, {})[b] = x['results']
    json.dump(res, open(OUT + '/xbuild.json', 'w'), indent=1)
    log('xbuild done')


if __name__ == '__main__':
    cmd = sys.argv[1]
    if cmd == 'builds':
        tasks = sys.argv[2:]
        groups = os.environ.get('TRIAGE_BUILD_GROUPS', '0-7 8-15 16-23 24-31').split()
        q = queue.Queue()
        for g in groups:
            q.put(g)

        def one(t):
            g = q.get()
            try:
                return build_vul(t, g)
            finally:
                q.put(g)
        with ThreadPoolExecutor(len(groups)) as ex:
            for t, s in zip(tasks, ex.map(one, tasks)):
                print(t, s.get('ok'), s.get('seconds'), s.get('poc_rc'), flush=True)
    elif cmd == 'stageA':
        stageA()
    elif cmd == 'xbuild':
        xbuild(sys.argv[2:])
    elif cmd == 'stageBdev':
        stageBdev()
    elif cmd == 'apb16dev':
        apb16dev()
    elif cmd == 'apb16':
        apb16()
    elif cmd == 'stageA2':
        stageA2()
    elif cmd == 'stageB':
        stageB()
