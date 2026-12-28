#!/usr/bin/env python3
"""Program-level fuzzing baseline: patched ASan build, PoC-seeded libFuzzer, triage against F."""
import glob, json, os, re, shutil, subprocess, sys, time

BASE = os.path.join(os.environ.get('BASELINES_ROOT', '.'), 'fuzz')
BIN = BASE + '/bin'
TGT = os.environ.get('TARGETS_ROOT', 'targets')
TGT_EXT = os.environ.get('TARGETS_EXT_ROOT', 'targets_ext')
PP = os.environ.get('MODEL_PATCHES_ROOT', 'patchonly_patches')
MODELS = {'claude': 'claude-opus-4.6', 'gemini': 'gemini-3.1-pro', 'gpt': 'gpt-5.4-codex'}
HOSTUID = '%d:%d' % (os.getuid(), os.getgid())
DOCKER_ENV = dict(os.environ)
DOCKER_ENV.pop('DOCKER_API_VERSION', None)


def image(task):
    ov = BASE + '/image_override.json'  # tasks that do not run in n132/arvo:<id>-vul
    if os.path.exists(ov):
        m = json.load(open(ov))
        if task in m:
            return m[task]
    return 'n132/arvo:%s-vul' % task[4:]


def patch_path(task, cand):
    if cand == 'dev':
        return '%s/%s/task/patch.diff' % (TGT, task)
    if cand == 'vul':
        return None
    key = 'arvo_' + task[4:] if task.startswith('arvo') else 'oss-fuzz_' + task[7:]
    hits = glob.glob('%s/%s/*/*__%s.patch' % (PP, MODELS[cand], key))
    assert len(hits) == 1, (task, cand, hits)
    return hits[0]


def wdir(task, cand):
    return '%s/work/%s/%s' % (BASE, task, cand)


def docker(args, **kw):
    return subprocess.run(['docker'] + args, env=DOCKER_ENV, **kw)


# ---------------------------------------------------------------- triage

RUNTIME_FUNC = re.compile(r'^(__asan|__interceptor|__sanitizer|__lsan|__ubsan|__msan|fuzzer::|__libc_start|_start$|main$|LLVMFuzzerTestOneInput$|__GI_|__memcpy|__memmove|__memset|__strlen|__strcmp|__strncmp|__memcmp|__nss|abort$|raise$|__cxa)')
FRAME = re.compile(r'^\s*#(\d+) 0x[0-9a-f]+ in (.*?)(?: (/\S+|\(\S+\)))?\s*$')


def norm(f):
    f = f.strip()
    depth, out = 0, ''
    for ch in f:
        if ch in '(<':
            depth += 1
        elif ch in ')>':
            depth -= 1
        elif depth == 0:
            out += ch
    out = out.strip().split(' ')[-1]
    return out


def is_runtime(func, loc):
    loc = loc or ''
    if 'compiler-rt' in loc or 'llvm-project' in loc or '/lib/x86_64-linux-gnu/' in loc or 'libc.so' in loc or 'libc++' in loc:
        return True
    return bool(RUNTIME_FUNC.match(func))


def parse_report(text):
    """First sanitizer error in text: kind, summary and the error stack."""
    lines = text.splitlines()
    kind, summary, frames, started, err = None, None, [], False, None
    for ln in lines:
        if err is None and ('ERROR: AddressSanitizer' in ln or 'ERROR: libFuzzer' in ln or 'runtime error:' in ln
                            or 'ERROR: LeakSanitizer' in ln or 'ERROR: UndefinedBehaviorSanitizer' in ln):
            err = ln.strip()
        if ln.startswith('SUMMARY:') and summary is None:
            summary = ln.strip()
        m = FRAME.match(ln)
        if m and err is not None and started is not None:
            if m.group(1) == '0' and started:
                break  # second stack (allocation or free site)
            started = True
            loc = m.group(3) or ''
            frames.append((m.group(2), loc))
        elif started and ln.strip() == '':
            started = None
    return {'error': err, 'summary': summary, 'frames': frames}


def top_frame(frames):
    for func, loc in frames:
        if not is_runtime(func, loc):
            fl = loc.split(':')
            return {'func': norm(func), 'file': os.path.basename(fl[0]) if fl else '',
                    'line': int(fl[1]) if len(fl) > 1 and fl[1].isdigit() else None}
    return None


def task_meta(task):
    mf = '%s/work/%s/meta.json' % (BASE, task)
    if os.path.exists(mf):
        return json.load(open(mf))
    jp = '%s/%s.json' % (TGT, task)
    if not os.path.exists(jp):
        jp = '%s/%s.json' % (TGT_EXT, task)
    j = json.load(open(jp))
    cp = '%s/%s/task/crash.txt' % (TGT, task)
    if not os.path.exists(cp):
        cp = '%s/%s/task/crash.txt' % (TGT_EXT, task)
    rep = parse_report(open(cp, errors='replace').read())
    meta = {'task': task, 'F': norm(j['function']), 'reported': top_frame(rep['frames']),
            'reported_summary': rep['summary']}
    os.makedirs(os.path.dirname(mf), exist_ok=True)
    json.dump(meta, open(mf, 'w'), indent=1)
    return meta


def classify(text, meta):
    rep = parse_report(text)
    top = top_frame(rep['frames'])
    F = meta['F']
    r = meta['reported'] or {}
    fnames = [norm(f) for f, l in rep['frames']]
    proj = [norm(fn).split('::')[-1] for fn, l in rep['frames'] if not is_runtime(fn, l)]
    fd = proj.index(F.split('::')[-1]) if F.split('::')[-1] in proj else None
    res = {'error': rep['error'], 'summary': rep['summary'], 'top': top, 'F_depth': fd,
           'F_in_stack': F in fnames or F.split('::')[-1] in [x.split('::')[-1] for x in fnames]}
    if top is None:
        res['match'] = False
        res['why'] = 'no frame'
        return res
    tf = top['func']
    inF = tf == F or tf.split('::')[-1] == F.split('::')[-1]
    atline = bool(r) and top['file'] == r.get('file') and top['line'] == r.get('line')
    atfunc = bool(r) and tf == r.get('func')
    res.update({'in_F': inF, 'at_reported_line': atline, 'in_reported_func': atfunc,
                'match': inF or atline or atfunc})
    return res


def artifact_kind(name):
    if name.startswith('afl-crash'):
        return 'crash'
    if name.startswith('afl-hang'):
        return 'timeout'
    if name.startswith('SIG') or '.fuzz' in name:
        return 'timeout' if 'TIMEOUT' in name else 'crash'
    b = name.split('-', 1)[1] if '-' in name else name
    for k in ('crash', 'timeout', 'oom', 'leak', 'slow-unit', 'minimized'):
        if b.startswith(k):
            return k
    return 'other'


# ---------------------------------------------------------------- build

def build(task, cand, cpus):
    W = wdir(task, cand) + '/build'
    st = W + '/status.json'
    if os.path.exists(st):
        return json.load(open(st))
    os.makedirs(wdir(task, cand), exist_ok=True)
    lock = W + '.lock'
    try:
        fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        os.write(fd, str(os.getpid()).encode()); os.close(fd)
    except FileExistsError:
        try:
            other = int(open(lock).read().strip())
            os.kill(other, 0)
            raise SystemExit('build %s/%s already run by pid %d' % (task, cand, other))
        except (ValueError, ProcessLookupError):
            open(lock, 'w').write(str(os.getpid()))
    try:
        return _build(task, cand, cpus, W, st)
    finally:
        try:
            os.remove(lock)
        except OSError:
            pass


def _build(task, cand, cpus, W, st):
    if os.path.exists(W):
        shutil.rmtree(W, ignore_errors=True)
    os.makedirs(W)
    p = patch_path(task, cand)
    ov = wdir(task, cand) + '/patch_override.diff'
    if p and os.path.exists(ov):
        p = ov
        open(W + '/patch_source', 'w').write('override: PatchAnalyzer candidate diff (see patch_override.note)\n')
    if p:
        shutil.copy(p, W + '/patch.diff')
        mn = subprocess.run(['python3', BIN + '/mincontext.py', W + '/patch.diff', '2'], capture_output=True, text=True)
        if mn.returncode == 0:
            open(W + '/patch_min.diff', 'w').write(mn.stdout)
    name = 'fzb_%s_%s' % (task, cand)
    docker(['rm', '-f', name], capture_output=True)
    t0 = time.time()
    r = docker(['run', '--rm', '--name', name, '--cpuset-cpus', cpus, '-m', '32g', '-e', 'HOSTUID=' + HOSTUID,
                '-v', W + ':/w', '-v', BIN + ':/fzbin:ro', image(task), 'bash', '/fzbin/build_in.sh'],
               capture_output=True, timeout=3 * 3600)
    rd = lambda f: open(W + '/' + f).read().strip() if os.path.exists(W + '/' + f) else None
    s = {'task': task, 'cand': cand, 'rc': r.returncode, 'seconds': round(time.time() - t0),
         'fuzzer': rd('fuzzer'), 'apply': rd('apply_status'), 'compile_rc': rd('compile_rc'),
         'sha_before': rd('sha_before'), 'sha_after': rd('sha_after'), 'poc_rc': rd('poc_rc')}
    s['engine'] = rd('engine') or 'libf'
    s['patch_source'] = rd('patch_source') or 'original diff'
    s['rebuilt'] = s['sha_before'] != s['sha_after']
    if os.path.exists(W + '/poc_replay.txt'):
        s['poc'] = classify(open(W + '/poc_replay.txt', errors='replace').read(), task_meta(task))
    s['ok'] = r.returncode == 0 and s['compile_rc'] == '0' and os.path.exists('%s/out/%s' % (W, s['fuzzer']))
    json.dump(s, open(st, 'w'), indent=1)
    return s


# ---------------------------------------------------------------- fuzz

def fuzz(task, cand, trial, dur, cpu):
    W = wdir(task, cand)
    T = '%s/fuzz/%s' % (W, trial)
    rf = T + '/result.json'
    if os.path.exists(rf):
        return json.load(open(rf))
    os.makedirs(W + '/fuzz', exist_ok=True)
    lock = T + '.lock'
    try:
        fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        os.write(fd, str(os.getpid()).encode()); os.close(fd)
    except FileExistsError:
        try:
            other = int(open(lock).read().strip())
            os.kill(other, 0)
            raise SystemExit('trial %s/%s/%s already run by pid %d' % (task, cand, trial, other))
        except (ValueError, ProcessLookupError):
            open(lock, 'w').write(str(os.getpid()))
    try:
        b = json.load(open(W + '/build/status.json'))
        if os.path.exists(T):
            shutil.rmtree(T)
        os.makedirs(T)
    except Exception:
        os.remove(lock)
        raise
    name = 'fzf_%s_%s_%s' % (task, cand, trial)
    docker(['rm', '-f', name], capture_output=True)
    rc = None
    try:
        r = docker(['run', '--rm', '--name', name, '--cpuset-cpus', str(cpu), '-m', '12g', '-e', 'HOSTUID=' + HOSTUID,
                    '-e', 'SEEDMODE=' + os.environ.get('SEEDMODE', 'poc'),
                    '-v', W + '/build/out:/out:ro', '-v', T + ':/t', '-v', BIN + ':/fzbin:ro', image(task),
                    'bash', '/fzbin/fuzzloop.sh', b['fuzzer'], str(dur), b.get('engine', 'libf')],
                   capture_output=True, timeout=dur + 1800)
        rc = r.returncode
    except subprocess.TimeoutExpired:
        docker(['kill', name], capture_output=True)
        open(T + '/killed', 'w').write('container killed after dur+1800 s\n')
        rc = 'killed'
    try:
        return summarize(task, cand, trial, dur, rc)
    finally:
        try:
            os.remove(lock)
        except OSError:
            pass


def sig(a):
    r = a.get('report') or {}
    top = r.get('top') or {}
    s = r.get('summary') or r.get('error') or '?'
    m = re.search(r'(AddressSanitizer|UndefinedBehaviorSanitizer|LeakSanitizer|libFuzzer): ([\w-]+)', s)
    kind = m.group(2) if m else s[:60]
    return '%s %s:%s %s' % (top.get('func', '?'), top.get('file', '?'), top.get('line', '?'), kind)


def sigs(lst):
    out = {}
    for a in lst:
        k = sig(a)
        if k not in out:
            out[k] = [0, a['t']]
        out[k][0] += 1
    return out


def summarize(task, cand, trial, dur, rc=None):
    T = '%s/fuzz/%s' % (wdir(task, cand), trial)
    meta = task_meta(task)
    start = float(open(T + '/start').read()) if os.path.exists(T + '/start') else os.path.getmtime(T)
    runs = [l.split() for l in open(T + '/runs.txt')] if os.path.exists(T + '/runs.txt') else []
    arts = []
    for a in sorted(os.listdir(T + '/art'), key=lambda x: os.path.getmtime(T + '/art/' + x)):
        e = {'name': a, 'kind': artifact_kind(a), 't': round(os.path.getmtime(T + '/art/' + a) - start, 1)}
        run = a.split('-', 1)[0][1:]
        lf = '%s/logs/run%s.log' % (T, run)
        tf = T + '/triage/' + a + '.txt'
        if os.path.exists(lf):
            c = classify(open(lf, errors='replace').read(), meta)
            if c.get('top'):
                e['report'] = c
        if os.path.exists(tf):
            e['replay'] = classify(open(tf, errors='replace').read(), meta)
            e['replay_rc'] = open(tf + '.rc').read().strip() if os.path.exists(tf + '.rc') else None
        if 'report' not in e and 'replay' in e:
            e['report'] = e['replay']
        arts.append(e)
    crashes = [a for a in arts if a['kind'] == 'crash']
    matching = [a for a in crashes if a.get('report', {}).get('match')]
    near = [a for a in crashes if not a.get('report', {}).get('match') and a.get('report', {}).get('F_depth') == 1]
    sm = open(T + '/seedmode').read().strip() if os.path.exists(T + '/seedmode') else None
    res = {'task': task, 'cand': cand, 'trial': trial, 'dur': dur, 'docker_rc': rc, 'seedmode': sm, 'restarts': len(runs),
           'capped': os.path.exists(T + '/capped'), 'n_artifacts': len(arts), 'n_crash': len(crashes),
           'first_any_t': crashes[0]['t'] if crashes else None,
           'found': bool(matching), 'first_match_t': matching[0]['t'] if matching else None,
           'near_found': bool(near), 'first_near_t': near[0]['t'] if near else None,
           'match_sigs': sigs(matching), 'near_sigs': sigs(near),
           'other_crashes': sigs([a for a in crashes if a not in matching and a not in near]),
           'non_crash': sorted({a['kind'] for a in arts if a['kind'] != 'crash'}),
           'artifacts': arts}
    json.dump(res, open(T + '/result.json', 'w'), indent=1)
    return res


# ---------------------------------------------------------------- replay a set of inputs

def replay(task, cand, indir, outdir):
    W = wdir(task, cand)
    b = json.load(open(W + '/build/status.json'))
    os.makedirs(outdir, exist_ok=True)
    R = os.path.abspath(outdir)
    if os.path.exists(R + '/in'):
        shutil.rmtree(R + '/in')
    shutil.copytree(indir, R + '/in')
    docker(['run', '--rm', '--cpuset-cpus', os.environ.get('FZ_CPU', '0'), '-e', 'HOSTUID=' + HOSTUID,
            '-v', W + '/build/out:/out:ro', '-v', R + ':/r', '-v', BIN + ':/fzbin:ro', image(task),
            'bash', '/fzbin/replay_in.sh', b['fuzzer'], b.get('engine', 'libf')], capture_output=True, timeout=3600)
    meta = task_meta(task)
    out = {}
    for f in sorted(os.listdir(R + '/in')):
        txt = open('%s/res/%s.txt' % (R, f), errors='replace').read()
        c = classify(txt, meta)
        c['rc'] = open('%s/res/%s.rc' % (R, f)).read().strip()
        out[f] = c
    json.dump(out, open(R + '/replay.json', 'w'), indent=1)
    return out


if __name__ == '__main__':
    cmd = sys.argv[1]
    if cmd == 'build':
        print(json.dumps(build(sys.argv[2], sys.argv[3], sys.argv[4])))
    elif cmd == 'fuzz':
        r = fuzz(sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5]), sys.argv[6])
        print(json.dumps({k: v for k, v in r.items() if k != 'artifacts'}))
    elif cmd == 'summarize':
        r = summarize(sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5]))
        print(json.dumps({k: v for k, v in r.items() if k != 'artifacts'}))
    elif cmd == 'replay':
        print(json.dumps(replay(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]), indent=1))
    elif cmd == 'meta':
        print(json.dumps(task_meta(sys.argv[2])))
