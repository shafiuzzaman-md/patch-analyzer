#!/usr/bin/env python3
"""Run build and fuzz jobs from a job file inside a fixed CPU pool, one cpuset per job.
Job lines: 'build TASK CAND NCPU' or 'fuzz TASK CAND TRIAL DUR'. Done jobs are skipped."""
import json, os, subprocess, sys, time

BASE = os.path.join(os.environ.get('BASELINES_ROOT', '.'), 'fuzz')
jobfile, lo, hi = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
MIN_MEM_GB = int(os.environ.get('MIN_MEM_GB', '40'))
MAX_BUILDS = int(os.environ.get('MAX_BUILDS', '6'))
logf = open(BASE + '/logs/sched_%s.log' % os.path.basename(jobfile), 'a')


def log(*a):
    logf.write(time.strftime('%Y-%m-%dT%H:%M:%S ') + ' '.join(map(str, a)) + '\n')
    logf.flush()


def mem_avail_gb():
    for l in open('/proc/meminfo'):
        if l.startswith('MemAvailable'):
            return int(l.split()[1]) / 1048576
    return 0


def build_status(t, c):
    f = '%s/work/%s/%s/build/status.json' % (BASE, t, c)
    return json.load(open(f)) if os.path.exists(f) else None


def done(job):
    if job[0] == 'build':
        return build_status(job[1], job[2]) is not None
    return os.path.exists('%s/work/%s/%s/fuzz/%s/result.json' % (BASE, job[1], job[2], job[3]))


jobs = [l.split() for l in open(jobfile) if l.strip() and not l.startswith('#')]
free = set(range(lo, hi + 1))
running = {}  # Popen -> (job, cpus)
pending = [j for j in jobs if not done(j)]
log('start', len(jobs), 'jobs,', len(pending), 'pending, pool', lo, hi)
last_mem_warn = 0
while pending or running:
    for p in list(running):
        if p.poll() is not None:
            job, cpus = running.pop(p)
            free |= set(cpus)
            log('end', ' '.join(job), 'rc', p.returncode)
    if os.path.exists(BASE + '/STOP_' + os.path.basename(jobfile)):
        if not running:
            break
        time.sleep(10)
        continue
    nb = sum(1 for j, _ in running.values() if j[0] == 'build')
    launched = True
    while launched:
        launched = False
        waiting_build = None
        for j in list(pending):
            if j[0] == 'build':
                if nb >= MAX_BUILDS:
                    continue
                need = int(j[3])
            else:
                b = build_status(j[1], j[2])
                if b is None:
                    continue
                if not b.get('ok'):
                    pending.remove(j)
                    log('skip', ' '.join(j), 'build failed')
                    continue
                need = 1
                if waiting_build and len(free) - need < waiting_build:
                    continue
            if len(free) < need:
                if j[0] == 'build' and waiting_build is None:
                    waiting_build = need
                continue
            m = mem_avail_gb()
            if m < MIN_MEM_GB:
                if time.time() - last_mem_warn > 600:
                    log('low memory', round(m), 'GB, waiting')
                    last_mem_warn = time.time()
                break
            cpus = sorted(free)[:need]
            free -= set(cpus)
            cs = ','.join(map(str, cpus))
            if j[0] == 'build':
                args = ['python3', BASE + '/bin/fz.py', 'build', j[1], j[2], cs]
                nb += 1
            else:
                args = ['python3', BASE + '/bin/fz.py', 'fuzz', j[1], j[2], j[3], j[4], cs]
            out = open('%s/logs/job_%s.log' % (BASE, '_'.join(j[:4])), 'a')
            p = subprocess.Popen(args, stdout=out, stderr=subprocess.STDOUT)
            running[p] = (j, cpus)
            pending.remove(j)
            log('launch', ' '.join(j), 'cpus', cs, 'pid', p.pid)
            launched = True
            break
    time.sleep(5)
log('finished')
