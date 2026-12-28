"""native_limit.py: a native binary run under a memory bound and a wall-clock bound.

Every native replay the tool launches (the harness probes, the replay drivers, the twin, the sanitizer runs) goes
through run(). A watchdog thread reads the resident set of the child and its descendants once a second and stops the
whole process group when it passes the bound, or when the wall clock does; the result names the bound that was hit.
Resident memory is measured, not address space: a sanitizer build reserves terabytes of address space it never
touches, while a run can hold more resident memory than the machine has.

Bounds: VP_REPLAY_MEM_MB (default 16384) and, where the caller passes no timeout, VP_REPLAY_TIMEOUT_S (default 900).
A caller's own timeout keeps subprocess.run's contract and raises TimeoutExpired; the default one returns the result.
A memory stop always returns the result, with the child's signal as its status, `vp_limit` "memory" and
`vp_limit_text` the sentence, which is also the last line of a captured stderr."""
import os, signal, subprocess, threading, time

DEFAULT_MEM_MB = 16384
DEFAULT_TIMEOUT_S = 900
_PAGE = os.sysconf("SC_PAGE_SIZE")


def mem_bound_mb():
    return int(os.environ.get("VP_REPLAY_MEM_MB") or DEFAULT_MEM_MB)


def time_bound_s():
    return int(os.environ.get("VP_REPLAY_TIMEOUT_S") or DEFAULT_TIMEOUT_S)


def _poll_s():
    return float(os.environ.get("VP_REPLAY_POLL_S") or 1.0)


def _children(pid):
    """The direct children of pid, from the kernel's children lists (one small read per thread)."""
    out = []
    try:
        for tid in os.listdir(f"/proc/{pid}/task"):
            try:
                with open(f"/proc/{pid}/task/{tid}/children") as fh:
                    out += [int(x) for x in fh.read().split()]
            except OSError:
                pass
    except OSError:
        pass
    return out


def _rss_mb(pid):
    try:
        with open(f"/proc/{pid}/statm") as fh:
            return int(fh.read().split()[1]) * _PAGE // (1024 * 1024)
    except (OSError, IndexError, ValueError):
        return 0


def tree_rss_mb(pid):
    """Resident megabytes of pid and every descendant."""
    total, seen, stack = 0, set(), [pid]
    while stack:
        p = stack.pop()
        if p in seen:
            continue
        seen.add(p)
        total += _rss_mb(p)
        stack.extend(_children(p))
    return total


def memory_text(mem_mb, seen_mb, seconds):
    return (f"the native replay exceeded {mem_mb} MiB resident ({seen_mb} MiB after {seconds:.0f} s) and was "
            f"stopped (VP_REPLAY_MEM_MB)")


def time_text(timeout, seconds):
    return f"the native replay exceeded {timeout:g} s ({seconds:.0f} s) and was stopped (VP_REPLAY_TIMEOUT_S)"


def _append(err, text, is_text):
    """The sentence as the last line of a captured stderr (None stays None)."""
    if err is None:
        return None
    line, nl, empty = (text, "\n", "") if is_text else (text.encode(), b"\n", b"")
    return err + (empty if not err or err.endswith(nl) else nl) + line + nl


def run(cmd, mem_mb=None, timeout=None, raise_on_timeout=None, **kw):
    """subprocess.run under the bounds. Returns a CompletedProcess with `vp_limit` (None, "memory" or "time") and
    `vp_limit_text`. raise_on_timeout: whether the time bound raises subprocess.TimeoutExpired as subprocess.run
    does (the default when the caller passes a timeout) or returns the stopped result (the default bound)."""
    mem_mb = mem_bound_mb() if mem_mb is None else int(mem_mb)
    if raise_on_timeout is None:
        raise_on_timeout = timeout is not None
    timeout = time_bound_s() if timeout is None else float(timeout)
    inp = kw.pop("input", None)
    if inp is not None:
        kw["stdin"] = subprocess.PIPE
    if kw.pop("capture_output", False):
        kw["stdout"] = kw["stderr"] = subprocess.PIPE
    check = kw.pop("check", False)
    kw.setdefault("start_new_session", True)       # its own process group, so a stop reaches the descendants
    is_text = bool(kw.get("text") or kw.get("universal_newlines") or kw.get("encoding") or kw.get("errors"))
    p = subprocess.Popen(cmd, **kw)
    hit = {}
    stop = threading.Event()
    t0 = time.monotonic()

    def watch():
        poll = _poll_s()
        while not stop.wait(poll):
            el = time.monotonic() - t0
            mb = tree_rss_mb(p.pid)
            if mb > mem_mb:
                hit.update(kind="memory", text=memory_text(mem_mb, mb, el))
            elif el > timeout:
                hit.update(kind="time", text=time_text(timeout, el))
            if hit:
                try:
                    os.killpg(os.getpgid(p.pid), signal.SIGKILL)
                except OSError:
                    try:
                        p.kill()
                    except OSError:
                        pass
                return

    th = threading.Thread(target=watch, daemon=True)
    th.start()
    try:
        out, err = p.communicate(inp)
    finally:
        stop.set()
        th.join(timeout=5)
    kind = hit.get("kind")
    if kind == "time" and raise_on_timeout:
        raise subprocess.TimeoutExpired(cmd, timeout, output=out, stderr=err)
    if kind:
        err = _append(err, hit["text"], is_text)
    r = subprocess.CompletedProcess(cmd, p.returncode, out, err)
    r.vp_limit = kind
    r.vp_limit_text = hit.get("text")
    if check and p.returncode:
        raise subprocess.CalledProcessError(p.returncode, cmd, out, err)
    return r


def limit_text(r):
    """The bound a run hit, or None: the attribute, else the sentence at the end of its stderr."""
    t = getattr(r, "vp_limit_text", None)
    if t:
        return t
    err = getattr(r, "stderr", None) or ""
    if isinstance(err, bytes):
        err = err.decode(errors="replace")
    last = err.strip().rsplit("\n", 1)[-1] if err.strip() else ""
    return last if last.startswith("the native replay exceeded ") else None
