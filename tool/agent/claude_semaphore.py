"""A cross-process semaphore around each `claude -p` call.

Every process on this machine shares one account quota, so the calls take turns
while everything else runs in parallel: VP_AGENT_SLOTS of them at once (one by
default). Each slot is an OS advisory lock (`fcntl.flock`) on a file beside
$VP_CLAUDE_LOCK, released by the kernel when the holder dies, so it cannot go
stale.
"""
from __future__ import annotations
import contextlib
import fcntl
import os
import random
import time

LOCK_PATH_ENV = "VP_CLAUDE_LOCK"
_DEFAULT_LOCK_PATH = os.path.expanduser("~/.vp_claude_call.lock")


def _lock_path():
    return os.environ.get(LOCK_PATH_ENV, _DEFAULT_LOCK_PATH)


def slots():
    """How many calls may run at once on this machine."""
    try:
        return max(1, int(os.environ.get("VP_AGENT_SLOTS", "1")))
    except ValueError:
        return 1


@contextlib.contextmanager
def claude_slot():
    """Hold one slot for exactly the span of the subprocess call, and no more: the
    first free one from the top, polled until one frees. No slot is waited on by name, since the
    callers are the same process in every container and would all pick the same. Slot 0 is
    tried last, so a caller started with fewer slots (which has only slot 0) is not outrun."""
    path = _lock_path()
    d = os.path.dirname(path)
    if d:
        os.makedirs(d, exist_ok=True)
    n = slots()
    fds = [os.open(path if i == 0 else f"{path}.{i}", os.O_CREAT | os.O_RDWR, 0o644) for i in range(n)]
    held = None
    try:
        while held is None:
            for i in reversed(range(n)):
                fd = fds[i]
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    held = i
                    break
                except OSError:
                    continue
            if held is None:
                time.sleep(0.2 + random.random() * 0.3)
        yield
    finally:
        if held is not None:
            fcntl.flock(fds[held], fcntl.LOCK_UN)
        for fd in fds:
            os.close(fd)
