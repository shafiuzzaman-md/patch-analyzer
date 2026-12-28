#!/usr/bin/env python3
"""pub_build.py: for the implementation as published, each unit's module alone as a shared object, with no
harness. The units are those of the static analysis baseline (STATIC_ROOT)."""
import json, os, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__))
W = os.environ.get("STATIC_ROOT") or os.path.dirname(HERE)
n = ok = 0
for t in sorted(os.listdir(os.path.join(W, "units"))):
    for v in sorted(os.listdir(os.path.join(W, "units", t))):
        u = os.path.join(W, "units", t, v)
        try: meta = json.load(open(os.path.join(u, "meta.json")))
        except (OSError, ValueError): continue
        n += 1
        os.makedirs(os.path.join(u, "out"), exist_ok=True)
        o, so = os.path.join(u, "out", "pub.o"), os.path.join(u, "out", "pub.so")
        r = subprocess.run(["clang-14", "-O0", "-g", "-w", "-fPIC", *meta["cflags"], "-c", "sb_module.c", "-o", o], cwd=u, capture_output=True, text=True)
        if r.returncode == 0:
            r = subprocess.run(["clang-14", "-shared", "-o", so, o], cwd=u, capture_output=True, text=True)
        ok += r.returncode == 0
        if r.returncode: open(os.path.join(u, "out", "pub_build.err"), "w").write(r.stderr[-3000:])
print(n, "units,", ok, "built")
