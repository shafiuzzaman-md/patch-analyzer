"""project_env.py -- close a module with the project's generated headers (config.h, arch.h),
running the smallest build step that yields them into the target's stubs/ directory.

    supply(target_dir, source_root, spec) -> {"supplied": [...], "how": "...", "why": ""}
"""
from __future__ import annotations
import os
import re
import subprocess

# Seconds one build step may run.
TIMEOUT = 600


def _run(cmd, cwd=None, timeout=TIMEOUT):
    try:
        return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    except (subprocess.TimeoutExpired, OSError) as e:
        return subprocess.CompletedProcess(cmd, 124, "", str(e))


def project_dir(source_root: str, spec: dict):
    """The project the crashing file belongs to.

    From source_file rather than from the first subdirectory of src-vul: a tree often
    vendors its dependencies beside itself, and the first one alphabetically is as
    likely to be a dependency as the project.
    """
    for path in [spec.get("source_file") or ""] + list(spec.get("include_dirs") or []):
        parts = path.split("/")
        if len(parts) >= 2 and parts[0] == "src-vul":
            d = os.path.join(source_root, parts[0], parts[1])
            if os.path.isdir(d):
                return d
    d = os.path.join(source_root, "src-vul")
    if os.path.isdir(d):
        subs = sorted(x for x in os.listdir(d) if os.path.isdir(os.path.join(d, x)))
        if subs:
            return os.path.join(d, subs[0])
    return None


def _wanted(spec):
    """The headers the target stands in for, which are the ones worth producing."""
    return [os.path.basename(h) for h in (spec.get("stub_headers") or [])] or ["config.h"]


# Walk, never glob `**`: glob follows directory symlinks, which can loop back to the root.
# The cap bounds a tree that is large without one.
WALK_DIR_CAP = int(os.environ.get("VP_WALK_DIR_CAP") or 20000)


def _find(root, match):
    """Files under root whose basename satisfies `match`, without following symlinks."""
    out, seen = [], 0
    for base, dirs, files in os.walk(root, followlinks=False):
        seen += 1
        if seen > WALK_DIR_CAP:
            break
        for f in files:
            if match(f):
                out.append(os.path.join(base, f))
    return out


def _generators(proj):
    """Small programs a project compiles and runs to emit a header, as `make` would.

    ghostpdl's base/genarch.c writes arch.h; the pattern recurs. Returned as
    (source, header it writes) so one compile-and-run replaces a stand-in.
    """
    out = []
    for src in _find(proj, lambda f: f.startswith("gen") and f.endswith(".c")):
        m = re.match(r"gen(\w+)\.c$", os.path.basename(src))
        if m:
            out.append((src, m.group(1) + ".h"))
    return out


def _have(tool):
    """Whether the image carries a build tool, asked before it is blamed for failing."""
    for d in (os.environ.get("PATH") or "").split(os.pathsep):
        if d and os.access(os.path.join(d, tool), os.X_OK):
            return True
    return False


def _refused(kind, tool):
    """A configure step the image cannot run (no autoconf, automake, pkg-config or meson), said as such."""
    return kind, subprocess.CompletedProcess([], 127, "",
                                             f"{tool} is not installed in this image")


def _bootstrap(proj):
    """Produce `configure` from `configure.ac`: the project's own bootstrap where it has one, else autoreconf."""
    # A project shipping its own bootstrap vouches for its own setup, so run it and
    # report what it does. It may not need autoconf at all, and where it does, its own
    # error is the honest signal. The tool-presence check belongs to the autoreconf
    # fallback below, where the tool we would run is our choice, not the project's.
    for name in ("autogen.sh", "bootstrap"):
        script = os.path.join(proj, name)
        if os.path.exists(script):
            return name, _run(["sh", script], cwd=proj)
    if not _have("autoreconf"):
        return "autoreconf", _refused("autoreconf", "autoreconf")[1]
    return "autoreconf", _run(["autoreconf", "-i"], cwd=proj)


# Optional features configure would stop on; config.h is written at AC_OUTPUT, so disabling
# them is harmless, and an unknown option is only a warning, so one list serves every project.
CONFIGURE_OFF = ("--disable-bz2", "--disable-lzma", "--disable-libcurl", "--disable-gcs",
                 "--disable-s3", "--disable-plugins", "--disable-shared", "--disable-doc",
                 "--disable-tests", "--disable-examples", "--disable-nls",
                 # further optional dependencies a header does not need
                 # not --disable-pcsc: opensc refuses a build with every card driver off
                 "--disable-sm", "--disable-man", "--disable-strict",
                 "--disable-cmocka", "--disable-gtk", "--disable-gtk-doc",
                 "--disable-openssl", "--disable-ssl", "--disable-zlib",
                 "--without-libdeflate", "--without-openssl", "--without-zstd",
                 "--without-xsl-stylesheetsdir")


def _triple(proj):
    """The build triple from config.guess, passed as --build and --host so configure does not
    stop on `unknown-Linux` or enter cross-compilation mode."""
    guess = os.path.join(proj, "config.guess")
    if os.path.exists(guess):
        r = _run(["sh", guess], timeout=60)
        t = (r.stdout or "").strip().splitlines()
        if r.returncode == 0 and t and "-" in t[0]:
            return t[0]
    m = (os.uname().machine or "x86_64")
    return f"{m}-pc-linux-gnu"


def _configure_args(proj):
    t = _triple(proj)
    return ["--build=" + t, "--host=" + t] + list(CONFIGURE_OFF)


def _configure(proj, build):
    """Generate the project's headers with its own build system, out of tree where it
    allows it. Only the configure step: the headers exist after it, and a full build
    costs minutes to hours more for nothing this needs."""
    os.makedirs(build, exist_ok=True)
    if os.path.exists(os.path.join(proj, "CMakeLists.txt")):
        if not _have("cmake"):
            return _refused("cmake", "cmake")
        return "cmake", _run(["cmake", proj], cwd=build)
    if os.path.exists(os.path.join(proj, "meson.build")):
        if not _have("meson"):
            return _refused("meson", "meson")
        return "meson", _run(["meson", "setup", build, proj])
    # A project with configure.ac and no configure is bootstrapped first.
    if not os.path.exists(os.path.join(proj, "configure")) and any(
            os.path.exists(os.path.join(proj, f)) for f in ("configure.ac", "configure.in")):
        kind, r = _bootstrap(proj)
        if r is not None and r.returncode:
            return kind, r
        # Bootstrap ran but produced no script; say so rather than blame the project.
        if not os.path.exists(os.path.join(proj, "configure")):
            return kind, subprocess.CompletedProcess(
                [], 1, "", f"{kind} ran but produced no configure script")
    if os.path.exists(os.path.join(proj, "configure")):
        return "configure", _run([os.path.join(proj, "configure")] + _configure_args(proj),
                                 cwd=build)
    return None, None


def supply(tdir: str, source_root: str, spec: dict, build_root: str = None):
    """Put the project's real headers where the module's include path will find them.

    Writes only into `tdir/stubs`, which the target already carries for its stand-ins,
    so nothing shared is modified and the step is repeatable. Returns which headers were
    supplied and how, so a run can say what closed the module.
    """
    proj = project_dir(source_root, spec)
    if not proj:
        return {"supplied": [], "how": None, "why": "no project directory under src-vul"}
    stubs = os.path.join(tdir, "stubs")
    os.makedirs(stubs, exist_ok=True)
    want = _wanted(spec)
    supplied, how = [], []

    # 1. a generator the project compiles and runs, which is the cheapest by far
    for src, header in _generators(proj):
        if header not in want or header in supplied:
            continue
        exe = os.path.join(stubs, "_gen_" + os.path.basename(src)[:-2])
        if _run(["clang-14", "-w", "-o", exe, src]).returncode:
            continue
        dst = os.path.join(stubs, header)
        if _run([exe, dst]).returncode == 0 and os.path.exists(dst) and os.path.getsize(dst):
            supplied.append(header)
            how.append(f"{os.path.basename(src)} -> {header}")
        if os.path.exists(exe):
            os.remove(exe)

    # 2. the project's configure, for what a generator did not produce
    if any(h not in supplied for h in want):
        build = os.path.join(build_root or os.path.join(tdir, "_build"), "cfg")
        kind, r = _configure(proj, build)
        if kind:
            found = 0
            for header in want:
                if header in supplied:
                    continue
                for cand in _find(build, lambda f, h=header: f == h):
                    dst = os.path.join(stubs, header)
                    os.makedirs(os.path.dirname(dst), exist_ok=True)
                    with open(cand) as fh, open(dst, "w") as out:
                        out.write(fh.read())
                    supplied.append(header)
                    found += 1
                    break
            if found:
                how.append(f"{kind} -> " + ", ".join(want[-found:]))
            elif r is not None and r.returncode:
                how.append(f"{kind} failed: " + (r.stderr or r.stdout or "").strip()
                           .split("\n")[-1][:80])

    return {"supplied": supplied, "how": "; ".join(how) or None,
            "why": "" if supplied else "nothing the project generates matched "
                                       + ", ".join(want)}
