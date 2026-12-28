#!/usr/bin/env python3
"""A run records which tool commit made it, also on a host that has no repository.

`vp` reads the commit where there is a repository and writes it beside the source, so a
copy of the source carries it. Checked through `vp` itself with docker stubbed out.
"""
import os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)


def tool_tree(root, *, repo):
    """A copy of the launcher, in a tree that is a repository or is not."""
    src = os.path.join(root, "src")
    os.makedirs(src)
    shutil.copy(os.path.join(SRC, "vp"), os.path.join(src, "vp"))
    if repo:
        env = dict(os.environ, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_SYSTEM="/dev/null")
        for cmd in (["init", "-q"], ["add", "-A"],
                    ["-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "t"]):
            subprocess.run(["git", "-C", root] + cmd, check=True, env=env,
                           capture_output=True)
    return src


def stub_docker(root):
    """docker that reports the environment it was handed, so the test reads what a
    container would have read."""
    bindir = os.path.join(root, "bin")
    os.makedirs(bindir, exist_ok=True)
    p = os.path.join(bindir, "docker")
    with open(p, "w") as fh:
        fh.write('#!/bin/sh\nenv | grep "^VP_TOOL" | sort\nexit 0\n')
    os.chmod(p, 0o755)
    return bindir


def run(src, bindir, **extra):
    env = dict(os.environ, PATH=bindir + ":" + os.environ["PATH"],
               HOME=os.path.dirname(src), VP_CLAUDE_HOME=os.path.join(src, "claude"))
    for k in ("VP_TOOL_COMMIT", "VP_TOOL_DIRTY", "VP_DEV"):
        env.pop(k, None)
    env.update(extra)
    out = subprocess.run(["sh", os.path.join(src, "vp"), "shell"], env=env,
                         capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    return dict(l.split("=", 1) for l in out.stdout.split() if "=" in l)


def check(name, got, want):
    if got != want:
        sys.exit(f"FAIL {name}: {got!r} != {want!r}")
    print(f"  ok  {name}")


def main():
    if not shutil.which("git"):
        print("  no git; nothing to check"); return
    with tempfile.TemporaryDirectory() as root:
        bindir = stub_docker(root)
        # the repository answers, and the answer is written down
        home = os.path.join(root, "repo")
        os.makedirs(home)
        src = tool_tree(home, repo=True)
        head = subprocess.run(["git", "-C", home, "rev-parse", "--short", "HEAD"],
                              capture_output=True, text=True).stdout.strip()
        env = run(src, bindir)
        check("a repository names the commit", env.get("VP_TOOL_COMMIT"), head)
        stamp = os.path.join(src, ".tool-version")
        check("the commit is written beside the source", os.path.exists(stamp), True)
        check("the stamp holds the commit", open(stamp).read().split()[0], head)

        # a copy with no repository reads what the copy carries
        away = os.path.join(root, "copy")
        shutil.copytree(home, away, ignore=shutil.ignore_patterns(".git"))
        env = run(os.path.join(away, "src"), bindir)
        check("a copied tree still names the commit", env.get("VP_TOOL_COMMIT"), head)

        # nothing to read: the run says so rather than naming a commit it cannot know
        bare = os.path.join(root, "bare")
        os.makedirs(bare)
        bsrc = tool_tree(bare, repo=False)
        env = run(bsrc, bindir)
        check("no repository and no stamp names nothing", env.get("VP_TOOL_COMMIT", ""), "")

        # what the caller says wins
        env = run(os.path.join(away, "src"), bindir, VP_TOOL_COMMIT="deadbee", VP_TOOL_DIRTY="4")
        check("the caller's commit is kept", env.get("VP_TOOL_COMMIT"), "deadbee")
        check("the caller's dirty count is kept", env.get("VP_TOOL_DIRTY"), "4")

        # a dirty tree is reported as dirty, and the stamp records it
        with open(os.path.join(src, "scratch.txt"), "w") as fh:
            fh.write("x\n")
        env = run(src, bindir)
        check("an edited tree is dirty", int(env.get("VP_TOOL_DIRTY", 0)) > 0, True)
    print("provenance ok")


main()
