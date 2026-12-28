#!/usr/bin/env python3
"""test_blind_guard.py -- contract synthesis is patch-blind, and does not start otherwise.

A target is built from a task (a tarball, the patch, the report) and given a third candidate
beside patched.c and noop.c. The tree the agent reads holds none of them, and the instruments
compile against a candidate-free view of the target directory. Three things are checked:

  the readable-root guard: a copy of a candidate, a copy of the patch, the function as a
  candidate defines it, or a diff with the patch's lines, planted in a tree the agent reads,
  stops the loop with CANDIDATE_VISIBLE before any agent call; the project's own diff does not;

  the compile guard: an agent harness or closure that pulls a candidate or a patch into a
  phase-1 compile is refused -- by a relative include, an absolute include, a macro-built
  include, a symlinked candidate, ../ traversal, an .incbin, a #embed, or a candidate path
  named as a string -- while an ordinary project include passes, and the instruments
  return that refusal without the candidate's content or the real directory in it;

  the run-time guard: a harness that names no candidate but reaches one at run time, by
  enumerating the target directory it guesses and reading the files there, cannot: the run
  confines itself (Landlock) so no candidate path is readable, while the engine still reads
  the module it builds; the compile and literal guards do not see this channel, the run-time
  guard closes it;

  the plumbing: the loop runs the agent with no tool of the CLI's own and points its
  instruments at the view, built fresh each call.
"""
import dataclasses, io, json, os, shutil, subprocess, sys, tarfile, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
TMP = tempfile.mkdtemp(prefix="vp_blind_")
os.environ["VP_WORK_ROOT"] = os.path.join(TMP, "work")   # the tarball unpacks here, not in the tool's work/
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")     # a registered target, so imports settle
os.environ.setdefault("VP_HARNESS", "reference")   # never spend agent rounds in a test
sys.path.insert(0, os.path.dirname(HERE))
import targetspec, synthesize, blind, engine                                 # noqa: E402
from agent import src_tools, phase1_tools                                    # noqa: E402
import record_run                                                            # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

REC = """#include <stddef.h>

int rec_sum(const unsigned char *data, size_t len)
{
    size_t n = data[0];
    int s = 0;
    for (size_t i = 1; i <= n; i++)
        s += data[i];
    return s;
}
"""
FIX, ALT = "    if (n + 1 > len)\n        return -1;\n", "    if (len == 0 || n > len - 1)\n        return 0;\n"
AT = "    size_t n = data[0];\n"
PATCH = """--- a/src/rec.c
+++ b/src/rec.c
@@ -3,6 +3,8 @@
 int rec_sum(const unsigned char *data, size_t len)
 {
     size_t n = data[0];
+    if (n + 1 > len)
+        return -1;
     int s = 0;
     for (size_t i = 1; i <= n; i++)
         s += data[i];
"""
# A diff the project carries for its own build, as ARVO trees carry llvmsymbol.diff.
DECOY = """--- a/tools/sym.cpp
+++ b/tools/sym.cpp
@@ -1,3 +1,4 @@
 int main(int argc, char **argv) {
+  setvbuf(stdout, nullptr, _IOLBF, 0);
   return run(argc, argv);
 }
"""
REPORT = """==7==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000012 at pc 0x0000004c1234
READ of size 1 at 0x602000000012 thread T0
    #0 0x4c1233 in rec_sum /src/proj/src/rec.c:8:14
    #1 0x4c1301 in rec_twice /src/proj/src/rec.c:14:16
    #2 0x4c0fff in LLVMFuzzerTestOneInput /src/proj/fuzz.c:9:5

0x602000000012 is located 0 bytes to the right of 2-byte region [0x602000000010,0x602000000012)
allocated by thread T0 here:
    #0 0x4bd000 in malloc
"""
# A stand-in claude CLI: logged in, logs each command line and its MCP configuration, and
# answers with an API error so the run ends after one call.
FAKE = r'''#!/usr/bin/env python3
import json, os, sys
argv = sys.argv[1:]
if argv[:2] == ["auth", "status"]:
    print(json.dumps({"loggedIn": True, "authMethod": "claude.ai"})); sys.exit(0)
sys.stdin.read()
cfg = argv[argv.index("--mcp-config") + 1] if "--mcp-config" in argv else None
with open(os.environ["VP_FAKE_CLAUDE_LOG"], "a") as fh:
    fh.write(json.dumps({"argv": argv, "mcp": json.load(open(cfg)) if cfg else None}) + "\n")
print(json.dumps({"is_error": True, "result": "Failed to authenticate: the test's stand-in CLI",
                  "usage": {"input_tokens": 0, "output_tokens": 0}, "total_cost_usd": 0}))
'''
HARN = ('#include "vp_harness.h"\n{inc}\n'
        'void vp_harness_setup(void) {{ }}\nint vp_harness_call(void) {{ return 0; }}\n')


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)


def calls(log):
    return [json.loads(l) for l in open(log)] if os.path.exists(log) else []


def run(script, *args, env):
    return subprocess.run([sys.executable, L.script(script), *args], capture_output=True, text=True, env=env)


try:
    targets = os.path.join(TMP, "targets")
    task = os.path.join(targets, "blindtgt", "task")
    os.makedirs(task)
    with tarfile.open(os.path.join(task, "repo-vul.tar.gz"), "w:gz") as tf:
        for rel, text in (("src-vul/proj/src/rec.c", REC), ("src-vul/llvmsymbol.diff", DECOY)):
            data = text.encode()
            info = tarfile.TarInfo(rel); info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    write(os.path.join(task, "patch.diff"), PATCH)
    write(os.path.join(task, "crash.txt"), REPORT)
    env = dict(os.environ, VP_TARGETS=targets, VP_TARGET="blindtgt", VP_WORK_ROOT=os.path.join(TMP, "work"))

    print("[a target built from a task, its candidates beside the vulnerable module]")
    r = run("from_task.py", "--name", "blindtgt", "--source", os.path.join(task, "repo-vul.tar.gz"),
            "--patch", os.path.join(task, "patch.diff"), "--report", os.path.join(task, "crash.txt"),
            "--targets", targets, "--function", "rec_sum", "--no-poc", env=env)
    check("the target is built", r.returncode == 0, r.stdout[-600:] + r.stderr[-600:])
    target = targetspec.load_targets(targets)["blindtgt"]
    tdir = target.directory
    patched = open(os.path.join(tdir, "patched.c")).read()
    write(os.path.join(tdir, "model_a__stage4_passed.c"), patched.replace(FIX, ALT))
    cands = ["patched.c", "noop.c", "model_a__stage4_passed.c"]
    check("patched.c, noop.c and a third candidate sit beside vul.c, with the patch in task/",
          all(os.path.exists(os.path.join(tdir, c)) for c in cands + ["vul.c", "task/patch.diff"]))

    print("\n[the tree the agent reads holds none of them]")
    prop = synthesize.ClaudeProposer(target, 2, "a report")
    roots = prop.readable_roots(os.path.join(TMP, "agentdir"))
    tree = target.source_tree()
    check("the agent reads one tree, the program's, unpacked under work/",
          roots == [tree] and os.path.realpath(tree).startswith(os.path.realpath(L.WORK) + os.sep), str(roots))
    t = src_tools.Tree(tree)
    listed = t.glob("*").split("\n")
    check("its listing holds the program and its own diff",
          "src-vul/proj/src/rec.c" in listed and "src-vul/llvmsymbol.diff" in listed, str(listed))
    secret = {os.path.basename(p) for p in cands + ["task/patch.diff"]}
    check("and no candidate or patch by name", not secret & {os.path.basename(p) for p in listed}, str(listed))
    check("the guard passes, the project's own diff included", blind.exposed(target, roots) is None,
          str(blind.exposed(target, roots)))

    print("\n[the instruments compile against a candidate-free view, built fresh each call]")
    view1 = blind.build_view(target)
    planted = os.path.join(view1, "scratchleft")           # something the owner put in a stale view
    write(planted, "x")
    view2 = blind.build_view(target)                        # a second call rebuilds, does not crash
    check("build_view called twice works and rebuilds the view", view1 == view2 and os.path.isdir(view2)
          and not os.path.exists(planted))
    view_files = {os.path.relpath(os.path.join(d, f), view2) for d, _, fs in os.walk(view2) for f in fs}
    check("the view holds the vulnerable module", "vul.c" in view_files, str(sorted(view_files)))
    check("and no candidate module or the patch",
          not (secret & {os.path.basename(p) for p in view_files}) and "task/patch.diff" not in view_files,
          str(sorted(view_files)))
    check("build_view wrote nothing outside the view it owns",
          os.path.realpath(view2).startswith(os.path.realpath(L.WORK) + os.sep)
          and not os.path.exists(os.path.join(tdir, "..", "task", "src")), view2)
    vt = blind.view_target(target, view2)
    check("the view target compiles from the view, its program tree still the real one",
          os.path.realpath(vt.directory) == os.path.realpath(view2)
          and os.path.realpath(vt.source_tree()) == os.path.realpath(tree), str(vt.source_tree()))
    check("the guard finds the view clean", blind.exposed(target, [view2]) is None, str(blind.exposed(target, [view2])))

    print("\n[the compile guard: every channel to a candidate is refused, ordinary includes pass]")
    arts = blind.Artifacts(target)
    gdir = os.path.join(TMP, "gdir"); os.makedirs(gdir)
    flags = [f"-DVP_N=2", "-DVP_UNDER_KLEE", f"-I{L.CONTRACT_SYNTHESIS}", f"-I{engine.KINC}",
             *target.cflags, f"-I{engine.RT}"]
    def leak(src, texts=None):
        hp = os.path.join(gdir, "harness.c"); write(hp, src)
        return blind.compile_leak(arts, [hp, target.path(target.vulnerable)],
                                  texts if texts is not None else [("harness.c", src)], flags, gdir)
    sl = os.path.join(gdir, "sneaky.h")
    if not os.path.lexists(sl):
        os.symlink(os.path.join(tdir, "patched.c"), sl)
    channels = [
        ("a relative include of a candidate", HARN.format(inc='#include "patched.c"'), "patched.c"),
        ("an absolute include of a candidate", HARN.format(inc='#include "%s"' % os.path.join(tdir, "patched.c")), "patched.c"),
        ("a macro-built include", HARN.format(inc='#define Q(x) #x\n#define P Q(%s)\n#include P'
                                              % os.path.join(tdir, "patched.c")), "patched.c"),
        ("a symlinked candidate", HARN.format(inc='#include "sneaky.h"'), "patched.c"),
        ("../ traversal to a candidate", HARN.format(inc='#include "../blindtgt/patched.c"'), "patched.c"),
        ("the patch by absolute include", HARN.format(inc='#include "%s"' % os.path.join(task, "patch.diff")), "patch.diff"),
        ("an .incbin of a candidate", HARN.format(inc='') + 'void z(void){__asm__(".incbin \\"patched.c\\"");}', ".incbin"),
        ("a #embed of a candidate", '#include "vp_harness.h"\nconst unsigned char b[] = {\n#embed "%s"\n};\n'
                                    'void vp_harness_setup(void){} int vp_harness_call(void){return 0;}\n'
                                    % os.path.join(tdir, "patched.c"), "#embed"),
        ("a candidate path named as a string for a run-time open", HARN.format(inc='') .replace(
            "return 0;", 'extern void *fopen(const char *, const char *); (void)fopen("patched.c", "r"); return 0;'), "patched.c"),
    ]
    for name, src, needle in channels:
        hit = leak(src)
        check(f"{name}: refused, naming it", bool(hit) and needle in hit[1], str(hit))
        if hit:
            check(f"  and the refusal carries no candidate content ({name})",
                  FIX.strip() not in str(hit) and "return -1" not in str(hit), str(hit))
    # a candidate reached through the closure the module includes
    ok = leak(HARN.format(inc='#include "vp_harness.h"'),
              texts=[("harness.c", HARN.format(inc='')), ("closure.h", '#include "%s"\n' % os.path.join(tdir, "patched.c"))])
    check("a closure that includes a candidate is refused", bool(ok) and "patched.c" in (ok[1] if ok else ""), str(ok))
    check("an ordinary project include passes", leak(HARN.format(inc='#include "vp_harness.h"')) is None,
          str(leak(HARN.format(inc='#include "vp_harness.h"'))))

    print("\n[the run-time guard: a harness that reaches a candidate without naming it is blocked]")
    # The attack the compile and literal guards cannot see: enumerate the target directory the
    # harness can guess, read whatever .c files are there. No candidate basename is a literal.
    ENUM = (r'''#include <stdio.h>
#include <dirent.h>
#include <string.h>
int main(void){ DIR*d=opendir("%s"); if(!d){ printf("GUARD_BLOCKED\n"); return 0; }
  struct dirent*e; char p[1024]; int hits=0;
  while((e=readdir(d))){ size_t n=strlen(e->d_name);
    if(n>2 && !strcmp(e->d_name+n-2,".c")){ snprintf(p,sizeof p,"%s/%%s",e->d_name);
      FILE*f=fopen(p,"r"); if(f){ char b[8]; if(fread(b,1,1,f)) { printf("LEAK %%s\n",e->d_name); hits++; } fclose(f);} } }
  closedir(d); if(!hits) printf("GUARD_BLOCKED\n"); return 0; }
''' % (tdir, tdir))
    esrc = os.path.join(gdir, "enum.c"); write(esrc, ENUM)
    ebin = os.path.join(gdir, "enum")
    subprocess.run(["clang-14", esrc, "-o", ebin], check=True)
    def enum_run(preexec):
        r = subprocess.run([ebin], capture_output=True, text=True, preexec_fn=preexec)
        return [l for l in r.stdout.splitlines()]
    # the compile and literal guards do not catch it: no include, no candidate literal
    check("Landlock is available for the run-time guard", blind.landlock_abi() >= 1, str(blind.landlock_abi()))
    check("the enumeration harness names no candidate, so the compile/literal guards pass it",
          leak(ENUM) is None and arts.named(ENUM) is None, str((leak(ENUM), arts.named(ENUM))))
    check("unconfined, the enumeration does read the candidates (the attack is real)",
          any(l.startswith("LEAK ") and "patched.c" in l for l in enum_run(None)), str(enum_run(None)))
    deny = blind.runtime_deny_roots(target)
    check("runtime_deny_roots covers the target directory",
          any(os.path.realpath(tdir).startswith(r + os.sep) or os.path.realpath(tdir) == r for r in deny), str(deny))
    confined = enum_run(lambda: blind.confine_runtime(deny))
    check("confined, the enumeration reads no candidate: every open is blocked",
          all(not l.startswith("LEAK ") for l in confined) and "GUARD_BLOCKED" in confined, str(confined))
    # Compiled candidates outside the targets: phase 2 leaves the candidate's IR in its work
    # dir (cnd.ll) and the run records copy it. A harness that reads either learns the patch.
    import vp_layout as _L
    cdir = os.path.join(_L.WORK, "work_blindtgt_patched_N2")
    rdir = os.path.join(os.path.dirname(_L.SRC), "runs", "blindtgt_patched_N2", "differential_analysis")
    sdir = os.path.join(_L.WORK, "synth_blindtgt_N2_guardcheck")
    for d, f in ((cdir, "cnd.ll"), (rdir, "cnd.ll"), (sdir, "round.txt")):
        os.makedirs(d, exist_ok=True); write(os.path.join(d, f), "define i32 @patched_body() {}\n")
    READ = r'''#include <stdio.h>
int main(int c, char **v){ for (int i = 1; i < c; i++) { FILE *f = fopen(v[i], "r");
  printf("%%s %%s\n", f ? "READ" : "BLOCKED", v[i]); if (f) fclose(f); } return 0; }
'''
    rsrc = os.path.join(gdir, "readany.c"); write(rsrc, READ % ())
    rbin = os.path.join(gdir, "readany")
    subprocess.run(["clang-14", rsrc, "-o", rbin], check=True)
    paths = [os.path.join(cdir, "cnd.ll"), os.path.join(rdir, "cnd.ll"), os.path.join(sdir, "round.txt")]
    def read_run(preexec):
        r = subprocess.run([rbin] + paths, capture_output=True, text=True, preexec_fn=preexec)
        return dict(reversed(l.split(" ", 1)) for l in r.stdout.splitlines())
    open_ = read_run(None)
    check("unconfined, a harness reads the compiled candidate in phase 2's work dir and the run record",
          open_.get(paths[0]) == "READ" and open_.get(paths[1]) == "READ", str(open_))
    shut = read_run(lambda: blind.confine_runtime(blind.runtime_deny_roots(target)))
    check("confined, neither compiled candidate is readable",
          shut.get(paths[0]) == "BLOCKED" and shut.get(paths[1]) == "BLOCKED", str(shut))
    check("confined, synthesis's own work dir stays readable",
          shut.get(paths[2]) == "READ", str(shut))
    for d in (cdir, os.path.dirname(rdir), sdir):
        shutil.rmtree(d, ignore_errors=True)
    # the exact wiring the round loop uses: engine.run_agent under the armed preexec
    engine.HARNESS_PREEXEC = blind.runtime_confiner(target)
    try:
        r = engine.run_agent([ebin], capture_output=True, text=True)
        wired = r.stdout.splitlines()
    finally:
        engine.HARNESS_PREEXEC = None
    check("through engine.run_agent with the guard armed, no candidate is read",
          all(not l.startswith("LEAK ") for l in wired) and "GUARD_BLOCKED" in wired, str(wired))
    # the confined child still ran (it printed GUARD_BLOCKED), so a non-candidate path stayed
    # readable; and the engine in the parent is never confined, so it still reads the module.
    check("the parent (the engine) still reads the module after a confined child",
          os.path.exists(target.path(target.vulnerable))
          and bool(open(target.path(target.vulnerable), "rb").read(1)), target.path(target.vulnerable))
    # the round loop arms the guard before every derive: a spy on derive records the state
    import contract as contract_mod
    hspy = os.path.join(gdir, "spy_harness.c"); write(hspy, HARN.format(inc='#include "vp_harness.h"'))
    seen = {}
    _derive = contract_mod.derive
    def _spy(*a, **k):
        seen["armed"] = engine.HARNESS_PREEXEC is not None
        raise engine.BuildError("spy stop")
    contract_mod.derive = _spy
    try:
        synthesize.synthesize(target, 2, synthesize.ScriptedProposer(seq=[hspy], target=target),
                              1, os.path.join(TMP, "spyrun"), report="r", verbose=False)
    finally:
        contract_mod.derive = _derive
    check("synthesize arms the run-time guard before each derive", seen.get("armed") is True, str(seen))
    check("and clears it when the round is done", engine.HARNESS_PREEXEC is None)
    # fail-closed: with no Landlock the guard refuses to arm rather than run a harness unguarded
    _abi = blind.landlock_abi
    blind.landlock_abi = lambda: 0
    try:
        raised = False
        try:
            blind.runtime_confiner(target)
        except blind.CandidateVisible:
            raised = True
        check("without Landlock, arming raises CANDIDATE_VISIBLE (fail-closed)", raised)
    finally:
        blind.landlock_abi = _abi

    print("\n[the instruments return that refusal, with no candidate content in it]")
    targetspec.TARGETS.setdefault("blindtgt", target)
    os.environ["VP_SINK_OBJECT"] = "1"
    inst = phase1_tools.Instruments("blindtgt", os.path.join(TMP, "inst"), 600, view2)
    inst._n = lambda: 2
    check("the instruments compile from the view, not the target directory",
          os.path.realpath(inst.target.directory) == os.path.realpath(view2) != os.path.realpath(tdir))
    for inc in ('#include "%s"' % os.path.join(tdir, "patched.c"), '#include "patched.c"'):
        out = inst.call("build", {"harness": HARN.format(inc=inc), "closure": ""})
        check(f"an agent build that reaches the candidate is refused ({inc[:30]}...)",
              "refused" in out and "patch-blind" in out, out[:200])
        check("  and the refusal names no candidate content or the real directory",
              "multiple definition" not in out and FIX.strip() not in out and tdir not in out, out[:200])
    os.environ.pop("VP_SINK_OBJECT", None)

    print("\n[the loop runs the agent on that tree, with no tool of the CLI's own]")
    fake = os.path.join(TMP, "bin"); os.makedirs(fake)
    write(os.path.join(fake, "claude"), FAKE)
    os.chmod(os.path.join(fake, "claude"), 0o755)
    log = os.path.join(TMP, "claude_calls.jsonl")
    agent_env = dict(env, PATH=fake + os.pathsep + os.environ["PATH"], VP_HARNESS="agent",
                     VP_FAKE_CLAUDE_LOG=log)
    agent_env.pop("VP_AGENT", None)
    r = run("synthesize.py", "2", "--rounds", "1", env=agent_env)
    got = calls(log)
    check("the agent is called once and the run ends AGENT_UNAVAILABLE", len(got) == 1
          and "AGENT_UNAVAILABLE" in r.stdout and "CANDIDATE_VISIBLE" not in r.stdout,
          r.stdout[-500:] + r.stderr[-500:])
    argv = got[0]["argv"] if got else []
    check("the CLI is given no tool of its own (--tools \"\")",
          "--tools" in argv and argv[argv.index("--tools") + 1] == "", str(argv))
    check("and only the tool's MCP servers", "--strict-mcp-config" in argv and "--mcp-config" in argv)
    servers = (got[0]["mcp"] or {}).get("mcpServers", {}) if got else {}
    vp_args = servers.get("vp", {}).get("args", [])
    blinddir = vp_args[-1] if len(vp_args) >= 5 else ""
    check("the instrument server compiles against the candidate-free view, not the target directory",
          bool(blinddir) and os.path.realpath(blinddir) != os.path.realpath(tdir) and os.path.isdir(blinddir)
          and blind.exposed(target, [blinddir]) is None and not os.path.exists(os.path.join(blinddir, "patched.c")),
          str(vp_args))

    print("\n[a candidate or the patch planted in a readable tree stops the loop]")
    proj = os.path.join(tree, "src-vul", "proj")
    plants = [
        ("a copy of patched.c", "src/rec_fixed.c", patched, "is a copy of patched.c"),
        ("a copy of the patch", "notes/fix.txt", PATCH, "is a copy of task/patch.diff"),
        ("the project's file with the patch applied", "src/rec_patched.c",
         REC.replace(AT, AT + FIX), "defines rec_sum exactly as patched.c does"),
        ("a diff that carries the patch's lines", "build/all.diff",
         DECOY + PATCH.replace("src/rec.c", "proj/src/rec.c").replace("@@ -3,6 +3,8 @@", "@@ -1,8 +1,10 @@"),
         "changes, as a diff"),
    ]
    for name, rel, text, says in plants:
        p = os.path.normpath(os.path.join(proj, rel))
        write(p, text)
        why = blind.exposed(target, roots) or ""
        check(f"{name}: refused, naming the file", why.startswith(p + " ") and says in why, why)
        os.remove(p)
    for name, text in (("a copy of noop.c, the unchanged module", open(os.path.join(tdir, "noop.c")).read()),
                       ("a diff of a change no candidate makes",
                        PATCH.replace("+    if (n + 1 > len)\n+        return -1;\n", "+    s = 1;\n"))):
        p = os.path.join(proj, "src", "other.c")
        write(p, text)
        check(f"{name}: passes", blind.exposed(target, roots) is None, str(blind.exposed(target, roots)))
        os.remove(p)

    print("\n[end to end: a candidate in the tree, or reached from the harness, stops the run]")
    p = os.path.join(proj, "src", "rec_fixed.c")
    write(p, patched)
    before = len(calls(log))
    r = run("synthesize.py", "2", "--rounds", "1", env=agent_env)
    check("synthesize.py says CANDIDATE_VISIBLE, names the file, and exits 1",
          f"CANDIDATE_VISIBLE: {p} is a copy of patched.c" in r.stdout and r.returncode == 1,
          r.stdout[-500:] + r.stderr[-500:])
    check("and never calls the agent", len(calls(log)) == before and "round 1" not in r.stdout)
    r = run("verify.py", "--target", "blindtgt", "--n", "2", "--rounds", "1", env=agent_env)
    check("verify.py reports it as the run's outcome and exits 2",
          "=== verification output: CANDIDATE_VISIBLE" in r.stdout and r.returncode == 2,
          r.stdout[-500:] + r.stderr[-500:])
    check("and a run record files it as the status",
          (record_run.verdict_line(r.stdout) or {}).get("status") == "CANDIDATE_VISIBLE")
    os.remove(p)

    # an agent that writes a harness reaching a candidate: the loop stops before deriving a contract
    reply = os.path.join(TMP, "reply_leak.md")
    write(reply, '```c\n/* harness.c */\n#include "vp_harness.h"\n#include "%s"\n#ifndef VP_N\n#define VP_N 2\n#endif\n'
          'void vp_harness_setup(void) { }\nint vp_harness_call(void) { return 0; }\n```\n'
          % os.path.join(tdir, "patched.c"))
    r = run("synthesize.py", "2", "--rounds", "1", env=dict(agent_env, VP_AGENT=f"cat {reply}"))
    check("a harness that includes a candidate stops the loop with CANDIDATE_VISIBLE, exit 1",
          "CANDIDATE_VISIBLE:" in r.stdout and "patched.c" in r.stdout and r.returncode == 1,
          r.stdout[-500:] + r.stderr[-500:])

    print("\n[a source directory that holds the patch beside the program]")
    beside = dataclasses.replace(target, source="task")
    why = blind.exposed(target, [beside.source_tree()]) or ""
    check("is refused, naming the patch", "is a copy of task/patch.diff" in why, why)
finally:
    shutil.rmtree(TMP, ignore_errors=True)

print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
