"""targetspec.py -- what the engine knows about the function under test: its name,
signature and sources. The agent never sees it."""
from __future__ import annotations
import glob, json, os, re
from dataclasses import dataclass, field

HERE = os.path.dirname(os.path.abspath(__file__))


import sys; sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402


def declare(t, n):
    """`n` declared of type `t` as C writes it: inside the group of a pointer to a
    function or an array (`void (*n)(int)`, `char (*n)[8]`), after the type otherwise."""
    m = re.search(r"\(\*+\)", t)
    return (t[:m.end() - 1] + n + t[m.end() - 1:] if m else f"{t} {n}").strip()


@dataclass
class Target:
    name: str
    function: str
    ret: str
    params: list                 # [(type, name)], the type as it appears in C
    sink_arg: int                # which argument the bound is declared against
    directory: str
    headers: list = field(default_factory=list)
    # The JSON this target was read from. It is a derivation input like the sources:
    # the PoC, sink_arg and the report's sizes all come out of it.
    spec_file: str = ""
    vulnerable: str = "vul.c"
    # -D flags the project's own build uses for this file.
    defines: list = field(default_factory=list)
    # How the replay calls the vulnerable version. VPBUF is the object, VPLEN its length.
    replay_call: str = ""
    # How the ground-truth oracle calls it and reduces the result to one value.
    truth_call: str = ""
    # The frame above, for re-asking a finding at the caller.
    caller: str = ""
    caller_function: str = ""
    caller_harness: str = ""
    # Functions the harness defines and the module calls. Under VP_SINK_OBJECT=1
    # a call to anything unnamed here is refused.
    harness_callbacks: list = field(default_factory=list)
    # The verdicts each candidate should receive, for the regression suite.
    expect: dict = field(default_factory=dict)
    # Module functions the harness may call besides `function`, to reach the
    # reported state. The engine refuses a harness that calls any other.
    setup_calls: tuple = ()
    # The reported crashing input, keyed by length. Contract synthesis refuses without an
    # N-byte entry, and admits only if it faults under a guard page and the
    # declared bound fires on it.
    poc: dict = field(default_factory=dict)
    # "default" places bound checks on the sink-derived loads of the function; "object-gated"
    # checks every access by address, which a read performed in a callee needs.
    runtime: str = "default"
    # A module kept in place: the program's tree (a tarball or directory, relative to
    # the target's directory), the directories its includes resolve against, relative
    # to the tree, and the headers that exist nowhere and are stood in by empty ones.
    source: str = ""
    source_file: str = ""            # the file in the program's own tree, which names the project
    include_dirs: tuple = ()
    stub_headers: tuple = ()
    # The crash report's facts (file, frame, kind), what the module still needs from
    # the program (the closure's to supply), and the functions stood in by stubs.
    report: dict = field(default_factory=dict)
    closure: dict = field(default_factory=dict)
    stubs: tuple = ()
    # The checker and domain derived from the report (oracle.py). Where nothing was
    # derived, the sink object is the domain.
    environment: dict = field(default_factory=dict)
    # The object of the program's own allocator a carve narrowed the sink object to
    # (carve_plan.json, written by CarveProposer); its object_size is VP_S.
    object_extent: dict = field(default_factory=dict)
    # The callees the PoC run never reached end the path where F calls them (carve_plan.json's
    # frontier, written by CarveProposer; stubs.redirect_frontier).
    frontier: bool = False

    def poc_for(self, N: int):
        """The crashing input of length N, or None if none was supplied at that length."""
        return self.poc.get(N)

    @property
    def decl_params(self):
        return ", ".join(declare(t, n) for t, n in self.params)

    @property
    def call_args(self):
        return ", ".join(n for _, n in self.params)

    def path(self, f):
        return os.path.join(self.directory, f)

    def source_tree(self):
        """The program's tree on disk: a directory as it is, a tarball unpacked once
        under work/ and kept there."""
        if not self.source:
            return None
        src = os.path.join(self.directory, self.source)
        if os.path.isdir(src):
            return src
        root = os.path.join(L.WORK, f"src_{self.name}")
        if not os.path.exists(os.path.join(root, ".unpacked")):
            import shutil, tarfile
            shutil.rmtree(root, ignore_errors=True)
            os.makedirs(root)
            with tarfile.open(src) as tf:
                tf.extractall(root, filter="tar")
            with open(os.path.join(root, ".unpacked"), "w"):
                pass
        return root

    def sink_bytes(self, N):
        """Bytes in the sink object: a carve's object extent, else the derived size, else the
        report's, else N."""
        e = self.environment or {}
        return ((self.object_extent or {}).get("object_size")
                or ((e.get("sink") or {}).get("size"))
                or ((self.report or {}).get("object") or {}).get("size")
                or N)

    @property
    def cflags(self):
        """The include flags every compile of this module takes: its own directory,
        then the program's include directories, then the stubbed headers."""
        flags = [f"-I{self.directory}"]
        tree = self.source_tree()
        # the project's own compile of the module (build_config.py), ahead of what the target names
        build_inc, build_def = build_config_flags(self.directory, tree)
        flags += build_inc
        if tree:
            flags += [f"-I{os.path.join(tree, d)}" for d in self.include_dirs]
            # a module that is a header: the directories of its includer chain (header_module.py's includer.json)
            try:
                with open(os.path.join(self.directory, "includer.json")) as fh:
                    inc = json.load(fh)
            except (OSError, ValueError):
                inc = {}
            if inc.get("status") == "chosen":
                flags += [f"-I{os.path.join(tree, d)}" for d in inc.get("include_dirs") or []
                          if d not in self.include_dirs]
        # Headers the project's build generates, copied out of its image beside the target.
        gen = os.path.join(self.directory, "build_include")
        if os.path.isdir(gen):
            flags += [f"-I{os.path.join(gen, d)}" for d in sorted(os.listdir(gen))
                      if os.path.isdir(os.path.join(gen, d))]
        if self.stub_headers:
            flags.append(f"-I{os.path.join(self.directory, 'stubs')}")
        # The project's own -D flags last, so they are not shadowed by anything above.
        flags += build_def + [f"-D{d}" for d in self.defines]
        return flags


def build_config_flags(tdir, tree):
    """(include flags, -D/-U flags) of the project's own compile of this module, where build_config.py
    took them from its build (build_config.json beside the target); ([], []) elsewhere. Each include
    directory gives the headers the build generated or changed there first, then the tree's own."""
    try:
        with open(os.path.join(tdir, "build_config.json")) as fh:
            cfg = json.load(fh)
    except (OSError, ValueError):
        return [], []
    if cfg.get("status") != "applied":
        return [], []
    inc = []
    for d in cfg.get("includes") or []:
        if d.get("gen"):
            inc.append(d["kind"] + os.path.join(tdir, d["gen"]))
        if d.get("tree") and tree:
            inc.append(d["kind"] + os.path.join(tree, d["tree"]))
    return inc, list(cfg.get("defines") or [])


TARGETS_DIR = os.environ.get("VP_TARGETS") or L.TARGETS


def _from_dict(d, root):
    """One target from its data file. `dir` is relative to the targets root."""
    return Target(
        name=d["name"], function=d["function"], ret=d["ret"],
        params=[tuple(p) for p in d["params"]],
        sink_arg=d["sink_arg"],
        directory=os.path.join(root, d["dir"]),
        headers=list(d.get("headers", [])),
        vulnerable=d.get("vulnerable", "vul.c"),
        defines=list(d.get("defines") or []),
        replay_call=d.get("replay_call", ""),
        truth_call=d.get("truth_call", ""),
        caller=d.get("caller", ""),
        caller_function=d.get("caller_function", ""),
        caller_harness=d.get("caller_harness", ""),
        harness_callbacks=list(d.get("harness_callbacks", [])),
        expect=dict(d.get("expect", {})),
        setup_calls=tuple(d.get("setup_calls", ())),
        poc={int(k): bytes.fromhex(v) for k, v in d.get("poc", {}).items()},
        runtime=d.get("runtime", "default"),
        source=d.get("source", ""), source_file=d.get("source_file", ""),
        include_dirs=tuple(d.get("include_dirs", ())),
        stub_headers=tuple(d.get("stub_headers", ())),
        report=dict(d.get("report", {})), closure=dict(d.get("closure", {})), stubs=tuple(d.get("stubs", ())),
        environment=dict(d.get("environment", {})),
    )


_GLOBAL_AT = re.compile(r"is located (\d+) bytes (?:to the )?(left|right|inside) of global variable "
                        r"'([^']+)' defined in '([^']+)' \(0x[0-9a-f]+\) of size (\d+)")


def refresh_global_object(t):
    """A target data file may hold the farther of the two globals the sanitizer describes, where
    from_task.reported_object takes the nearer one. Re-read from the crash
    report, the report's object and the sink size taken from it follow the nearer one."""
    path = os.path.join(t.directory, "task", "crash.txt")
    obj = (t.report or {}).get("object") or {}
    if obj.get("kind") != "global" or not os.path.exists(path):
        return
    try:
        with open(path, errors="replace") as fh:
            near = sorted(_GLOBAL_AT.finditer(fh.read()),
                          key=lambda g: (g.group(2) != "inside", int(g.group(1))))
    except OSError:
        return
    if len(near) < 2 or int(near[0].group(5)) == obj.get("size"):
        return
    g = near[0]
    at = None if g.group(2) == "inside" else {"bytes": int(g.group(1)), "side": g.group(2)}
    new = dict(obj, size=int(g.group(5)), name=g.group(3), frame=g.group(4), at=at)
    sink = (t.environment or {}).get("sink") or {}
    if sink.get("size") == obj.get("size"):            # the sink size was the report's
        sink["size"] = new["size"]
        if isinstance(sink.get("object"), dict):
            sink["object"] = dict(sink["object"], **{k: new[k] for k in ("size", "name", "frame", "at")})
    t.report["object"] = new


def load_targets(targets_dir=None, root=None):
    """Every target file in `targets_dir`. VP_TARGETS points at another set."""
    targets_dir = targets_dir or TARGETS_DIR
    root = root or targets_dir
    out = {}
    for f in sorted(glob.glob(os.path.join(targets_dir, "*.json"))):
        with open(f) as fh:
            c = _from_dict(json.load(fh), root)
        refresh_global_object(c)
        c.spec_file = f
        out[c.name] = c
    return out


TARGETS = load_targets()


_ENV_CHOSE_RUNTIME = "VP_SINK_OBJECT" in os.environ


def sink_mode():
    """The object-gated runtime is on for this run; select_runtime carries the target's
    choice in VP_SINK_OBJECT so every phase process reads the same one."""
    return bool(os.environ.get("VP_SINK_OBJECT"))


def select_runtime(name):
    """Apply the runtime the target declares, unless the environment chose one when
    the process started; every phase reads the mode when it needs it."""
    if _ENV_CHOSE_RUNTIME or name not in TARGETS:
        return
    if TARGETS[name].runtime == "object-gated":
        os.environ["VP_SINK_OBJECT"] = "1"
    else:
        os.environ.pop("VP_SINK_OBJECT", None)


DEFAULT_TARGET = "strntol"


def require(name):
    """The registered target called `name`, or exit saying which names exist."""
    if name not in TARGETS:
        sys.exit(f"no such target {name!r}; have {', '.join(sorted(TARGETS))}")
    return TARGETS[name]


def default_target():
    """The target a phase script runs on: VP_TARGET, which the drivers set, else strntol.
    A name that is set but unknown is refused, never replaced."""
    return require(os.environ.get("VP_TARGET", DEFAULT_TARGET)).name


# VP_TARGET_DIR points VP_TARGET's target at another directory with the same source.
# The digests must still match, so it changes where files are read, not what.
# Import tolerates an unknown name; the drivers take --target and check it themselves.
_name = os.environ.get("VP_TARGET", DEFAULT_TARGET)
_override = os.environ.get("VP_TARGET_DIR")
if _override and _name in TARGETS:
    TARGETS[_name].directory = os.path.abspath(_override)


def carve_rz(target):
    """The redzone a carve recorded for `target` (carve_plan.json, written by
    CarveProposer), or 0: the one its nearest violating access needs."""
    p = os.path.join(target.directory, "carve_plan.json")
    try:
        with open(p) as fh:
            return int(json.load(fh).get("rz") or 0)
    except (OSError, ValueError, AttributeError):
        return 0


def carve_extent(target):
    """The object extent a carve recorded for `target` beside its redzone (carve_plan.json's
    object_size and object_extent), or {}: the sink object is then the reported one."""
    p = os.path.join(target.directory, "carve_plan.json")
    try:
        with open(p) as fh:
            d = json.load(fh)
        size = int(d.get("object_size") or 0)
        if size > 0:
            return dict(d.get("object_extent") or {}, object_size=size)
    except (OSError, ValueError, AttributeError, TypeError):
        pass
    return carve_input_extent(target)


def carve_input_extent(target):
    """The extent record of a target whose object is the program's input buffer (allocmodel.input_extent), read
    from carve.json so that every process sizes the object alike before a plan is recorded; {} otherwise."""
    try:
        import allocmodel
        with open(os.path.join(target.directory, "carve.json")) as fh:
            return allocmodel.input_extent_record(allocmodel.input_extent(json.load(fh)))
    except Exception:
        return {}


def carve_frontier(target):
    """Whether a carve recorded that F's calls to callees the PoC run never reached end the
    path (carve_plan.json's frontier)."""
    p = os.path.join(target.directory, "carve_plan.json")
    try:
        with open(p) as fh:
            return bool(json.load(fh).get("frontier"))
    except (OSError, ValueError, AttributeError, TypeError):
        return False


# Every phase of a run adopts the carve's redzone before engine reads VP_RZ, so the
# contract and every run on it agree; it only ever widens the default.
if _name in TARGETS and carve_rz(TARGETS[_name]) > int(os.environ.get("VP_RZ") or 8):
    os.environ["VP_RZ"] = str(carve_rz(TARGETS[_name]))
# And the object size its extent gives the sink object, VP_S.
if _name in TARGETS:
    TARGETS[_name].object_extent = carve_extent(TARGETS[_name])
    # and whether the frontier ends the path, in every phase alike
    TARGETS[_name].frontier = carve_frontier(TARGETS[_name])

select_runtime(_name)
