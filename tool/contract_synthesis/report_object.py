#!/usr/bin/env python3
"""report_object.py TARGET -- the reported object from the sanitizer's report, into the staged task.

Where the task's report names no object (report.object null)
and the sanitizer says the access went past a local in the stack frame of the function under
test, the report's object is recorded and the environment's checker base is set to that local
({kind: local, name}), so synthesize.take_local makes it the engine's object (local_rewrite.py).
A parameter's stack slot ('NAME.addr', such as 'key.addr') is the parameter NAME. A name the compiler
numbered because the function declares it twice ('fname243') is the name the module declares at the
report's line (source_name). A heap or
global object, a report that already names its object, and a local of another frame (an inlined
callee's, such as 'aux.i') are left as they are, and the line printed
says which. Reads $VP_TARGETS/TARGET.json and $VP_TARGETS/TARGET/task/crash.txt.
"""
from __future__ import annotations
import json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import from_task                                                                  # noqa: E402
import local_rewrite                                                              # noqa: E402


def local_of(obj, function):
    """(name, is_parameter) of a stack object in `function`'s own frame, or None."""
    if not obj or obj.get("kind") != "stack" or not obj.get("name"):
        return None
    if obj.get("frame") != function:
        return None
    name = obj["name"]
    param = name.endswith(".addr")
    return (name[:-len(".addr")] if param else name), param


def source_name(name, line, module, fn):
    """The reported local's name in the module's text: NAME where fn declares it, else the longest NAME less
    trailing digits that fn declares at the program's `line`, else NAME."""
    lines = module.split("\n")
    try:
        start, end, _ = from_task.function_by_name(lines, fn)
    except SystemExit:
        return name
    if local_rewrite._declarations(lines, start, end, name):
        return name
    logical = local_rewrite._logical(lines)
    for j in range(len(name) - 1, max(len(name.rstrip("0123456789")), 1) - 1, -1):
        if any(logical.get(nl) == line for nl, _ in local_rewrite._declarations(lines, start, end, name[:j])):
            return name[:j]
    return name


def apply(spec, crash, module=None):
    """(changed spec, line) for one task; `module` is the vulnerable module's text."""
    fn = spec.get("function")
    rep = spec.get("report") or {}
    # the sanitizer report read by the current parser, else the object the task was built with
    obj = from_task.reported_object(crash) or rep.get("object")
    if obj is None:
        return spec, "REPORT_OBJECT none: the sanitizer's report names no object"
    got = local_of(obj, fn)
    if got is None:
        why = (f"a local of {obj.get('frame')}, not of {fn}" if obj.get("kind") == "stack"
               else f"a {obj.get('kind')} object")
        return spec, f"REPORT_OBJECT left: the report's object {obj.get('name')!r} is {why}"
    name, param = got
    if param:
        obj = dict(obj, name=name, slot=obj["name"], param=True)
    elif module is not None and source_name(name, obj.get("line"), module, fn) != name:
        name = source_name(name, obj.get("line"), module, fn)
        obj = dict(obj, name=name, ir_name=obj["name"])
    spec = dict(spec)
    spec["report"] = dict(rep, object=obj)
    env = dict(spec.get("environment") or {})
    ck = dict(env.get("checker") or {})
    base = ck.get("base") or {}
    if base.get("kind") == "local" and spec["report"].get("object") == rep.get("object"):
        return dict(spec, report=rep), (f"REPORT_OBJECT kept: the checker's base is already the local "
                                        f"{base.get('name')!r}")
    if base.get("kind") != "local":
        ck["base"] = {"kind": "local", "name": name, "from": "report", **({"param": True} if param else {})}
        ck.setdefault("status", "FROM_REPORT")
        env["checker"] = ck
        spec["environment"] = env
    return spec, (f"REPORT_OBJECT local: {'parameter' if param else 'local'} {name!r} of {fn}, "
                  f"{obj['size']} bytes, from the sanitizer's frame description")


def main():
    t = sys.argv[1]
    tdir = os.environ.get("VP_TARGETS") or "."
    sf = os.path.join(tdir, f"{t}.json")
    cf = os.path.join(tdir, t, "task", "crash.txt")
    if not os.path.exists(cf):
        print(f"REPORT_OBJECT none: no {cf}")
        return 0
    with open(sf) as fh:
        spec = json.load(fh)
    with open(cf, errors="replace") as fh:
        crash = fh.read()
    try:
        with open(from_task.module_path(os.path.join(tdir, t)), errors="replace") as fh:
            module = fh.read()
    except (OSError, SystemExit):
        module = None
    new, line = apply(spec, crash, module)
    if new is not spec:
        tmp = sf + ".tmp"
        with open(tmp, "w") as fh:
            json.dump(new, fh, indent=2); fh.write("\n")
        os.replace(tmp, sf)
    print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
