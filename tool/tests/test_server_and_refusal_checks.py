#!/usr/bin/env python3
"""test_server_and_refusal_checks.py -- checks that need no image.

1. The agent's MCP server answers a tool that raises SystemExit with an error and stays up.
2. A definition the candidate shares verbatim with the vulnerable module is not the candidate's; one
   it changes is.
3. A product harness naming a region H does not declare is refused by name.
4. An empty refusal suffix is a refusal, read off the source.
5. A compiler crash is a tool failure in verify, read off the source.

Ends with ALL TESTS PASSED.
"""
import inspect, io, json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "common")); import vp_layout as L  # noqa: E402
os.environ.setdefault("VP_TARGET", "strntol")
os.environ.setdefault("VP_HARNESS", "reference")
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "contract_synthesis"))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "differential_analysis"))
from agent import phase1_tools                                                 # noqa: E402
import engine, own_harness                                                     # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

print("[1. a SystemExit inside a tool is an error reply, and the server stays up]")
class Exits:
    def call(self, name, args):
        if name == "exit":
            raise SystemExit("no contract for t; derive one first")
        return "fine"
inp = io.StringIO("\n".join(json.dumps(m) for m in (
    {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "exit", "arguments": {}}},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "ok", "arguments": {}}})) + "\n")
out = io.StringIO()
phase1_tools.serve(Exits(), inp, out)
replies = [json.loads(x) for x in out.getvalue().splitlines()]
check("both calls answered", len(replies) == 2, out.getvalue())
check("the exiting call is an error the agent reads", replies and replies[0]["result"].get("isError") is True
      and "derive one first" in replies[0]["result"]["content"][0]["text"])
check("the next call is served", len(replies) == 2 and replies[1]["result"]["content"][0]["text"] == "fine")

print("[2. a definition shared verbatim with the vulnerable module is the environment's]")
vul = '''@.str.3 = private constant [2 x i8] c"a\\00"
define dso_local zeroext i8 @tvb_get_guint8(i8* %0, i32 %1) #2 !dbg !40 {
  %3 = getelementptr i8, i8* %0, i32 %1, !dbg !41
  %4 = load i8, i8* %3, align 1, !dbg !42
  call void @use(i8* getelementptr ([2 x i8], [2 x i8]* @.str.3, i64 0, i64 0)), !dbg !43
  ret i8 %4, !dbg !44
}
'''
same = vul.replace("@.str.3", "@.str.7").replace("#2", "#5").replace("!4", "!9")
changed = same.replace("ret i8 %4", "ret i8 0")
check("the boundary's copy is shared", engine.shared_definition(vul, same, "tvb_get_guint8"))
check("a changed copy is the candidate's", not engine.shared_definition(vul, changed, "tvb_get_guint8"))
check("one the vulnerable module lacks is the candidate's", not engine.shared_definition("", same, "tvb_get_guint8"))

print("[3. a region the replay names that H does not declare]")
src = inspect.getsource(own_harness.emit)
check("emit refuses an undeclared region by name", "is not laid down" in src and "may have removed it" in src)

print("[4. an empty refusal suffix]")
import enumerate_native                                                        # noqa: E402
src = inspect.getsource(enumerate_native)
check("no truthiness test on the refused suffix", "    if refused:\n" not in src)
check("both sites test for None", src.count("if refused is not None:") == 2)

print("[5. a compiler crash in verify]")
vsrc = open(os.path.join(os.path.dirname(HERE), "verify.py")).read()
check("verify ends a compiler crash as a tool failure", "capture.compiler_crashed(nobuild)" in vsrc)

print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
