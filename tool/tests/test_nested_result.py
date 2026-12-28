"""A callee's result block whose word points to the start of another heap block (the
boxed RString mrb_str_new returns, whose ptr is a 758805-byte buffer; the
pgp_blob_t pgp_find_blob returns, whose data F copies). The capture records that block too
(VPR NB/NBH, its size and first bytes) and the replay hands back a copy of the result whose word
points to a fresh copy of the nested block, of the block's full size, not the
PoC run's address."""
import os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis")]
import capture, materialize, stubs                                    # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

if not shutil.which("clang-14"):
    print("SKIPPED: no clang-14"); sys.exit(0)

check("the probe records the blocks a result block points to",
      "VPR NB " in capture.CARVER and "vpc_rr_nest(id, s, 0, v," in capture.CARVER)

F = """#include <stdlib.h>
struct str { long len; char *ptr; };
struct str *mk(int n);
int F(int n) {
    struct str *s = mk(n);
    s->ptr[1000] = 7;                 /* past the recorded bytes, inside the block */
    return s->ptr[3] + s->ptr[1000];
}
"""
raw = (5).to_bytes(8, "little") + (0x602000001230).to_bytes(8, "little")
text = ("VPR RET 0 0 5 %s\nVPR B 0 0 16\nVPR BH 0 0 0 %s\nVPR NB 0 0 1 0 8 2048\nVPR NBH 0 0 1 0 %s\n"
        % ((0x602000000010).to_bytes(8, "little").hex(), raw.hex(), bytes([1, 2, 3, 35]).hex()))
rec = capture.parse_calls(text, {"mk": 0})
blk = (rec.get("mk") or [{}])[0].get("block") or {}
check("the nested block parses under the result's block",
      blk.get("nested") == [{"idx": 1, "parent": 0, "off": 8, "size": 2048, "hex": "01020323"}], str(rec))

class Carve: pass
c = Carve(); c.target_region = 0; c.regions = {0: {"base_addr": "4096", "size": 64}}
c.d = {"calls": {"records": rec}}
defs, regs, _names = materialize.replay_runtime(c)
check("the replay wires a copy of the nested block into the copy of the result",
      any("_chain(" in d for d in defs), "\n".join(defs))
tmp = tempfile.mkdtemp(prefix="vp_test_nested_")
def path(n): return os.path.join(tmp, n)
def run(*a): return subprocess.run(list(a), capture_output=True, text=True)
open(path("f.c"), "w").write(F)
main = ["#include <string.h>", "#include <stdlib.h>", "int F(int n);"] + defs + [
        "static void vp_track(void *p, unsigned long n) { (void)p; (void)n; }",
        "int main(void) { unsigned char *vp_obj = malloc(64);"] + regs + ["  return F(3); }"]
open(path("h.c"), "w").write("\n".join(main) + "\n")
for f in ("f", "h"):
    run("clang-14", "-O0", "-c", "-emit-llvm", path(f + ".c"), "-o", path(f + ".bc"))
run("llvm-link-14", path("f.bc"), path("h.bc"), "-o", path("linked.bc"))
lt = run("llvm-dis-14", path("linked.bc"), "-o", "-").stdout
open(path("s.ll"), "w").write(stubs.ir_stubs_replay(lt, stubs.undefined_functions(lt), stubs.replay_names_in_ll(lt)))
run("llvm-as-14", path("s.ll"), "-o", path("s.bc"))
run("llvm-link-14", path("linked.bc"), path("s.bc"), "-o", path("all.bc"))
r = run("clang-14", "-fsanitize=address", path("all.bc"), "-o", path("f"))
rc = subprocess.run([path("f")], capture_output=True, text=True) if r.returncode == 0 else None
check("F reads the nested block's fourth byte (35) and writes past its recorded bytes, in bounds (35+7)",
      rc is not None and rc.returncode == 42, (r.stderr[:300] if rc is None else
                                               str(rc.returncode) + rc.stderr[:300]))

# a new object the callee makes inside a carved block (the RString in the heap page
# region 0 is): the replay writes its recorded first bytes where it points and wires the copy
# of its nested block into them, so F does not read the page's pre-state there
text = ("VPR RET 0 0 5 %s\nVPR BI 0 0 64 16\nVPR BH 0 0 0 %s\nVPR NB 0 0 1 0 8 2048\nVPR NBH 0 0 1 0 %s\n"
        % ((4096 + 16).to_bytes(8, "little").hex(), (raw + bytes(32)).hex(), bytes([1, 2, 3, 35]).hex()))
c.d = {"calls": {"records": capture.parse_calls(text, {"mk": 0})}}
defs, regs, _names = materialize.replay_runtime(c)
main = ["#include <string.h>", "#include <stdlib.h>", "int F(int n);"] + defs + [
        "static void vp_track(void *p, unsigned long n) { (void)p; (void)n; }",
        "int main(void) { unsigned char *vp_obj = calloc(1, 64);"] + regs + ["  return F(3); }"]
open(path("h.c"), "w").write("\n".join(main) + "\n")
run("clang-14", "-O0", "-c", "-emit-llvm", path("h.c"), "-o", path("h.bc"))
run("llvm-link-14", path("f.bc"), path("h.bc"), "-o", path("linked2.bc"))
lt = run("llvm-dis-14", path("linked2.bc"), "-o", "-").stdout
open(path("s2.ll"), "w").write(stubs.ir_stubs_replay(lt, stubs.undefined_functions(lt), stubs.replay_names_in_ll(lt)))
run("llvm-as-14", path("s2.ll"), "-o", path("s2.bc"))
run("llvm-link-14", path("linked2.bc"), path("s2.bc"), "-o", path("all2.bc"))
r = run("clang-14", "-fsanitize=address", path("all2.bc"), "-o", path("f2"))
rc = subprocess.run([path("f2")], capture_output=True, text=True) if r.returncode == 0 else None
check("an object made inside a carved region gets its recorded bytes and its nested copy (42)",
      rc is not None and rc.returncode == 42, (r.stderr[:300] if rc is None else
                                               str(rc.returncode) + rc.stderr[:300]))

# the probe itself, under the sanitizer: the nested block's size and bytes are recorded
FL = """#include <stdlib.h>
#include <string.h>
struct str { long len; char *ptr; };
struct str *mk(int n) { struct str *s = malloc(sizeof *s); s->len = n; s->ptr = malloc(5000);
                        memset(s->ptr, 0, 5000); s->ptr[3] = 35; return s; }
int F(int n);
int main(void) { return F(3) == 42 ? 0 : 1; }
"""
open(path("flib.c"), "w").write(FL)
fl = run("clang-14", "-S", "-emit-llvm", "-g", "-O0", path("f.c"), "-o", "-").stdout
fprobed, _a, _b = capture.instrument(F, "F", [("int", "n")], [], calls=capture.call_sites(fl, "F"))
fid = capture.instrument.ids
open(path("fprobed.c"), "w").write(fprobed.replace("%%", "%"))
r = run("clang-14", "-fsanitize=address", "-g", "-w", path("fprobed.c"), path("flib.c"), "-o", path("fx"))
if r.returncode == 0:
    norand = ["setarch", os.uname().machine, "-R"] if shutil.which("setarch") else []
    out = subprocess.run(norand + [path("fx")], capture_output=True, text=True,
                         env=dict(os.environ, VPC_MODE="carve", VPC_K="1",
                                  ASAN_OPTIONS="detect_leaks=0")).stderr
    recs = capture.parse_calls(out, fid)
    nb = (((recs.get("mk") or [{}])[0].get("block") or {}).get("nested") or [{}])[0]
    check("the probe records the 5000-byte block the result's ptr points to",
          nb.get("off") == 8 and nb.get("size") == 5000 and bytes.fromhex(nb.get("hex", ""))[3:4] == b"\x23"
          and len(nb.get("hex", "")) == 10000, str(nb)[:300] + out[-300:])
else:
    check("the probed file builds under the sanitizer", False, r.stderr[:300])
shutil.rmtree(tmp, ignore_errors=True)
print("\nALL TESTS PASSED" if not fails else f"\nFAILURES: {'; '.join(fails)}")
sys.exit(1 if fails else 0)
