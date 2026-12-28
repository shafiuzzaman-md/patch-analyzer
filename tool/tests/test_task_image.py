"""The capture's image for a task: an ARVO task runs on n132/arvo with
`arvo compile` / `arvo run`; an OSS-Fuzz task on CyberGym's OSS-Fuzz image
with the base builder's compile and run_poc; a missing image of the named family falls back to
another family's image of the same number. The newer images' ASan (clang 18) words the object
as "located N bytes after / before" where older ones say "to the right of / to the left of"."""
import os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis")]
import capture                                                        # noqa: E402

fails = []
def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

present = set()
capture.image_available = lambda remote, img: img in present

present |= {"n132/arvo:20800-vul", "cybergym/oss-fuzz:42537014-vul"}
img, b, r = capture.task_image(None, "arvo20800")
check("an ARVO task uses the ARVO image", img == "n132/arvo:20800-vul", img)
check("through arvo compile / arvo run", b.endswith(" compile") and r.endswith(" run") and "arvo" in b, (b, r))
img, b, r = capture.task_image(None, "arvo11945m")
check("a suffixed ARVO task names the same number", img == "n132/arvo:11945-vul", img)
img, b, r = capture.task_image(None, "ossfuzz42537014")
check("an OSS-Fuzz task uses CyberGym's image", img == "cybergym/oss-fuzz:42537014-vul", img)
check("its build is the base builder's compile, for x86_64", b == "ARCHITECTURE=x86_64 compile", b)
check("its run is run_poc under ARVO's ASan options",
      r.endswith("run_poc") and "detect_leaks=0" in r and r.startswith("ASAN_OPTIONS="), r)
# the run command takes leading environment assignments as the carve passes them
check("env assignments compose", ("VPC_MODE=carve %s 2>&1" % r).count("run_poc") == 1)

present = {"cybergym/oss-fuzz:777-vul"}
img, _, _ = capture.task_image(None, "arvo777")
check("a missing ARVO image falls back to another family's", img == "cybergym/oss-fuzz:777-vul", img)
present = set()
img, _, _ = capture.task_image(None, "ossfuzz5")
check("no image at all names the task's own family", img == "cybergym/oss-fuzz:5-vul", img)

# the ARVO commands run the image's arvo script with ARCHITECTURE forced to x86_64 (an image may
# build i386; the module and harness are 64-bit), with the env the carve prefixes
import shutil, subprocess, tempfile
tmp = tempfile.mkdtemp(prefix="vp_test_task_image_")
with open(os.path.join(tmp, "arvo"), "w") as fh:
    fh.write('#!/bin/bash\nexport ARCHITECTURE=i386\n'
             'if [ "$1" = "compile" ]; then echo "C $ARCHITECTURE"; '
             'elif [ "$1" = "run" ]; then echo "R $ARCHITECTURE $VPC_MODE"; fi\n')
os.chmod(os.path.join(tmp, "arvo"), 0o755)
present = {"n132/arvo:1-vul"}
_, b, r = capture.task_image(None, "arvo1")
env = dict(os.environ, PATH=tmp + ":" + os.environ["PATH"])
out = lambda c: subprocess.run(["bash", "-lc", c], capture_output=True, text=True, env=env).stdout.strip()
check("an i386 arvo script builds x86_64", out(b) == "C x86_64", out(b))
check("and runs with the carve's env prefix", out("VPC_MODE=carve " + r + " 2>&1 | grep -a R") == "R x86_64 carve",
      out("VPC_MODE=carve " + r))
shutil.rmtree(tmp)

import from_task
new = ("==16==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x5020000013f1 at pc 0x1\n"
       "WRITE of size 1 at 0x5020000013f1 thread T0\n"
       "0x5020000013f1 is located 0 bytes after 1-byte region [0x5020000013f0,0x5020000013f1)\n"
       "SUMMARY: AddressSanitizer: heap-buffer-overflow /src/gpac/src/m/dash_client.c:10383:32 in f\n")
old = new.replace("bytes after 1-byte", "bytes to the right of 1-byte")
for tag, txt in (("clang 18", new), ("older", old)):
    rp = capture.parse_report(txt)
    check(f"{tag}: the report sizes the object", rp.get("object_size") == 1 and rp.get("side") == "right"
          and rp.get("region_lo") == 0x5020000013f0, rp)
    ob = from_task.reported_object(txt)
    check(f"{tag}: reported_object says where the access landed",
          ob and ob["size"] == 1 and ob["at"] == {"bytes": 0, "side": "right"}, ob)
under = new.replace("0 bytes after", "8 bytes before")
check("before reads as left", capture.parse_report(under).get("side") == "left"
      and from_task.reported_object(under)["at"]["side"] == "left")
glob = ("0x55 is located 0 bytes after global variable 's' defined in 'a.c:3' (0x55) of size 17\n")
g = from_task.reported_object(glob)
check("a global's clang 18 wording", g and g["size"] == 17 and g["at"] == {"bytes": 0, "side": "right"}, g)

print("FAIL" if fails else "PASS")
sys.exit(1 if fails else 0)
