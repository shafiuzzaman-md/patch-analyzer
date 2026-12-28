#!/usr/bin/env python3
"""Minimal edits to SPatch's split/split.py so it runs here and reports what it decided.
Each edit is either a path fix, an import fix, or an added H.ev(...) record; the analysis logic is untouched,
except the DSE block, which is replaced by a call that saves the DSE inputs (the se.sh / analyzer.py step is broken upstream)."""
import sys, re
p = sys.argv[1]
s = open(p).read()
def rep(old, new, count=1):
    global s
    assert s.count(old) >= 1, old
    s = s.replace(old, new) if count == 0 else s.replace(old, new, count)
rep("from analyzer import *", "try:\n    from analyzer import *\nexcept Exception:\n    pass  # split/analyzer.py does not compile upstream (SyntaxError); DSE is done by spatch_dse.py\nimport spatch_hook as H")
rep('            if not iscommand:\n                continue\n\n            validFile=validFile+1',
    '            if not iscommand:\n                H.ev("file_not_in_makelog", file=filename)\n                continue\n\n            validFile=validFile+1')
rep('                if ("+++ /dev/null" in l or "--- /dev/null" in l):\n',
    '                if ("+++ /dev/null" in l or "--- /dev/null" in l):\n                    H.ev("added_or_deleted_file", file=filename)\n')
rep('        if(filename.endswith(".c") or filename.endswith(".cc") or filename.endswith(".cpp")):\n',
    '        if not (filename.endswith(".c") or filename.endswith(".cc") or filename.endswith(".cpp")):\n            H.ev("non_c_file", file=filename)\n        if(filename.endswith(".c") or filename.endswith(".cc") or filename.endswith(".cpp")):\n')
rep('        print("file function "+str(l)+" "+str(updatedFunc))',
    '        print("file function "+str(l)+" "+str(updatedFunc))\n        H.ev("changed_functions", file=l, funcs=sorted(updatedFunc))')
rep('                        print("ErrorC func "+func)', '                        print("ErrorC func "+func)\n                        H.ev("no_dataflow_result", file=tmpl, func=func)')
rep('                        print("ErrorC dl "+str(dl))', '                        print("ErrorC dl "+str(dl))\n                        H.ev("bad_dataflow_result", file=tmpl, func=func)')
rep('                    print("invalid CUs")\n                    print(invalidCUs)',
    '                    print("invalid CUs")\n                    print(invalidCUs)\n                    H.ev("change_units", file=tmpl, func=func, n_edit_actions=len(add)+len(delete)+len(upt), n_cus=len(CUs), n_valid=len(validCUs), n_invalid=len(invalidCUs), blacklist=sorted(blacklists), valid=[sorted(c) for c in validCUs], invalid=[sorted(c) for c in invalidCUs])')
rep('                        print("Check: "+fullCompFile+" "+compFile)', '                        print("Check: "+fullCompFile+" "+compFile)\n                        H.ev("no_compile_command", file=tmpl, func=func)')
rep('                        print("min: "+str(m1)+" "+func)', '                        print("min: "+str(m1)+" "+func)\n                        H.ev("no_function_range", file=tmpl, func=func)')
rep('                        print("Find one! ")', '                        print("Find one! ")\n                        H.ev("minified_compiles", file=tmpl, func=func)')
rep('                        tmpL=[]', '                        H.ev("minified_compile_error", file=tmpl, func=func, lines=comErr)\n                        tmpL=[]')
# fixed path in dataflow.sh is handled by the shell-script patch; DSE block:
m = re.search(r"\n( +)if hasCom:\n.*?SPlen=SPlen\+1\n( +)else:\n.*?rel=test_analyzer\(.*?\n.*?\n.*?SPlen=SPlen\+1\n", s, re.S)
assert m, "DSE block"
ind = m.group(1)
new = ("\n" + ind + "if hasCom:\n" + ind + "    H.dse(file=tmpl, func=func, dl1_empty=(len(dl[1])==0), dl6_empty=(len(dl[6])==0), n_valid=len(validCUs), n_cus=len(CUs), "
       "orig=fullCompFile, minified=newCompFile, command=command, func_range=(min,max))\n")
s = s[:m.start()] + new + s[m.end():]
open(p, "w").write(s)
print("patched", p)
