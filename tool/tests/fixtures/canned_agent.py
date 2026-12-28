#!/usr/bin/env python3
"""A canned agent for the loop's tests, reached through the existing CommandProposer interface:
    VP_AGENT="python3 tests/fixtures/canned_agent.py <dir>"
The k-th call (k counted from 1 over this directory's saved prompts) saves the prompt on stdin as
prompt_<k>.txt and prints reply_<k>.txt; past the last reply it prints the last one again."""
import os
import sys

d = sys.argv[1]
k = 1
while os.path.exists(os.path.join(d, f"prompt_{k}.txt")):
    k += 1
with open(os.path.join(d, f"prompt_{k}.txt"), "w") as fh:
    fh.write(sys.stdin.read())
have = sorted(int(f[6:-4]) for f in os.listdir(d) if f.startswith("reply_") and f.endswith(".txt"))
if not have:
    sys.exit(1)
pick = k if k in have else max(have)
with open(os.path.join(d, f"reply_{pick}.txt")) as fh:
    sys.stdout.write(fh.read())
