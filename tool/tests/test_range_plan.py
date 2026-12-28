#!/usr/bin/env python3
"""test_range_plan.py -- a VP_RANGE_PLAN block is read wherever its heading sits in a comment.

A range plan may follow the VP_STUB_PLAN section of the harness's header comment, so the heading need not open
the comment. Checked:
  1. range_blocks: a heading after other sections, a heading opening its own comment, two blocks, a code comment that
     names the heading; the block ends at the next heading;
  2. range_plan, relation_plan and state_plan read the mid-comment block;
  3. stub_plan stops at the VP_RANGE_PLAN heading and keeps its own entries;
  4. unparsed_range_lines and unparsed_range_note: a malformed entry is quoted, a well-formed block adds nothing, a
     harness without the heading adds nothing;
  5. the refusal carries the note; the prompt says where the block may sit.
Ends with ALL TESTS PASSED."""
import os, re, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), SRC]
os.environ.setdefault("VP_TARGET", "strntol")
import evidence as EV                                                        # noqa: E402
import harness_check as hc                                                   # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:600]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


HEADER = """/* harness.c
 * the domain agent's input plan, checked by the gate: 9 input byte(s)
 *
 * VP_STUB_PLAN
 * wmem_alloc: influences=vulnerability; preserves=alloc; constraint=recorded; writes=the name buffer; how=replay
 * wmem_packet_scope: influences=vulnerability; preserves=bypass; constraint=recorded; writes=the scope pointer
 *
 * VP_RANGE_PLAN
 * a_max_len (argument 2): values=any; callers=packet-dns.c:1342 (get_dns_name passes max_len through); source=packet-bootp.c:2395 (length-3), packet-bootp.c:3024 (tvb_reported_length_remaining)
 * a_dns_data_offset (argument 3): values=any; callers=packet-dns.c:1342; source=packet-bootp.c:2395 (offset+3), packet-icmpv6.c:2300 (opt_offset)
 * a_offset, a_dns_data_offset (arguments 1, 3): assume=(((unsigned long long)vp_in[1] << 0) | ((unsigned long long)vp_in[2] << 8)) <= 200ULL; source=packet-bootp.c:2395, packet-bootp.c:3024
 * hdr.len, hdr.off (input bytes 0-1, 2-3): assume=vp_in[0] <= vp_in[2]; source=packet-dns.c:1200
 * count (input bytes 4): assume=vp_in[4] <= 8; source=packet-dns.c:1224
 *
 * VP_OTHER_ACCESS: packet-dns.c:1241 is reachable natively.
 */
#include "vp_harness.h"
void vp_harness_setup(void) {
    unsigned char *vp_in = (unsigned char *)vp_input();
    klee_assume((((unsigned long long)vp_in[1] << 0) | ((unsigned long long)vp_in[2] << 8)) <= 200ULL); /* see VP_RANGE_PLAN, enforced */
}
"""

print("[1. range_blocks]")
blocks = EV.range_blocks(HEADER)
check("the header's block is found after the stub section", len(blocks) == 2 and "a_max_len" in blocks[0], blocks)
check("the block ends at the next heading", "VP_OTHER_ACCESS" not in blocks[0] and "packet-dns.c:1241" not in blocks[0])
check("the code comment that names the heading is its own empty block", blocks[1].strip(" ,") == "enforced", blocks[1])
own = "/* VP_RANGE_PLAN\n * n (argument 1): values={1, 2}; callers=a.c:3\n */\n"
check("a heading that opens its own comment reads as before", list(EV.range_plan(own)) == [1])
two = own + "/* VP_STUB_PLAN\n * g: influences=none\n * VP_RANGE_PLAN\n * m (argument 2): values=any; source=b.c:9\n */\n"
check("two blocks in two comments", sorted(EV.range_plan(two)) == [1, 2])
check("a comment without the heading is no block", EV.range_blocks("/* VP_STUB_PLAN\n * g: influences=none */") == [])

print("[2. the parsers on the mid-comment block]")
rp = EV.range_plan(HEADER)
check("range_plan reads arguments 2 and 3", sorted(rp) == [2, 3], rp)
check("values=any with callers and source", rp[2]["values"] == ("any", None) and rp[2]["callers"] == [("packet-dns.c", "1342")]
      and ("packet-bootp.c", "2395") in rp[2]["source"], rp.get(2))
rel = EV.relation_plan(HEADER)
check("relation_plan reads the two-parameter line", any(e.get("args") == (1, 3) and "<= 200ULL" in e["assume"] for e in rel), rel)
check("relation_plan reads the input-bytes line", any(e.get("bytes") == ((0, 1), (2, 3)) for e in rel), rel)
st = EV.state_plan(HEADER)
check("state_plan reads the one-field line", any(e["name"] == "count" and e["bytes"] == (4, 4) for e in st), st)

print("[3. stub_plan stops at the heading]")
sp = hc.stub_plan(HEADER)
check("the two stub entries", sorted(sp) == ["wmem_alloc", "wmem_packet_scope"], sorted(sp))
check("no range line is a stub entry", not any(k.startswith("a_") for k in sp), sorted(sp))
check("a stub plan without a range section is unchanged",
      sorted(hc.stub_plan("/* VP_STUB_PLAN\n * f: influences=none; preserves=x\n * g: influences=none\n */")) == ["f", "g"])

print("[4. unparsed lines]")
check("a well-formed block has none", EV.unparsed_range_lines(HEADER) == [], EV.unparsed_range_lines(HEADER))
bad = "/* VP_STUB_PLAN\n * f: influences=none\n * VP_RANGE_PLAN\n * a_len argument 2: values=any; callers=x.c:3\n * b (argument 3) values=[0,4]; callers=x.c:3\n */"
ul = EV.unparsed_range_lines(bad)
check("two malformed entries are listed", ul == ["a_len argument 2: values=any; callers=x.c:3", "b (argument 3) values=[0,4]; callers=x.c:3"], ul)
check("and the plan is empty", EV.range_plan(bad) == {})
note = hc.unparsed_range_note(bad)
check("the note quotes the first", "2 of its line(s)" in note and "`a_len argument 2: values=any; callers=x.c:3`" in note, note)
check("no note for a well-formed block", hc.unparsed_range_note(HEADER) == "")
check("no note without the heading", hc.unparsed_range_note("/* VP_STUB_PLAN\n * f: influences=none */") == "")
cont = "/* VP_RANGE_PLAN\n * n (argument 1): values=any; source=a.c:3 (the caller\n *   reads it from the packet)\n */"
check("a continuation line is not an unparsed entry", EV.unparsed_range_lines(cont) == [] and list(EV.range_plan(cont)) == [1])

print("[5. the refusal and the prompt]")
src_hc = open(os.path.join(SRC, "contract_synthesis", "harness_check.py")).read()
check("the refusal appends the note", "+ unparsed_range_note(agent_text)]" in src_hc)
check("the stub-plan parser cuts at the heading", 'block.split("VP_RANGE_PLAN", 1)[0]' in src_hc)
src_loop = open(os.path.join(SRC, "contract_synthesis", "loop.py")).read()
check("the prompt says the block may share the header comment",
      "may share the harness's header comment with the VP_STUB_PLAN section" in src_loop)

print()
if fails:
    print(f"{len(fails)} FAILED: {fails}")
    sys.exit(1)
print("ALL TESTS PASSED")
