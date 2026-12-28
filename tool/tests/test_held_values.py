"""test_held_values.py -- the constrained-symbolic rule: a value the candidates' changes read that no
program fact bounds is held at its PoC value, not made symbolic over its type, and the candidate side may not make a
call past the recording symbolic over its type (a count free over 2^64 that sizes an allocation
makes a candidate crash on counts no run reaches).
  (a) hold_unbounded keeps the bounded value and argument symbolic and holds the free ones at their PoC value
  (b) own_edit.static_check refuses `return vp_g2_past(c);`
  (c) the agent's rules do not offer it
  (d) the reach rule lists the held locations the agent may widen
  (e) a contract C recorded before the rule is not reused"""
import inspect, os, sys, tempfile
SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis"), os.path.join(SRC, "differential_analysis")]
import extend, own_edit                                               # noqa: E402

FAILS = []


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  {detail}"))
    if not cond:
        FAILS.append(name)


def main():
    values = [{"region": 1, "off": 8, "width": 8, "captured": 4, "by": "a", "kind": "free", "rule": extend.RULE_VALUE},
              {"region": 1, "off": 16, "width": 4, "captured": 3, "by": "a", "kind": "bounded", "bound": 4,
               "bound_why": "measured extent", "rule": extend.RULE_VALUE}]
    args = [{"index": 2, "width": 8, "captured": 7, "by": "b", "kind": "free", "rule": extend.RULE_VALUE},
            {"index": 3, "width": 8, "captured": 5, "by": "b", "kind": "bounded", "bound": 9, "bound_why": "length",
             "rule": extend.RULE_VALUE}]
    v, a, held = extend.hold_unbounded(values, args)
    check("(a) the bounded value stays symbolic", [x["off"] for x in v] == [16], v)
    check("(a) the bounded argument stays symbolic", [x["index"] for x in a] == [3], a)
    check("(a) the free value and argument are held at their PoC values",
          sorted((h.get("off", h.get("index")), h["captured"], h["kind"]) for h in held) == [(2, 7, "held"), (8, 4, "held")],
          held)
    check("(a) each held location names the rule", all(h["why"] == extend.HELD_RULE for h in held), held)
    check("(a) a held location keeps its region, offset and width",
          any(h.get("region") == 1 and h.get("width") == 8 for h in held), held)

    draft = ("int vp_rr_x(int c)\n{\n    return 0;   /* past the recording: a stub's zero */\n}\n")
    agent = draft.replace("return 0;   /* past the recording: a stub's zero */", own_edit.PAST_HAVOC)
    fails, adds = own_edit.static_check(draft, agent, [], {}, False, tempfile.mkdtemp())
    check("(b) a past-the-recording return symbolic over its type is refused",
          any("constrained-symbolic" in f for f in fails), fails)
    check("(b) it is not recorded as an addition", not any("past_the_recording" in x for x in adds), adds)
    fails0, _ = own_edit.static_check(draft, draft, [], {}, False, tempfile.mkdtemp())
    check("(b) the draft itself passes", not fails0, fails0)

    src = inspect.getsource(own_edit)
    check("(c) the agent's rules no longer offer vp_g2_past", "You MAY replace the replay" not in src)
    c = {"impact_extension": {"impact": {"determined": held + [{"index": 9, "kind": "held", "captured": 0,
                                                                  "why": "decides how F's va_list is read"}]}}}
    ht = own_edit.held_text(c)
    check("(d) the held value and argument are listed with their PoC values",
          "region 1 offset 8 width 8 (PoC value 4" in ht and "argument 2 (PoC value 7" in ht, ht)
    check("(d) a location held for another reason (va_list) is not offered", "argument 9" not in ht, ht)
    check("(d) the reach rule carries the list",
          ht in own_edit.REACH_RULE.format(fn="f", cand="c", held=ht) and own_edit.held_text({}) == "")
    vsrc = open(os.path.join(SRC, "verify.py")).read()
    import re as _re
    vv = _re.search(r"^HELD_RULE_VERSION = (\d+)", vsrc, _re.M)
    check("(e) verify.py's rule version is extend.py's", vv and int(vv.group(1)) == extend.HELD_RULE_VERSION, vv)
    check("(e) verify.impact_contract reuses C only under the current rule",
          'rec.get("held_rule") == HELD_RULE_VERSION' in vsrc)
    check("(e) extend.py records the rule in C", '"held_rule": HELD_RULE_VERSION' in inspect.getsource(extend))
    print("ALL TESTS PASSED" if not FAILS else f"{len(FAILS)} FAILED")
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
