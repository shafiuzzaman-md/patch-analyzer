#!/usr/bin/env python3
"""A definition ends at the column-0 brace that balances its body; a nested block closed at column 0
(`}    /* while ... */`) does not end it, and a body with an opening brace in each #if/#else branch ends
at its own closing brace.
Host only. Ends with ALL TESTS PASSED."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SRC, "common"), os.path.join(SRC, "contract_synthesis")]
os.environ.setdefault("VP_TARGET", "strntol")
import from_task as F                                                # noqa: E402

fails = []


def check(name, cond, detail=""):
    print(f"  {'ok:  ' if cond else 'FAIL:'} {name}" + (f"   {str(detail)[:400]}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


A = """static int helper(int x)
{
    return x + 1;
}

int reader(int *p, int n)
{
    int i = 0;
    while (i < n) {
        if (p[i] == '{')
            i++;
        else {
            p[i] = helper(p[i]);
            i++;
        }
}    /* while ( i < n ) */
    if (n > 3)
        return p[3];
    return 0;
}

int after(void)
{
    return 2;
}
""".split("\n")
print("[a nested block closed at column 0]")
d = {n: (a, b) for n, a, b in F.definitions(A)}
check("reader ends at its own closing brace, not at the while's", d.get("reader") == (6, 20), d)
check("helper and after are unchanged", d.get("helper") == (1, 4) and d.get("after") == (22, 25), d)
s, e, _ = F.enclosing_function(A, 9)
check("a line inside reader before the column-0 '}' gives reader's whole definition", (s, e) == (6, 20), (s, e))

B = """int cond(int a)
{
#if X
    if (a) {
#else
    if (!a) {
#endif
        a++;
    }
    return a;
}
int next(void)
{
    return 1;
}
""".split("\n")
print("[conditional braces]")
d = {n: (a, b) for n, a, b in F.definitions(B)}
check("a body with an #if/#else opening brace in each branch ends where it did", d.get("cond") == (1, 11), d)
check("and the next definition is found", d.get("next") == (12, 15), d)

C = """int plain(int a)
{
    if (a) {
        a--;
    }
    return a;
}
""".split("\n")
check("a plain definition is unchanged", [(n, a, b) for n, a, b in F.definitions(C)] == [("plain", 1, 7)],
      F.definitions(C))
print("\nALL TESTS PASSED" if not fails else f"\n{len(fails)} FAILED: {fails}")
sys.exit(1 if fails else 0)
