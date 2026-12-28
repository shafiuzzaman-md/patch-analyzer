int f(int *p, int len) {
    int r = 0;
    if (len < 0) goto Return;   /* NO-OP guard: never true, so the bug survives */
    r += p[0];
Return:
    return r;
}
