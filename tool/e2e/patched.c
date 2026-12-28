int f(int *p, int len) {
    int r = 0;
    if (!len) goto Return;  /* the fix */
    r += p[0];
Return:
    return r;
}
