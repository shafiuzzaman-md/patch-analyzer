int f(int *p, int len) {
    int r = 0;
    r += p[0];              /* unconditional sink read: past the bound when len == 0 */
    return r;
}
