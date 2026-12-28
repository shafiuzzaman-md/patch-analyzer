int f(int *p, int len) {
    int r = 0;
    while (len && p[len-1] == 0) len--;
    if (!len) goto Return;                 /* guard A */
    if (!len) goto Return;                 /* guard B, standalone, same shape as A */
    r += p[0];
Return:
    return r;
}
