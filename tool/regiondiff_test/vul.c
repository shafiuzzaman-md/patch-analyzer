int f(int *p, int len) {
    int r = 0;
    while (len && p[len-1] == 0) len--;   /* whitespace-skip analogue: forces a block boundary */
    if (!len) goto Return;                 /* guard A, now standalone */
    r += p[0];
Return:
    return r;
}
