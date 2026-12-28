int f(int *p, int len) {
    int r = 0;
    if (len < 2) goto Return;   /* OVER-BROAD: also rejects the valid len==1 case */
    r += p[0];
Return:
    return r;
}
