/* Product-program driver: run both versions on the same pre-state, report the four
   predicates per input. The buffer is always 4 ints, but the declared bound E is
   base + len*4, so reading p[0] with len==0 is past the bound WITHOUT faulting --
   the slack case the design exists to catch. */
#include <stdio.h>
#include <stdlib.h>
int f_vul(int *, int);
int f_pat(int *, int);
void vp_bound_set(const void *, const void *);
void vp_probe_clear(void); void vp_probe_clear_viol(void);
int  vp_probe_hit(int); int vp_probe_viol(int);

int main(void) {
    for (int len = 0; len <= 1; len++) {
        int *buf = malloc(4 * sizeof(int));
        for (int i = 0; i < 4; i++) buf[i] = 7;
        vp_bound_set(buf, (char *)buf + (size_t)len * sizeof(int));
        vp_probe_clear(); vp_probe_clear_viol();
        int rp = f_pat(buf, len);      /* candidate first */
        int rv = f_vul(buf, len);      /* then the vulnerable version */
        int hit    = vp_probe_hit(0) || vp_probe_hit(1);
        int viol_v = vp_probe_viol(0);
        int viol_p = vp_probe_viol(1);
        int eq     = (rp == rv);
        printf("%d %d %d %d %d\n", len, hit, viol_v, viol_p, eq);
        free(buf);
    }
    return 0;
}
