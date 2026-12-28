/* mut_snap.c -- code-under-test for test_snap.c, compiled WITH -fsanitize-coverage: byte stores into a tracked
   object, as many as a row loop makes (a loop over pixel data at a stride wpl). */
void mut_rows(unsigned char *pix, int h, int w, int wpl) {
    for (int i = 0; i < h; i++) {
        unsigned char *line = pix + i * 4 * wpl;
        for (int j = 0; j < w; j++) line[j] = (unsigned char)(i + j + 1);
    }
}
void mut_one(unsigned char *pix, int k, unsigned char v) { pix[k] = v; }
void mut_copy(unsigned char *pix, const unsigned char *from, int n) { for (int k = 0; k < n; k++) pix[k] = from[k]; }
