/* closure.h */
#ifndef VP_CLOSURE_H
#define VP_CLOSURE_H

#include <stdlib.h>

/* What the module needs from the rest of leptonica and the tree does not give it.
   Included before pix3.c's own headers, so the tags are declared here and pix.h
   completes them; the prototypes are allheaders.h's, spelled with the underlying
   types (l_int32 and l_ok are int, l_uint32 is unsigned int, environ.h:201-207). */

struct Pix;
struct PixColormap;
struct Box;

/* src/pix.h:138 (struct Pix) and src/pix.h:481 (struct Box). */
struct vp_pix {
	unsigned int          w, h, d, spp, wpl, refcount;
	int                   xres, yres, informat, special;
	char                 *text;
	struct PixColormap   *colormap;
	unsigned int         *data;
};

struct vp_box {
	int           x, y, w, h;
	unsigned int  refcount;
};

/* The run-time message threshold, defined in utils1.c, which the module does not
   have: L_SEVERITY_NONE, so ERROR_INT (environ.h:537) yields its own return value
   instead of going through returnErrorInt. */
int LeptMsgSeverity = 6;

/* The field accessors.  A zero-returning stub would make pixGetDepth() 0 and
   pixGetColormap() NULL, which fails the gate at pix3.c:3353, and would make
   pixGetData() NULL, so the read would never land on the object.  These do what
   the crash needs and nothing more: hand back the caller's own fields. */

static int pixGetDepth(const struct Pix *pix)
{
	return (int)((const struct vp_pix *)pix)->d;
}

static int pixGetWpl(const struct Pix *pix)
{
	return (int)((const struct vp_pix *)pix)->wpl;
}

static int pixGetDimensions(const struct Pix *pix, int *pw, int *ph, int *pd)
{
	const struct vp_pix *p = (const struct vp_pix *)pix;

	if (pw) *pw = (int)p->w;
	if (ph) *ph = (int)p->h;
	if (pd) *pd = (int)p->d;
	return 0;
}

static struct PixColormap *pixGetColormap(struct Pix *pix)
{
	return ((struct vp_pix *)pix)->colormap;
}

static unsigned int *pixGetData(struct Pix *pix)
{
	return ((struct vp_pix *)pix)->data;
}

static int boxGetGeometry(struct Box *box, int *px, int *py, int *pw, int *ph)
{
	struct vp_box *b = (struct vp_box *)box;

	if (px) *px = b->x;
	if (py) *py = b->y;
	if (pw) *pw = b->w;
	if (ph) *ph = b->h;
	return 0;
}

/* Used by candidates that convert a colormapped image before reading it
   (allheaders.h:1464, 1465, 1937).  pixClone shares the image under a reference
   count; pixDestroy drops a reference and frees at zero; pixRemoveColormap with a
   colormap on a 1, 2, 4 or 8 bpp image returns a new 8 bpp image of the same size
   whose pixels are the entries' gray values (pixconv.c, REMOVE_CMAP_TO_GRAYSCALE),
   and a clone when there is none. */

static struct Pix *pixClone(struct Pix *pixs)
{
	if (!pixs)
		return 0;
	((struct vp_pix *)pixs)->refcount++;
	return pixs;
}

static void pixDestroy(struct Pix **ppix)
{
	struct vp_pix *p;

	if (!ppix || !*ppix)
		return;
	p = (struct vp_pix *)*ppix;
	*ppix = 0;
	if (--p->refcount > 0)
		return;
	free(p->data);
	free(p);
}

/* pix.h's PixColormap; entries are RGBA_QUADs (b, g, r, a). */
struct cmap_layout { void *array; int depth; int nalloc; int n; };

static unsigned pixel_at(const unsigned int *line, int j, int d)
{
	switch (d) {
	case 1:  return (line[j >> 5] >> (31 - (j & 31))) & 1;
	case 2:  return (line[j >> 4] >> (2 * (15 - (j & 15)))) & 3;
	case 4:  return (line[j >> 3] >> (4 * (7 - (j & 7)))) & 0xf;
	default: return (line[j >> 2] >> (8 * (3 - (j & 3)))) & 0xff;
	}
}

static struct Pix *pixRemoveColormap(struct Pix *pixs, int type)
{
	const struct vp_pix *s = (const struct vp_pix *)pixs;
	const struct cmap_layout *cm;
	const unsigned char *q;
	unsigned int graymap[256] = { 0 };
	unsigned char *dd;
	struct vp_pix *d;
	int i, j, ppw;

	(void)type;
	if (!s)
		return 0;
	if (!s->colormap)
		return pixClone(pixs);
	if (s->d != 1 && s->d != 2 && s->d != 4 && s->d != 8)
		return 0;
	cm = (const struct cmap_layout *)s->colormap;
	if (cm->n > (1 << s->d))
		return 0;
	q = (const unsigned char *)cm->array;
	for (i = 0; i < cm->n; i++)     /* (l_uint32)(0.3 r + 0.5 g + 0.2 b + 0.5) */
		graymap[i] = (3u * q[4 * i + 2] + 5u * q[4 * i + 1] + 2u * q[4 * i] + 5u) / 10u;
	d = (struct vp_pix *)calloc(1, sizeof *d);
	if (!d)
		return 0;
	*d = *s;
	d->d = 8;
	d->wpl = (s->w + 3) / 4;
	d->refcount = 1;
	d->colormap = 0;
	d->data = (unsigned int *)calloc((size_t)d->wpl * s->h, 4);
	if (!d->data) {
		free(d);
		return 0;
	}
	ppw = 32 / (int)s->d;
	for (i = 0; i < (int)s->h; i++) {
		const unsigned int *ls = s->data + i * s->wpl;
		dd = (unsigned char *)(d->data + i * d->wpl);
		for (j = 0; j < (int)s->w; j++) {
			unsigned g;
			if (ls[j / ppw] == 0 && graymap[0] == 0) {  /* a zero word maps to zero */
				j += ppw - 1 - j % ppw;
				continue;
			}
			g = graymap[pixel_at(ls, j, (int)s->d)];
			if (g)
				dd[j ^ 3] = (unsigned char)g;     /* SET_DATA_BYTE */
		}
	}
	return (struct Pix *)d;
}

#endif /* VP_CLOSURE_H */
