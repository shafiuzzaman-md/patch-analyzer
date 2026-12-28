/* closure.h */
#ifndef H_CLOSURE_H
#define H_CLOSURE_H
#include "vp_opaque.h"

#ifndef NO_CONSOLE_IO
#define NO_CONSOLE_IO 1
#endif

#define LEPTONICA_ARRAY_ACCESS_H
#define GET_DATA_BYTE(pdata, n)       (((const unsigned char *)(pdata))[(n) ^ 3])
#define SET_DATA_BYTE(pdata, n, val)  (((unsigned char *)(pdata))[(n) ^ 3] = (val))

struct vp_opaque_TIFF {
	int fmt;
	int tiled;
	int bps;
	int spp;
	unsigned w;
	unsigned h;
	long bpl;
	int ojpeg;
	int fail;
	int tail;
};

#define TIFFTAG_IMAGEWIDTH        256
#define TIFFTAG_IMAGELENGTH       257
#define TIFFTAG_BITSPERSAMPLE     258
#define TIFFTAG_COMPRESSION       259
#define TIFFTAG_PHOTOMETRIC       262
#define TIFFTAG_IMAGEDESCRIPTION  270
#define TIFFTAG_ORIENTATION       274
#define TIFFTAG_SAMPLESPERPIXEL   277
#define TIFFTAG_ROWSPERSTRIP      278
#define TIFFTAG_XRESOLUTION       282
#define TIFFTAG_YRESOLUTION       283
#define TIFFTAG_PLANARCONFIG      284
#define TIFFTAG_RESOLUTIONUNIT    296
#define TIFFTAG_COLORMAP          320
#define TIFFTAG_EXTRASAMPLES      338
#define TIFFTAG_SAMPLEFORMAT      339
#define SAMPLEFORMAT_UINT         1
#define COMPRESSION_NONE          1
#define COMPRESSION_CCITTRLE      2
#define COMPRESSION_CCITTFAX3     3
#define COMPRESSION_CCITTFAX4     4
#define COMPRESSION_LZW           5
#define COMPRESSION_OJPEG         6
#define COMPRESSION_JPEG          7
#define COMPRESSION_ADOBE_DEFLATE 8
#define COMPRESSION_CCITTRLEW     32771
#define COMPRESSION_PACKBITS      32773
#define PHOTOMETRIC_MINISWHITE    0
#define PHOTOMETRIC_MINISBLACK    1
#define PHOTOMETRIC_RGB           2
#define PHOTOMETRIC_PALETTE       3
#define ORIENTATION_TOPLEFT       1
#define RESUNIT_INCH              2
#define RESUNIT_CENTIMETER        3
#define PLANARCONFIG_CONTIG       1
#define EXTRASAMPLE_ASSOCALPHA    2

#define TIFFGetR(abgr) ((abgr) & 0xff)
#define TIFFGetG(abgr) (((abgr) >> 8) & 0xff)
#define TIFFGetB(abgr) (((abgr) >> 16) & 0xff)
#define TIFFGetA(abgr) (((abgr) >> 24) & 0xff)

static const unsigned short h_tiff_map[256] = { 0x0000, 0x0100, 0x0200, 0xff00 };
static const char h_tiff_text[] = "description";

static unsigned short h_tiff_comp(const TIFF *tif)
{
	if (tif->ojpeg)
		return COMPRESSION_OJPEG;
	switch (tif->tail) {
	case 0: return COMPRESSION_NONE;
	case 1: return COMPRESSION_PACKBITS;
	case 2: return COMPRESSION_CCITTFAX3;
	case 3: return COMPRESSION_CCITTFAX4;
	case 4: return COMPRESSION_CCITTRLE;
	case 5: return COMPRESSION_CCITTRLEW;
	case 6: return COMPRESSION_LZW;
	default: return COMPRESSION_JPEG;
	}
}

static int h_tiff_get(TIFF *tif, int tag, void *a, void *b, void *c, int dflt)
{
	int t = tif->tail;
	switch (tag) {
	case TIFFTAG_SAMPLEFORMAT:    *(unsigned short *)a = tif->fmt; return 1;
	case TIFFTAG_BITSPERSAMPLE:   *(unsigned short *)a = tif->bps; return 1;
	case TIFFTAG_SAMPLESPERPIXEL: *(unsigned short *)a = tif->spp; return 1;
	case TIFFTAG_IMAGEWIDTH:      *(unsigned *)a = tif->w; return 1;
	case TIFFTAG_IMAGELENGTH:     *(unsigned *)a = tif->h; return 1;
	case TIFFTAG_COMPRESSION:     *(unsigned short *)a = h_tiff_comp(tif); return 1;
	case TIFFTAG_RESOLUTIONUNIT:
		*(unsigned short *)a = t == 2 ? RESUNIT_CENTIMETER : RESUNIT_INCH;
		return 1;
	case TIFFTAG_XRESOLUTION:
	case TIFFTAG_YRESOLUTION:
		if (t != 1 && t != 2)
			return 0;
		*(float *)a = 300.0f;
		return 1;
	case TIFFTAG_COLORMAP:
		if (t != 1 && t != 7)
			return 0;
		*(const unsigned short **)a = h_tiff_map;
		*(const unsigned short **)b = h_tiff_map;
		*(const unsigned short **)c = h_tiff_map;
		return 1;
	case TIFFTAG_PHOTOMETRIC:
		if (t != 6)
			return 0;
		*(unsigned short *)a = PHOTOMETRIC_MINISWHITE;
		return 1;
	case TIFFTAG_ORIENTATION:
		switch (t) {
		case 1: *(unsigned short *)a = 1; return 1;
		case 2: *(unsigned short *)a = 3; return 1;
		case 3: *(unsigned short *)a = 7; return 1;
		case 4: *(unsigned short *)a = 5; return 1;
		case 5: *(unsigned short *)a = 9; return 1;
		case 6: *(unsigned short *)a = 0; return 1;
		case 7: *(unsigned short *)a = 6; return 1;
		default: return 0;
		}
	case TIFFTAG_IMAGEDESCRIPTION:
		if (t != 1 && t != 7)
			return 0;
		*(const char **)a = h_tiff_text;
		return 1;
	default:
		return dflt;
	}
}

#define H_TIFF_PAD(tif, tag, a, b, c, ...) (tif), (tag), (void *)(a), (void *)(b), (void *)(c)
#define TIFFGetField(...)          h_tiff_get(H_TIFF_PAD(__VA_ARGS__, 0, 0, 0), 0)
#define TIFFGetFieldDefaulted(...) h_tiff_get(H_TIFF_PAD(__VA_ARGS__, 0, 0, 0), 1)

static int h_tiff_is_tiled(TIFF *tif) { return tif->tiled; }
#define TIFFIsTiled h_tiff_is_tiled

static long h_tiff_scanline_size(TIFF *tif) { return tif->bpl; }
#define TIFFScanlineSize h_tiff_scanline_size

static int h_tiff_read_scanline(TIFF *tif, void *buf, unsigned row, unsigned short sample)
{
	(void)sample;
	if (tif->fail)
		return -1;
	for (long k = 0; k < tif->bpl; k++)
		((unsigned char *)buf)[k] = (unsigned char)row;
	return 1;
}
#define TIFFReadScanline h_tiff_read_scanline

static int h_tiff_read_rgba(TIFF *tif, unsigned w, unsigned h, unsigned *raster,
                            int orientation, int stop)
{
	(void)orientation; (void)stop;
	if (tif->fail)
		return 0;
	for (unsigned k = 0; k < w * h; k++)
		raster[k] = 0x80402010u + k;
	return 1;
}
#define TIFFReadRGBAImageOriented h_tiff_read_rgba

#define TIFFSetField(...)          (1)
#define TIFFWriteScanline(...)     (1)
#define TIFFSetWarningHandler(...) ((void *)0)
#define TIFFSetErrorHandler(...)   ((void *)0)
#define TIFFOpen(...)              ((TIFF *)0)
#define TIFFClientOpen(...)        ((TIFF *)0)

#endif /* H_CLOSURE_H */
