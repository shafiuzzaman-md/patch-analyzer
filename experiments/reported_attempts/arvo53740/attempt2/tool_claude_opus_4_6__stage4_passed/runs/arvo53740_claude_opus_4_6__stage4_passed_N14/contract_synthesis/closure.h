/* closure.h */
#ifndef PEF_CLOSURE_H
#define PEF_CLOSURE_H

/* The tool's opaque header makes asection and asymbol integers, and the engine's
   prototype for the function under test (shim.h) takes them as long *. The file
   needs them as structs, so this closure gives the real types and stands the
   opaque header down. */
#ifndef VP_OPAQUE_H
#define VP_OPAQUE_H 1
#endif

/* The module's own headers that need more of bfd than the file uses. */
#define BFD_SYSDEP_H 1
#define SAFE_CTYPE_H 1
#define _LIBBFD_H 1
#define LIBIBERTY_H 1
#define HASHTAB_H 1

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>

#define PEF_UNUSED __attribute__ ((__unused__))
#define ATTRIBUTE_UNUSED __attribute__ ((__unused__))
#define ATTRIBUTE_HIDDEN
#define _(x) (x)
#define N_(x) (x)
#define BFD_ASSERT(x) do { } while (0)

/* safe-ctype.h's ISPRINT, without its table. */
#define ISPRINT(c) (((unsigned char) (c)) >= 0x20 && ((unsigned char) (c)) < 0x7f)

typedef struct vp_opaque_bfd bfd;
typedef struct pef_asection asection;
typedef struct pef_asymbol asymbol;
typedef asection *sec_ptr;
typedef unsigned long bfd_vma;
typedef long bfd_signed_vma;
typedef unsigned long bfd_size_type;
typedef long file_ptr;
typedef unsigned long ufile_ptr;
typedef unsigned char bfd_byte;
typedef int symindex;
typedef void (*bfd_cleanup) (bfd *);

struct bfd_arch_info;
typedef struct bfd_arch_info bfd_arch_info_type;
enum bfd_reloc_code_real { pef_reloc_code_none };
typedef enum bfd_reloc_code_real bfd_reloc_code_real_type;

/* The function under test, as the engine declares it: section and sym are long *.
   The header is rewritten to that type; sym is read back as asymbol * in the body,
   and section is only stored, into a field of the same type. The tool's own units
   (probe stub, replay) define the function over a_section and a_sym, which are
   mapped to the same two names. */
#define bfd_pef_parse_traceback_table(A, B, C, D, E, F, G) \
  bfd_pef_parse_traceback_table (A, long *section, C, D, E, long *pef_sym_arg, G)
#define sym (*(asymbol **) &pef_sym_arg)
#define a_section section
#define a_sym pef_sym_arg

enum bfd_architecture
{
  bfd_arch_unknown = 0,
  bfd_arch_obscure,
  bfd_arch_m68k,
  bfd_arch_powerpc,
  bfd_arch_last
};

enum bfd_flavour
{
  bfd_target_unknown_flavour,
  bfd_target_pef_flavour,
  bfd_target_pef_xlib_flavour
};

enum bfd_endian { BFD_ENDIAN_BIG, BFD_ENDIAN_LITTLE, BFD_ENDIAN_UNKNOWN };

enum bfd_error
{
  bfd_error_no_error = 0,
  bfd_error_wrong_format,
  bfd_error_file_truncated,
  bfd_error_no_memory
};

#define HAS_RELOC	0x001
#define EXEC_P		0x002
#define HAS_LINENO	0x004
#define HAS_DEBUG	0x008
#define HAS_SYMS	0x010
#define HAS_LOCALS	0x020
#define DYNAMIC		0x040
#define WP_TEXT		0x080
#define D_PAGED		0x100
#define BFD_IN_MEMORY	0x800

#define SEC_HAS_CONTENTS 0x001
#define SEC_LOAD	 0x002
#define SEC_ALLOC	 0x004
#define SEC_CODE	 0x008
#define SEC_DATA	 0x010
#define SEC_READONLY	 0x020
#define SEC_ROM		 0x040

#define TARGET_KEEP_UNUSED_SECTION_SYMBOLS true

/* The byte getters. bfd_getb32 and bfd_getb16 are the two the function under test
   calls; the rest only fill slots of the target vectors. */
PEF_UNUSED static bfd_vma
pef_getb64 (const void *p)
{
  const unsigned char *a = (const unsigned char *) p;

  return ((bfd_vma) a[0] << 56) | ((bfd_vma) a[1] << 48)
    | ((bfd_vma) a[2] << 40) | ((bfd_vma) a[3] << 32)
    | ((bfd_vma) a[4] << 24) | ((bfd_vma) a[5] << 16)
    | ((bfd_vma) a[6] << 8) | (bfd_vma) a[7];
}

PEF_UNUSED static void
pef_putb (bfd_vma v, void *p)
{
  (void) v;
  (void) p;
}

PEF_UNUSED static bfd_vma
bfd_getb16 (const void *p)
{
  const unsigned char *a = (const unsigned char *) p;

  return ((bfd_vma) a[0] << 8) | (bfd_vma) a[1];
}

PEF_UNUSED static bfd_vma
bfd_getb32 (const void *p)
{
  const unsigned char *a = (const unsigned char *) p;

  return ((bfd_vma) a[0] << 24) | ((bfd_vma) a[1] << 16)
    | ((bfd_vma) a[2] << 8) | (bfd_vma) a[3];
}

#define bfd_getb64	   pef_getb64
#define bfd_getb_signed_64 pef_getb64
#define bfd_putb64	   pef_putb
#define bfd_getb_signed_32 bfd_getb32
#define bfd_putb32	   pef_putb
#define bfd_getb_signed_16 bfd_getb16
#define bfd_putb16	   pef_putb

/* Enough of a target vector to take the two initialisers at the end of the file. */
typedef struct pef_bfd_target
{
  const char *name;
  enum bfd_flavour flavour;
  enum bfd_endian byteorder;
  enum bfd_endian header_byteorder;
  unsigned long object_flags;
  unsigned long section_flags;
  char symbol_leading_char;
  char ar_pad_char;
  unsigned char ar_max_namelen;
  unsigned char match_priority;
  bool keep_unused_section_symbols;

  bfd_vma (*bfd_getx64) (const void *);
  bfd_vma (*bfd_getx_signed_64) (const void *);
  void (*bfd_putx64) (bfd_vma, void *);
  bfd_vma (*bfd_getx32) (const void *);
  bfd_vma (*bfd_getx_signed_32) (const void *);
  void (*bfd_putx32) (bfd_vma, void *);
  bfd_vma (*bfd_getx16) (const void *);
  bfd_vma (*bfd_getx_signed_16) (const void *);
  void (*bfd_putx16) (bfd_vma, void *);

  bfd_vma (*bfd_h_getx64) (const void *);
  bfd_vma (*bfd_h_getx_signed_64) (const void *);
  void (*bfd_h_putx64) (bfd_vma, void *);
  bfd_vma (*bfd_h_getx32) (const void *);
  bfd_vma (*bfd_h_getx_signed_32) (const void *);
  void (*bfd_h_putx32) (bfd_vma, void *);
  bfd_vma (*bfd_h_getx16) (const void *);
  bfd_vma (*bfd_h_getx_signed_16) (const void *);
  void (*bfd_h_putx16) (bfd_vma, void *);

  bfd_cleanup (*_bfd_check_format[4]) (bfd *);
  bool (*_bfd_set_format[4]) (bfd *);
  bool (*_bfd_write_contents[4]) (bfd *);

  long jt_generic;
  long jt_copy;
  long jt_core;
  long jt_archive;
  long jt_symbols;
  long jt_relocs;
  long jt_write;
  long jt_link;
  long jt_dynamic;

  const struct pef_bfd_target *alternative_target;
  const void *backend_data;
} bfd_target;

/* One slot per jump table; the macro never uses its argument. */
#define BFD_JUMP_TABLE_GENERIC(NAME)  0
#define BFD_JUMP_TABLE_COPY(NAME)     0
#define BFD_JUMP_TABLE_CORE(NAME)     0
#define BFD_JUMP_TABLE_ARCHIVE(NAME)  0
#define BFD_JUMP_TABLE_SYMBOLS(NAME)  0
#define BFD_JUMP_TABLE_RELOCS(NAME)   0
#define BFD_JUMP_TABLE_WRITE(NAME)    0
#define BFD_JUMP_TABLE_LINK(NAME)     0
#define BFD_JUMP_TABLE_DYNAMIC(NAME)  0

/* The fields of the three objects the file touches. */
struct pef_asection
{
  const char *name;
  unsigned int index;
  asection *next;
  unsigned long flags;
  bfd_vma vma;
  bfd_vma lma;
  bfd_size_type size;
  file_ptr filepos;
  unsigned int alignment_power;
  bfd *owner;
};

struct pef_asymbol
{
  bfd *the_bfd;
  const char *name;
  bfd_vma value;
  unsigned long flags;
  long *section;
  union { void *p; bfd_vma i; } udata;
};

struct bfd_pef_data_struct;
struct bfd_pef_xlib_data_struct;

struct vp_opaque_bfd
{
  unsigned long flags;
  const bfd_target *xvec;
  asection *sections;
  bfd_vma start_address;
  union
  {
    void *any;
    struct bfd_pef_data_struct *pef_data;
    struct bfd_pef_xlib_data_struct *pef_xlib_data;
  } tdata;
};

/* bfd_alloc (pef.c:174) is where the name buffer comes from. objalloc serves a
   large request from its own chunk, the buffer ending where the chunk ends, so the
   stand-in carves the request off the end of the report's object: pef_namebuf_end
   is set by the harness to one past that object. */
extern unsigned char *pef_namebuf_end;

PEF_UNUSED static void *
bfd_alloc (bfd *abfd, bfd_size_type size)
{
  (void) abfd;
  return pef_namebuf_end - size;
}

PEF_UNUSED static void *
bfd_zalloc (bfd *abfd, bfd_size_type size)
{
  (void) abfd;
  (void) size;
  return NULL;
}

PEF_UNUSED static asection *
bfd_make_section_anyway (bfd *abfd, const char *name)
{
  (void) abfd;
  (void) name;
  return NULL;
}

PEF_UNUSED static asection *
bfd_get_section_by_name (bfd *abfd, const char *name)
{
  (void) abfd;
  (void) name;
  return NULL;
}

PEF_UNUSED static int
bfd_seek (bfd *abfd, file_ptr off, int whence)
{
  (void) abfd;
  (void) off;
  (void) whence;
  return -1;
}

PEF_UNUSED static bfd_size_type
bfd_bread (void *p, bfd_size_type size, bfd *abfd)
{
  (void) p;
  (void) size;
  (void) abfd;
  return 0;
}

PEF_UNUSED static bfd_vma
bfd_h_get_32 (bfd *abfd, const void *p)
{
  (void) abfd;
  return bfd_getb32 (p);
}

PEF_UNUSED static unsigned char *
_bfd_malloc_and_read (bfd *abfd, bfd_size_type asize, bfd_size_type rsize)
{
  (void) abfd;
  (void) asize;
  (void) rsize;
  return NULL;
}

PEF_UNUSED static ufile_ptr
bfd_get_file_size (bfd *abfd)
{
  (void) abfd;
  return 0;
}

PEF_UNUSED static void
bfd_set_error (enum bfd_error e)
{
  (void) e;
}

PEF_UNUSED static bool
bfd_set_arch_mach (bfd *abfd, enum bfd_architecture arch, unsigned long mach)
{
  (void) abfd;
  (void) arch;
  (void) mach;
  return true;
}

/* not variadic: the file calls it only on error arms outside the function */
#define _bfd_error_handler(...) ((void) 0)

PEF_UNUSED static void
_bfd_no_cleanup (bfd *abfd)
{
  (void) abfd;
}

PEF_UNUSED static bfd_cleanup
_bfd_dummy_target (bfd *abfd)
{
  (void) abfd;
  return NULL;
}

PEF_UNUSED static bool
_bfd_bool_bfd_false_error (bfd *abfd)
{
  (void) abfd;
  return false;
}

PEF_UNUSED static bool
_bfd_bool_bfd_true (bfd *abfd)
{
  (void) abfd;
  return true;
}

#endif /* PEF_CLOSURE_H */
