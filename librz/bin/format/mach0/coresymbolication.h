// SPDX-FileCopyrightText: 2020 mrmacete <mrmacete@protonmail.ch>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef CORESYMBOLICATION_H
#define CORESYMBOLICATION_H

#include <rz_types.h>
#include <rz_util.h>

typedef struct coresym_cache_element_hdr_t {
	ut32 version;
	ut32 size;
	ut32 n_segments;
	ut32 n_sections;
	ut32 n_symbols;
	ut32 n_lined_symbols;
	ut32 n_line_info;
	ut32 f;
	ut32 g;
	ut32 h;
	ut32 file_name_off;
	ut32 version_off;
	ut32 k;
	ut8 uuid[16];
	ut32 cputype;
	ut32 cpusubtype;
	ut32 o;
	ut32 strings_off;
	ut32 p;
	ut64 v7_unknown; ///< only in version 7 headers, meaning unknown
} CoreSymCacheElementHdr;

/**
 * \brief Segment of the binary as listed by the .symbols container
 *
 * The cache element lays the segments out in its own address space, whose order can
 * differ from the binary: these give the real virtual address of each segment, by name.
 */
typedef struct coresym_image_segment_t {
	char name[17]; ///< segment name, NUL terminated
	ut64 vmaddr; ///< virtual address of the segment in the binary
	ut64 vmsize; ///< virtual size of the segment in the binary
} CoreSymImageSegment;

typedef struct coresym_cache_element_segment_t {
	ut64 paddr;
	ut64 vaddr;
	ut64 size;
	ut64 vsize;
	char *name;
} CoreSymCacheElementSegment;

typedef struct coresym_cache_element_section_t {
	ut64 paddr;
	ut64 vaddr;
	ut64 size;
	char *name;
} CoreSymCacheElementSection;

typedef struct coresym_cache_element_flc_t {
	char *file;
	ut32 line;
	ut32 col;
} CoreSymCacheElementFLC;

typedef struct coresym_cache_element_line_info_t {
	ut32 paddr;
	ut32 size;
	CoreSymCacheElementFLC flc;
} CoreSymCacheElementLineInfo;

/**
 * \name Bits of CoreSymCacheElementSymbol.flags
 *
 * Each bit was checked against the flags printed by Apple's `symbols` tool on every
 * symbol of version 1 and version 7 files: it is set exactly when Apple prints the flag.
 * Bit 7 matched OMIT-FP once and is not used; the other bits are unknown.
 *
 * EXT and PEXT come from the n_type field of the Mach-O symbol table (nlist):
 * - EXT (N_EXT) marks an external symbol: it is exported by the image, so other images
 *   can link against it, like `main` or a non-static global variable. rizin binds it
 *   as GLOBAL.
 * - PEXT (N_PEXT) marks a private external symbol: it was external while linking the
 *   object files of the image (for example a symbol with hidden visibility), but the
 *   static linker turned it into a local one, so it is not exported by the final image.
 *   rizin binds it as LOCAL, like the Mach-O plugin binds N_PEXT symbols without N_EXT.
 * - A symbol with neither flag is a local symbol (for example a static function) and
 *   rizin binds it as LOCAL.
 * @{
 */
#define CORESYM_SYMBOL_FLAG_FUNCTION         0x01 ///< FUNC: the symbol is a function
#define CORESYM_SYMBOL_FLAG_OBJC             0x04 ///< OBJC: the symbol is an Objective-C method, named -[Class selector] or +[Class selector]
#define CORESYM_SYMBOL_FLAG_EXTERNAL         0x10 ///< EXT: external symbol (N_EXT), exported by the image
#define CORESYM_SYMBOL_FLAG_PRIVATE_EXTERNAL 0x20 ///< PEXT: private external symbol (N_PEXT), made local by the static linker
/** @} */

typedef struct coresym_cache_element_symbol_t {
	ut32 paddr;
	ut32 size;
	ut32 flags; ///< CORESYM_SYMBOL_FLAG_* bits, the other bits are unknown
	char *name;
	char *mangled_name;
	st32 unk2;
} CoreSymCacheElementSymbol;

typedef struct coresym_cache_element_lined_symbol_t {
	CoreSymCacheElementSymbol sym;
	CoreSymCacheElementFLC flc;
} CoreSymCacheElementLinedSymbol;

typedef struct coresym_cache_element_t {
	CoreSymCacheElementHdr *hdr;
	char *file_name;
	char *binary_version;
	CoreSymCacheElementSegment *segments;
	CoreSymCacheElementSection *sections;
	CoreSymCacheElementSymbol *symbols;
	CoreSymCacheElementLinedSymbol *lined_symbols;
	CoreSymCacheElementLineInfo *line_info;
} CoreSymCacheElement;

RZ_IPI RZ_OWN CoreSymCacheElement *coresym_cache_element_new(RZ_NONNULL RZ_BORROW RzBuffer *buf, ut64 off, int bits, RZ_NULLABLE RZ_BORROW const char *file_name, RZ_NULLABLE RZ_BORROW const CoreSymImageSegment *image_segments, size_t n_image_segments);
RZ_IPI void coresym_cache_element_free(RZ_NULLABLE RZ_OWN CoreSymCacheElement *element);
RZ_IPI ut64 coresym_cache_element_pa2va(RZ_NONNULL RZ_BORROW CoreSymCacheElement *element, ut64 pa);

#endif /* CORESYMBOLICATION_H */
