// SPDX-FileCopyrightText: 2008 Anant Narayanan
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file p9bin.h
 * Plan 9 a.out executables, see a.out(6) of Plan 9 and 9front.
 *
 * The file starts with a header of eight big endian 32-bit words; when the magic has
 * HDR_MAGIC, a big endian 64-bit entry point follows them. The header is followed by
 * the text, the data, the symbol table, the pc/sp offset table and the pc/line table,
 * each as big as the header says.
 *
 * The text segment maps the file from the start of the header at the text address of
 * the architecture (UTZERO); the data segment starts at the first address rounded to
 * the segment alignment after the text segment, and the bss follows the data.
 *
 * Boot images (kernels and boot loaders) have their entry point in the kernel part of
 * the address space, as libmach detects them (commonboot): their text is at the entry
 * point, the header is not loaded, and the data starts at the next page.
 */

#ifndef P9BIN_H
#define P9BIN_H

#include <rz_util.h>
#include <rz_bin.h>

#define HDR_MAGIC 0x00008000 ///< header expansion: a 64-bit entry point follows the header

#define _MAGIC(f, b) ((f) | ((((4 * (b)) + 0) * (b)) + 7))
#define A_MAGIC      _MAGIC(0, 8) /* 68020 */
#define I_MAGIC      _MAGIC(0, 11) /* intel 386 */
#define J_MAGIC      _MAGIC(0, 12) /* intel 960 (retired) */
#define K_MAGIC      _MAGIC(0, 13) /* sparc */
#define V_MAGIC      _MAGIC(0, 16) /* mips 3000 BE */
#define X_MAGIC      _MAGIC(0, 17) /* att dsp 3210 (retired) */
#define M_MAGIC      _MAGIC(0, 18) /* mips 4000 BE */
#define D_MAGIC      _MAGIC(0, 19) /* amd 29000 (retired) */
#define E_MAGIC      _MAGIC(0, 20) /* arm */
#define Q_MAGIC      _MAGIC(0, 21) /* powerpc */
#define N_MAGIC      _MAGIC(0, 22) /* mips 4000 LE */
#define L_MAGIC      _MAGIC(0, 23) /* dec alpha */
#define P_MAGIC      _MAGIC(0, 24) /* mips 3000 LE */
#define U_MAGIC      _MAGIC(0, 25) /* sparc64 */
#define S_MAGIC      _MAGIC(HDR_MAGIC, 26) /* amd64 */
#define T_MAGIC      _MAGIC(HDR_MAGIC, 27) /* powerpc64 */
#define R_MAGIC      _MAGIC(HDR_MAGIC, 28) /* arm64 */

#define P9_HEADER_SIZE           32 ///< Size of the header in the file, without the expansion
#define P9_HEADER_EXPANSION_SIZE 8 ///< Size of the 64-bit entry point that follows the header with HDR_MAGIC

/**
 * \brief Header of a Plan 9 a.out executable (struct Exec of a.out.h)
 */
typedef struct {
	ut32 magic; ///< magic number, the architecture
	ut32 text; ///< size of the text segment, without the header
	ut32 data; ///< size of the initialized data
	ut32 bss; ///< size of the uninitialized data
	ut32 syms; ///< size of the symbol table
	ut32 entry; ///< entry point, its low 32 bits with HDR_MAGIC
	ut32 spsz; ///< size of the pc/sp offset table
	ut32 pcsz; ///< size of the pc/line number table
	ut64 entry64; ///< entry point that follows the header with HDR_MAGIC, 0 without it
} P9Header;

/**
 * \brief Decoded Plan 9 executable
 */
typedef struct {
	P9Header header;
	const char *arch; ///< architecture name, for RzAsm
	ut32 bits; ///< bits of the architecture
	bool big_endian; ///< endianness of the code
	bool boot_image; ///< kernel or boot loader: the text is at the entry point, without the header
	ut64 header_size; ///< size of the header in the file, with the expansion
	ut64 text_vaddr; ///< address of the text segment: UTZERO, where the header is mapped, or the entry point of a boot image
	ut64 text_segment_offset; ///< offset in the file of the start of the text segment: 0, or the size of the header for a boot image
	ut64 text_segment_size; ///< size of the text segment in the file
	ut64 segment_align; ///< alignment of the data segment; 1 for a boot image whose data is not aligned
	ut64 data_vaddr; ///< address of the data segment
	ut64 entry; ///< entry point
	ut64 text_offset; ///< offset of the text in the file
	ut64 data_offset; ///< offset of the data in the file
	ut64 syms_offset; ///< offset of the symbol table in the file
	ut64 spsz_offset; ///< offset of the pc/sp offset table in the file
	ut64 pcsz_offset; ///< offset of the pc/line number table in the file
	ut64 size; ///< size of the executable, up to the end of the pc/line number table
	ut64 file_size; ///< size of the file, the parts past it are not in the file
} P9Obj;

/**
 * \brief Properties of an architecture, from its magic
 */
typedef struct {
	ut32 magic; ///< magic number
	const char *arch; ///< architecture name, for RzAsm
	ut32 bits; ///< bits of the architecture
	bool big_endian; ///< endianness of the code
	ut64 text_vaddr; ///< address of the text segment (UTZERO)
	ut64 segment_align; ///< alignment of the data segment
	ut64 kernel_mask; ///< entry points with one of these bits are boot images; 0 when not detected
	ut64 boot_data_align; ///< alignment of the data segment of boot images, 1 for none
} P9Arch;

RZ_IPI RZ_BORROW const P9Arch *p9_arch_from_magic(ut32 magic);
RZ_IPI bool p9_check_buffer(RZ_NONNULL RZ_BORROW RzBuffer *b);
RZ_IPI RZ_OWN P9Obj *p9_new_buf(RZ_NONNULL RZ_BORROW RzBuffer *b);
RZ_IPI void p9_free(RZ_NULLABLE RZ_OWN P9Obj *obj);
RZ_IPI RZ_OWN RzBuffer *p9_create(RZ_NULLABLE RzBin *bin, RZ_NULLABLE const ut8 *code, int codelen, RZ_NULLABLE const ut8 *data, int datalen, RZ_NONNULL RzBinArchOptions *opt);

#endif /* P9BIN_H */
