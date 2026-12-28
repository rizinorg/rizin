// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file menuet.h
 * MenuetOS and KolibriOS executables.
 *
 * The file starts with an 8-byte id, "MENUET00", "MENUET01" or "MENUET02", followed by
 * little endian 32-bit fields:
 *
 *     offset  MENUET00       MENUET01 and MENUET02
 *          8  required OS    header version
 *         12  entry point    entry point
 *         16  end of image   end of image
 *         20  memory size    memory size
 *         24  reserved       initial stack pointer
 *         28                 command line buffer
 *         32                 path buffer
 *         36                 MENUET02: tls map, import table start and end, main
 *
 * The program is linked at address 0: the file, header included, is loaded at 0 up to
 * the end of the image, and the rest of the memory is zero filled.
 */

#ifndef MENUET_H
#define MENUET_H

#include <rz_util.h>
#include <rz_bin.h>

#define MENUET_MAGIC      "MENUET0" ///< id without the version digit
#define MENUET_MAGIC_SIZE 8 ///< size of the id, with the version digit

#define MENUET_HEADER_SIZE_V0 28 ///< size of the MENUET00 header
#define MENUET_HEADER_SIZE_V1 36 ///< size of the MENUET01 header
#define MENUET_HEADER_SIZE_V2 52 ///< size of the MENUET02 header

/**
 * \brief Header of a Menuet executable
 */
typedef struct {
	ut8 magic[MENUET_MAGIC_SIZE]; ///< "MENUET0" and the version digit
	ut32 header_version; ///< header version; MENUET00: required OS version
	ut32 program_start; ///< entry point
	ut32 image_end; ///< end of the image loaded from the file (I_END)
	ut32 memory_size; ///< memory of the program, image included
	ut32 stack_pointer; ///< initial stack pointer; MENUET00: reserved
	ut32 cmdline; ///< address of the command line buffer, 0 for none (not in MENUET00)
	ut32 path; ///< address of the path buffer, 0 for none (not in MENUET00)
	ut32 tls_map; ///< MENUET02 only
	ut32 import_start; ///< MENUET02 only: start of the import table
	ut32 import_end; ///< MENUET02 only: end of the import table
	ut32 entry_point; ///< MENUET02 only: main
} MenuetHeader;

/**
 * \brief Decoded Menuet executable
 */
typedef struct {
	MenuetHeader header;
	ut8 version; ///< version digit of the id, 0 to 2
	bool truncated; ///< MENUET02 file too small for the MENUET02 fields
	ut64 header_size; ///< size of the header read from the file
	ut64 file_size; ///< size of the file
} MenuetObj;

RZ_IPI bool menuet_check_buffer(RZ_NONNULL RZ_BORROW RzBuffer *b);
RZ_IPI RZ_OWN MenuetObj *menuet_new_buf(RZ_NONNULL RZ_BORROW RzBuffer *b);
RZ_IPI void menuet_free(RZ_NULLABLE RZ_OWN MenuetObj *obj);
RZ_IPI RZ_OWN RzBuffer *menuet_create(RZ_NULLABLE RzBin *bin, RZ_NULLABLE const ut8 *code, int codelen, RZ_NULLABLE const ut8 *data, int datalen, RZ_NONNULL RzBinArchOptions *opt);

#endif /* MENUET_H */
