// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file mach0_structs.h
 * Writers of the Mach-O structures of <mach-o/loader.h> (mach0_defines.h), with the
 * RzBuffer offset API: each writer writes the fields at the offset and moves past them.
 *
 * The 64-bit structures end with _64, so MACH0_(mach0_write_segment_command) and
 * MACH0_(MACH0_SIZEOF_SEGMENT_COMMAND) select the right one in the code built for both
 * 32 and 64 bits.
 */

#ifndef MACH0_STRUCTS_H
#define MACH0_STRUCTS_H

#include <rz_util.h>
#include "mach0_defines.h"

#define MACH0_SIZEOF_MACH_HEADER         28 ///< Size of struct mach_header in the file
#define MACH0_SIZEOF_MACH_HEADER_64      32 ///< Size of struct mach_header_64 in the file
#define MACH0_SIZEOF_SEGMENT_COMMAND     56 ///< Size of struct segment_command in the file
#define MACH0_SIZEOF_SEGMENT_COMMAND_64  72 ///< Size of struct segment_command_64 in the file
#define MACH0_SIZEOF_SECTION             68 ///< Size of struct section in the file
#define MACH0_SIZEOF_SECTION_64          80 ///< Size of struct section_64 in the file
#define MACH0_SIZEOF_SYMTAB_COMMAND      24 ///< Size of struct symtab_command in the file
#define MACH0_SIZEOF_DYSYMTAB_COMMAND    80 ///< Size of struct dysymtab_command in the file
#define MACH0_SIZEOF_DYLINKER_COMMAND    12 ///< Size of struct dylinker_command in the file
#define MACH0_SIZEOF_DYLIB               16 ///< Size of struct dylib in the file
#define MACH0_SIZEOF_DYLIB_COMMAND       24 ///< Size of struct dylib_command in the file
#define MACH0_SIZEOF_ENTRY_POINT_COMMAND 24 ///< Size of struct entry_point_command in the file

RZ_IPI bool mach0_write_mach_header(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const struct mach_header *s, bool big_endian);
RZ_IPI bool mach0_write_mach_header_64(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const struct mach_header_64 *s, bool big_endian);
RZ_IPI bool mach0_write_segment_command(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const struct segment_command *s, bool big_endian);
RZ_IPI bool mach0_write_segment_command_64(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const struct segment_command_64 *s, bool big_endian);
RZ_IPI bool mach0_write_section(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const struct section *s, bool big_endian);
RZ_IPI bool mach0_write_section_64(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const struct section_64 *s, bool big_endian);
RZ_IPI bool mach0_write_symtab_command(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const struct symtab_command *s, bool big_endian);
RZ_IPI bool mach0_write_dysymtab_command(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const struct dysymtab_command *s, bool big_endian);
RZ_IPI bool mach0_write_dylinker_command(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const struct dylinker_command *s, bool big_endian);
RZ_IPI bool mach0_write_dylib(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const struct dylib *s, bool big_endian);
RZ_IPI bool mach0_write_dylib_command(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const struct dylib_command *s, bool big_endian);
RZ_IPI bool mach0_write_entry_point_command(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const struct entry_point_command *s, bool big_endian);

#endif /* MACH0_STRUCTS_H */
