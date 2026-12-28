// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

/**
 * \file pe_structs.h
 * Writers of the PE/COFF structures of pe_specs.h, with the RzBuffer offset API: each
 * writer writes the fields at the offset and moves past them.
 *
 * The DOS header, the file header, the data directories and the section headers are
 * the same in PE32 and PE32+; the optional header and the NT headers have a pe32_ and a
 * pe64_ writer.
 */

#ifndef PE_STRUCTS_H
#define PE_STRUCTS_H

#include <rz_util.h>
#include "pe_specs.h"

#define PE_SIZEOF_IMAGE_DOS_HEADER           64 ///< Size of Pe32_image_dos_header in the file
#define PE_SIZEOF_IMAGE_FILE_HEADER          20 ///< Size of Pe32_image_file_header in the file
#define PE_SIZEOF_IMAGE_DATA_DIRECTORY       8 ///< Size of Pe32_image_data_directory in the file
#define PE_SIZEOF_PE32_IMAGE_OPTIONAL_HEADER 224 ///< Size of Pe32_image_optional_header in the file
#define PE_SIZEOF_PE64_IMAGE_OPTIONAL_HEADER 240 ///< Size of Pe64_image_optional_header in the file
#define PE_SIZEOF_PE32_IMAGE_NT_HEADERS      248 ///< Size of Pe32_image_nt_headers in the file
#define PE_SIZEOF_PE64_IMAGE_NT_HEADERS      264 ///< Size of Pe64_image_nt_headers in the file
#define PE_SIZEOF_IMAGE_SECTION_HEADER       40 ///< Size of Pe32_image_section_header in the file

RZ_IPI bool pe_write_image_dos_header(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const Pe32_image_dos_header *s, bool big_endian);
RZ_IPI bool pe_write_image_file_header(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const Pe32_image_file_header *s, bool big_endian);
RZ_IPI bool pe_write_image_data_directory(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const Pe32_image_data_directory *s, bool big_endian);
RZ_IPI bool pe_write_pe32_image_optional_header(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const Pe32_image_optional_header *s, bool big_endian);
RZ_IPI bool pe_write_pe64_image_optional_header(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const Pe64_image_optional_header *s, bool big_endian);
RZ_IPI bool pe_write_pe32_image_nt_headers(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const Pe32_image_nt_headers *s, bool big_endian);
RZ_IPI bool pe_write_pe64_image_nt_headers(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const Pe64_image_nt_headers *s, bool big_endian);
RZ_IPI bool pe_write_image_section_header(RZ_NONNULL RzBuffer *b, RZ_NONNULL RZ_INOUT ut64 *offset, RZ_NONNULL const Pe32_image_section_header *s, bool big_endian);

#endif /* PE_STRUCTS_H */
