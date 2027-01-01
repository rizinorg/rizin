// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_BIN_AUTOIT_H
#define RZ_BIN_AUTOIT_H

#include <rz_types.h>
#include <rz_util.h>

#define AUTOIT_MAX_TOTAL_EXTRACT_BYTES (64U * 1024U * 1024U)

typedef struct autoit_entry_t {
	ut64 data_offset; ///< File offset of encrypted payload
	ut32 comp_size; ///< Encrypted/compressed payload size
	ut32 uncomp_size; ///< Uncompressed payload size
	ut32 crc; ///< Expected AutoIt ADLER-like checksum
	bool is_compressed; ///< 1 if EA06 LZSS compressed
	char *type_tag; ///< e.g. ">>>AUTOIT SCRIPT<<<" or ">>>AUTOIT NO CMDEXECUTE<<<"
	char *path; ///< Embedded file path
} AutoItEntry;

typedef struct autoit_archive_t {
	ut64 header_offset; ///< File offset of 16-byte AutoIt3 signature
	RzPVector /*<AutoItEntry *>*/ *entries;
} AutoItArchive;

RZ_IPI void rz_bin_autoit_free(RZ_NULLABLE AutoItArchive *arch);
RZ_IPI bool rz_bin_autoit_check_buffer(RZ_NONNULL RzBuffer *buf);
RZ_IPI RZ_OWN AutoItArchive *rz_bin_autoit_new_from_buffer(RZ_NONNULL RzBuffer *buf);
RZ_IPI RZ_OWN RzBuffer *rz_bin_autoit_extract_entry(RZ_NONNULL RzBuffer *buf, RZ_NONNULL const AutoItEntry *entry);

#endif /* RZ_BIN_AUTOIT_H */
