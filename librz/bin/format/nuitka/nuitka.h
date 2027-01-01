// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_BIN_NUITKA_H
#define RZ_BIN_NUITKA_H

#include <rz_types.h>
#include <rz_util.h>

typedef struct nuitka_entry_t {
	ut64 offset; ///< Offset within decompressed (or uncompressed) payload stream
	ut64 size; ///< Entry byte size
	ut32 crc32; ///< Stored CRC32 (0 if absent)
	char *name; ///< Relative file path inside Nuitka onefile container
} NuitkaEntry;

typedef struct nuitka_archive_t {
	ut64 header_offset; ///< File offset of "KAY" / "KAX" header
	bool is_compressed; ///< true for "KAY" (zstd), false for "KAX" (raw)
	bool is_utf16; ///< true for Windows UTF-16LE paths, false for POSIX UTF-8
	RzBuffer *stream_buf; ///< Owned buffer containing the unpacked Nuitka stream
	RzPVector /*<NuitkaEntry *>*/ *entries;
} NuitkaArchive;

RZ_IPI void rz_bin_nuitka_free(RZ_NULLABLE NuitkaArchive *arch);
RZ_IPI bool rz_bin_nuitka_check_buffer(RZ_NONNULL RzBuffer *buf);
RZ_IPI RZ_OWN NuitkaArchive *rz_bin_nuitka_new_from_buffer(RZ_NONNULL RzBuffer *buf);
RZ_IPI RZ_OWN RzBuffer *rz_bin_nuitka_extract_entry(RZ_NONNULL const NuitkaArchive *arch, RZ_NONNULL const NuitkaEntry *entry);

#endif /* RZ_BIN_NUITKA_H */
