// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_BIN_PYINSTALLER_H
#define RZ_BIN_PYINSTALLER_H

#include <rz_types.h>
#include <rz_util.h>

#define PYINSTALLER_MAGIC           "MEI\x0c\x0b\x0a\x0b\x0e"
#define PYINSTALLER_MAGIC_LEN       8
#define PYI_MAX_EXTRACT_BYTES       (128ULL * 1024 * 1024)
#define PYI_MAX_TOTAL_EXTRACT_BYTES (256ULL * 1024 * 1024)

typedef struct pyinstaller_entry_t {
	ut64 offset; ///< File offset of payload inside archive
	ut32 dlen; ///< Stored (possibly compressed) byte length
	ut32 ulen; ///< Uncompressed byte length
	ut8 cflag; ///< 1 if zlib-compressed, 0 if raw
	ut8 typecode; ///< PyInstaller typecode ('m', 'M', 's', 'z', 'b', 'x', 'd', etc.)
	char *name; ///< Entry name from TOC
} PyInstallerEntry;

typedef struct pyinstaller_archive_t {
	ut64 overlay_offset; ///< File offset where CArchive starts
	ut32 pkg_len; ///< Total package length from cookie
	ut32 toc_offset; ///< Offset of TOC relative to overlay_offset
	ut32 toc_len; ///< Byte length of TOC
	ut32 pyver; ///< Python version (e.g. 311, 314)
	char pylibname[65]; ///< Python shared library name (e.g. python314.dll)
	RzPVector /*<PyInstallerEntry *>*/ *entries;
} PyInstallerArchive;

RZ_IPI void rz_bin_pyinstaller_free(RZ_NULLABLE PyInstallerArchive *arch);
RZ_IPI bool rz_bin_pyinstaller_check_buffer(RZ_NONNULL RzBuffer *buf);
RZ_IPI RZ_OWN PyInstallerArchive *rz_bin_pyinstaller_new_from_buffer(RZ_NONNULL RzBuffer *buf);
RZ_IPI RZ_OWN RzBuffer *rz_bin_pyinstaller_extract_entry(RZ_NONNULL RzBuffer *buf, RZ_NONNULL const PyInstallerEntry *entry, ut64 max_bytes);
RZ_IPI const char *rz_bin_pyinstaller_type_name(ut8 typecode);

#endif /* RZ_BIN_PYINSTALLER_H */
