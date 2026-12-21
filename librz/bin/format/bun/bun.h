// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_BIN_BUN_H
#define RZ_BIN_BUN_H

#include <rz_types.h>
#include <rz_util.h>

#define BUN_TRAILER     "\n---- Bun! ----\n"
#define BUN_TRAILER_LEN 16

typedef struct bun_module_entry_t {
	ut64 offset; ///< File offset of module contents
	ut32 size; ///< Byte length of module contents
	char *name; ///< Virtual module path (e.g. /$bunfs/root/index.js)
} BunModuleEntry;

typedef struct bun_bundle_t {
	ut64 bundle_base; ///< File offset where the Bun module data starts
	ut32 entry_point_id; ///< Index of entrypoint module
	ut32 flags; ///< Bundle flags
	RzPVector /*<BunModuleEntry *>*/ *entries;
} BunBundle;

RZ_IPI void rz_bin_bun_free(RZ_NULLABLE BunBundle *bundle);
RZ_IPI bool rz_bin_bun_check_buffer(RZ_NONNULL RzBuffer *buf);
RZ_IPI RZ_OWN BunBundle *rz_bin_bun_new_from_buffer(RZ_NONNULL RzBuffer *buf);
RZ_IPI RZ_OWN RzBuffer *rz_bin_bun_extract_entry(RZ_NONNULL RzBuffer *buf, RZ_NONNULL const BunModuleEntry *entry);

#endif /* RZ_BIN_BUN_H */
