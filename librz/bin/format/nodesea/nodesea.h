// SPDX-FileCopyrightText: 2026 RizinOrg <info@rizin.re>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_BIN_NODESEA_H
#define RZ_BIN_NODESEA_H

#include <rz_types.h>
#include <rz_util.h>

#define NODE_SEA_MAGIC 0x143da20U

typedef struct nodesea_blob_t {
	ut64 blob_offset; ///< File offset of SEA magic 0x0143da20
	ut32 flags; ///< SEA flags bitmask
	ut64 code_offset; ///< File offset of JavaScript code payload
	ut64 code_size; ///< Byte length of JavaScript code payload
	char *code_path; ///< Original script path stored in SEA header
} NodeSeaBlob;

RZ_IPI void rz_bin_nodesea_free(RZ_NULLABLE NodeSeaBlob *blob);
RZ_IPI bool rz_bin_nodesea_check_buffer(RZ_NONNULL RzBuffer *buf);
RZ_IPI RZ_OWN NodeSeaBlob *rz_bin_nodesea_new_from_buffer(RZ_NONNULL RzBuffer *buf);
RZ_IPI RZ_OWN RzBuffer *rz_bin_nodesea_extract_code(RZ_NONNULL RzBuffer *buf, RZ_NONNULL const NodeSeaBlob *blob);

#endif /* RZ_BIN_NODESEA_H */
