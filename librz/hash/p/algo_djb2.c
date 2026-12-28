// SPDX-FileCopyrightText: 2026 Ian Chang <ian0318@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_hash.h>
#include <rz_util/rz_str.h>
#include <rz_lib.h>

typedef struct {
	ut64 hash;
} RzDjb2Ctx;

#define RZ_HASH_DJB2_DIGEST_SIZE  8 // ut64
#define RZ_HASH_DJB2_DEFAULT_SEED 5381ULL

static void *plugin_djb2_context_new() {
	return RZ_NEW0(RzDjb2Ctx);
}

static void plugin_djb2_context_free(void *context) {
	free(context);
}

static RzHashSize plugin_djb2_digest_size(void *context) {
	return RZ_HASH_DJB2_DIGEST_SIZE;
}

static RzHashSize plugin_djb2_block_size(void *context) {
	return 0; // Not block-based
}

static bool plugin_djb2_init(void *context) {
	rz_return_val_if_fail(context, false);
	RzDjb2Ctx *ctx = (RzDjb2Ctx *)context;
	ctx->hash = RZ_HASH_DJB2_DEFAULT_SEED;
	return true;
}

static bool plugin_djb2_set_seed(void *context, ut64 seed) {
	rz_return_val_if_fail(context, false);
	RzDjb2Ctx *ctx = (RzDjb2Ctx *)context;
	ctx->hash = seed;
	return true;
}

static bool plugin_djb2_update(void *context, const ut8 *data, ut64 size) {
	rz_return_val_if_fail(context, false);
	if (size > 0) {
		rz_return_val_if_fail(data, false);
	}

	RzDjb2Ctx *ctx = (RzDjb2Ctx *)context;
	ut64 h = ctx->hash;
	for (ut64 i = 0; i < size; ++i) {
		h = ((h << 5) + h) + data[i];
	}
	ctx->hash = h;
	return true;
}

static bool plugin_djb2_final(void *context, ut8 *digest) {
	rz_return_val_if_fail(context && digest, false);
	RzDjb2Ctx *ctx = (RzDjb2Ctx *)context;
	rz_write_be64(digest, ctx->hash);
	return true;
}

static bool plugin_djb2_small_block(const ut8 *data, ut64 size, ut8 **digest, RzHashSize *digest_size) {
	rz_return_val_if_fail(digest, false);
	if (size > 0) {
		rz_return_val_if_fail(data, false);
	}

	ut8 *dgst = malloc(RZ_HASH_DJB2_DIGEST_SIZE);
	if (!dgst) {
		return false;
	}

	ut64 h = RZ_HASH_DJB2_DEFAULT_SEED;
	for (ut64 i = 0; i < size; ++i) {
		h = ((h << 5) + h) + data[i];
	}

	rz_write_be64(dgst, h);
	*digest = dgst;
	if (digest_size) {
		*digest_size = RZ_HASH_DJB2_DIGEST_SIZE;
	}
	return true;
}

RzHashPlugin rz_hash_plugin_djb2 = {
	.name = "djb2",
	.license = "LGPL3",
	.author = "Ian Chang <ian0318@gmail.com>",
	.description = "djb2 non-cryptographic hash",
	.support_hmac = false,
	.context_new = plugin_djb2_context_new,
	.context_free = plugin_djb2_context_free,
	.digest_size = plugin_djb2_digest_size,
	.block_size = plugin_djb2_block_size,
	.init = plugin_djb2_init,
	.set_seed = plugin_djb2_set_seed,
	.update = plugin_djb2_update,
	.final = plugin_djb2_final,
	.small_block = plugin_djb2_small_block,
};

#ifndef RZ_PLUGIN_INCORE
RZ_API RzLibStruct rizin_plugin = {
	.type = RZ_LIB_TYPE_HASH,
	.data = &rz_hash_plugin_djb2,
	.version = RZ_VERSION
};
#endif
