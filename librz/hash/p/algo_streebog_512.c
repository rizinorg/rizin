// SPDX-FileCopyrightText: 2026 Hitesh Chandra <hiteshchandra2703@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_hash.h>
#include <rz_lib.h>
#include <rz_util/rz_assert.h>

#include "../algorithms/streebog/streebog.h"

static void *plugin_streebog_512_context_new() {
	return RZ_NEW0(RzStreebog);
}

static void plugin_streebog_512_context_free(void *context) {
	free(context);
}

static RzHashSize plugin_streebog_512_digest_size(void *context) {
	return RZ_HASH_STREEBOG_512_DIGEST_SIZE;
}

static RzHashSize plugin_streebog_512_block_size(void *context) {
	return RZ_HASH_STREEBOG_BLOCK_LENGTH;
}

static bool plugin_streebog_512_init(void *context) {
	rz_return_val_if_fail(context, false);

	return rz_streebog_init((RzStreebog *)context, RZ_HASH_STREEBOG_512_DIGEST_SIZE);
}

static bool plugin_streebog_512_update(void *context, const ut8 *data, ut64 size) {
	rz_return_val_if_fail(context && data, false);

	return rz_streebog_update((RzStreebog *)context, data, size);
}

static bool plugin_streebog_512_final(void *context, ut8 *digest) {
	rz_return_val_if_fail(context && digest, false);

	return rz_streebog_final(digest, (RzStreebog *)context);
}

static bool plugin_streebog_512_small_block(const ut8 *data, ut64 size, ut8 **digest, RzHashSize *digest_size) {
	rz_return_val_if_fail(data && digest, false);

	ut8 *dgst = malloc(RZ_HASH_STREEBOG_512_DIGEST_SIZE);
	if (!dgst) {
		return false;
	}

	RzStreebog ctx;
	if (!rz_streebog_init(&ctx, RZ_HASH_STREEBOG_512_DIGEST_SIZE) ||
		!rz_streebog_update(&ctx, data, size) ||
		!rz_streebog_final(dgst, &ctx)) {
		free(dgst);
		return false;
	}

	*digest = dgst;
	if (digest_size) {
		*digest_size = RZ_HASH_STREEBOG_512_DIGEST_SIZE;
	}
	return true;
}

RzHashPlugin rz_hash_plugin_streebog_512 = {
	.name = "streebog-512",
	.license = "LGPL3",
	.author = "Hitesh Chandra",
	.description = "Streebog-512 (GOST R 34.11-2012) cryptographic hash",
	.support_hmac = true,
	.context_new = plugin_streebog_512_context_new,
	.context_free = plugin_streebog_512_context_free,
	.digest_size = plugin_streebog_512_digest_size,
	.block_size = plugin_streebog_512_block_size,
	.init = plugin_streebog_512_init,
	.update = plugin_streebog_512_update,
	.final = plugin_streebog_512_final,
	.small_block = plugin_streebog_512_small_block,
};

#ifndef RZ_PLUGIN_INCORE
RZ_API RzLibStruct rizin_plugin = {
	.type = RZ_LIB_TYPE_HASH,
	.data = &rz_hash_plugin_streebog_512,
	.version = RZ_VERSION
};
#endif
