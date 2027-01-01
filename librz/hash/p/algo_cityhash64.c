// SPDX-FileCopyrightText: 2027 Vaibhav Dawange <vaibhavdawange07@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_hash.h>
#include <rz_util/rz_assert.h>

#include "../algorithms/cityhash/cityhash.h"

typedef struct {
	ut8 *buffer;
	ut64 buffer_len;
	ut64 buffer_alloc;
} CityHash64Context;

static void *plugin_cityhash64_context_new() {
	return RZ_NEW0(CityHash64Context);
}

static void plugin_cityhash64_context_free(void *context) {
	if (context) {
		CityHash64Context *ctx = (CityHash64Context *)context;
		free(ctx->buffer);
		free(ctx);
	}
}

static RzHashSize plugin_cityhash64_digest_size(void *context) {
	return RZ_HASH_CITYHASH64_DIGEST_SIZE;
}

static RzHashSize plugin_cityhash64_block_size(void *context) {
	return RZ_HASH_CITYHASH64_BLOCK_LENGTH;
}

static bool plugin_cityhash64_init(void *context) {
	rz_return_val_if_fail(context, false);
	CityHash64Context *ctx = (CityHash64Context *)context;
	free(ctx->buffer);
	ctx->buffer = NULL;
	ctx->buffer_len = 0;
	ctx->buffer_alloc = 0;
	return true;
}

static bool plugin_cityhash64_update(void *context, const ut8 *data, ut64 size) {
	rz_return_val_if_fail(context, false);
	if (size == 0) {
		return true;
	}
	rz_return_val_if_fail(data, false);

	CityHash64Context *ctx = (CityHash64Context *)context;

	ut64 new_len = ctx->buffer_len + size;
	if (new_len > ctx->buffer_alloc) {
		ut64 new_alloc = RZ_MAX(new_len, ctx->buffer_alloc * 2);
		ut8 *tmp = realloc(ctx->buffer, new_alloc);
		if (!tmp) {
			return false;
		}
		ctx->buffer = tmp;
		ctx->buffer_alloc = new_alloc;
	}
	memcpy(ctx->buffer + ctx->buffer_len, data, size);
	ctx->buffer_len = new_len;
	return true;
}

static bool plugin_cityhash64_final(void *context, ut8 *digest) {
	rz_return_val_if_fail(context && digest, false);
	CityHash64Context *ctx = (CityHash64Context *)context;

	ut8 empty = 0;
	ut64 result = rz_cityhash64(ctx->buffer ? ctx->buffer : &empty, (size_t)ctx->buffer_len);
	rz_write_be64(digest, result);
	return true;
}

static bool plugin_cityhash64_small_block(const ut8 *data, ut64 size, ut8 **digest, RzHashSize *digest_size) {
	rz_return_val_if_fail(data && digest, false);
	ut8 *dgst = malloc(RZ_HASH_CITYHASH64_DIGEST_SIZE);
	if (!dgst) {
		return false;
	}

	ut64 result = rz_cityhash64(data, (size_t)size);
	rz_write_be64(dgst, result);

	*digest = dgst;
	if (digest_size) {
		*digest_size = RZ_HASH_CITYHASH64_DIGEST_SIZE;
	}
	return true;
}

RzHashPlugin rz_hash_plugin_cityhash64 = {
	.name = "cityhash64",
	.author = "Vaibhav Dawange",
	.license = "LGPL3",
	.description = "CityHash64 64-bit non-cryptographic hash",
	.support_hmac = false,
	.context_new = plugin_cityhash64_context_new,
	.context_free = plugin_cityhash64_context_free,
	.digest_size = plugin_cityhash64_digest_size,
	.block_size = plugin_cityhash64_block_size,
	.init = plugin_cityhash64_init,
	.update = plugin_cityhash64_update,
	.final = plugin_cityhash64_final,
	.small_block = plugin_cityhash64_small_block,
};

#ifndef RZ_PLUGIN_INCORE
RZ_API RzLibStruct rizin_plugin = {
	.type = RZ_LIB_TYPE_HASH,
	.data = &rz_hash_plugin_cityhash64,
	.version = RZ_VERSION
};
#endif
