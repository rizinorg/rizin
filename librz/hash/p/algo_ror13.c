// SPDX-FileCopyrightText: 2026 Ian Chang <ian0318@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include <rz_hash.h>
#include <rz_util/rz_str.h>
#include <rz_lib.h>

typedef struct {
    ut32 hash;
} RzRor13Ctx;

#define RZ_HASH_ROR13_DIGEST_SIZE 4 // ut32

static void *plugin_ror13_context_new() {
    return RZ_NEW0(RzRor13Ctx);
}

static void plugin_ror13_context_free(void *context) {
    free(context);
}

static RzHashSize plugin_ror13_digest_size(void *context) {
    return RZ_HASH_ROR13_DIGEST_SIZE;
}

static RzHashSize plugin_ror13_block_size(void *context) {
    return 0;
}

static bool plugin_ror13_init(void *context) {
    rz_return_val_if_fail(context, false);
    RzRor13Ctx *ctx = (RzRor13Ctx *)context;
    ctx->hash = 0;
    return true;
}

static inline ut32 ror32(ut32 value, unsigned int count) {
    return (value >> count) | (value << (32 - count));
}

static bool plugin_ror13_update(void *context, const ut8 *data, ut64 size) {
    rz_return_val_if_fail(context, false);
    if (size > 0) {
        rz_return_val_if_fail(data, false);
    }
    
    RzRor13Ctx *ctx = (RzRor13Ctx *)context;
    ut32 h = ctx->hash;
    for (ut64 i = 0; i < size; ++i) {
        h = ror32(h, 13) + data[i];
    }
    ctx->hash = h;
    return true;
}

static bool plugin_ror13_final(void *context, ut8 *digest) {
    rz_return_val_if_fail(context && digest, false);
    RzRor13Ctx *ctx = (RzRor13Ctx *)context;
    rz_write_be32(digest, ctx->hash);
    return true;
}

static bool plugin_ror13_small_block(const ut8 *data, ut64 size, ut8 **digest, RzHashSize *digest_size) {
    rz_return_val_if_fail(digest, false);
    if (size > 0) {
        rz_return_val_if_fail(data, false);
    }

    ut8 *dgst = malloc(RZ_HASH_ROR13_DIGEST_SIZE);
    if (!dgst) return false;

    ut32 h = 0;
    for (ut64 i = 0; i < size; ++i) {
        h = ror32(h, 13) + data[i];
    }
    
    rz_write_be32(dgst, h);
    *digest = dgst;
    if (digest_size) *digest_size = RZ_HASH_ROR13_DIGEST_SIZE;
    return true;
}

RzHashPlugin rz_hash_plugin_ror13 = {
    .name = "ror13",
    .license = "LGPL3",
    .author = "Ian Chang <ian0318@gmail.com>",
    .description = "ROR13 shellcode API hashing algorithm",
    .support_hmac = false,
    .context_new = plugin_ror13_context_new,
    .context_free = plugin_ror13_context_free,
    .digest_size = plugin_ror13_digest_size,
    .block_size = plugin_ror13_block_size,
    .init = plugin_ror13_init,
    .update = plugin_ror13_update,
    .final = plugin_ror13_final,
    .small_block = plugin_ror13_small_block,
};

#ifndef RZ_PLUGIN_INCORE
RZ_API RzLibStruct rizin_plugin = {
    .type = RZ_LIB_TYPE_HASH,
    .data = &rz_hash_plugin_ror13,
    .version = RZ_VERSION
};
#endif
